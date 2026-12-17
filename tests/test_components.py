import json
import pickle
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

from app.auth import Auth
from app.cf_ranges import is_cloudflare
from app.classify import Classifier
from app.cloudflare import Cloudflare
from app.config import parse_jail_labels
from app.db import Database
from app.f2b_socket import RemoteError, _loads
from app.geoip import GeoIP, is_public
from app.npm_logs import NPMLogs, parse_line, parse_time_local

PROXY = ('[17/Dec/2026:13:05:10 +1100] - 401 401 - POST https jellyfin.example.com "/Users/AuthenticateByName?x=1" '
         '[Client 203.0.113.24] [Length 153] [Gzip -] [Sent-to 192.168.10.20] "python-requests/2.31" "-"')
STANDARD = ('[17/Dec/2026:13:05:11 +1100] 404 - GET http ha.example.com "/wp-login.php" [Client 2001:db8::5] '
            '[Length 0] [Gzip -] "zgrab/0.x" "https://evil.example"')


# ── NPM ──────────────────────────────────────────────────────
def test_npm_time_parse():
    assert parse_time_local("17/Dec/2026:13:05:10 +1100") == parse_time_local("17/Dec/2026:02:05:10 +0000")


def test_npm_both_formats():
    a = parse_line(PROXY)
    assert a["status"] == 401 and a["path"] == "/Users/AuthenticateByName" and a["uri"].endswith("?x=1")
    assert a["ip"] == "203.0.113.24" and a["ua"] == "python-requests/2.31" and a["referer"] is None
    b = parse_line(STANDARD)
    assert b["status"] == 404 and b["host"] == "ha.example.com" and b["referer"] == "https://evil.example"
    assert parse_line("garbage") is None


def test_npm_reader_tracks_offsets_and_cloudflare_share(tmp_path):
    db = Database(tmp_path / "d.db")
    logs = tmp_path / "logs"
    logs.mkdir()
    f = logs / "proxy-host-1_access.log"
    cf_line = PROXY.replace("203.0.113.24", "172.70.1.1")
    f.write_text("\n".join([PROXY, STANDARD] + [cf_line] * 60) + "\n")
    (logs / "proxy-host-1_error.log").write_text("not an access log\n")
    npm = NPMLogs(db, logs, ignore_private=False)
    assert npm.poll() == 62
    assert npm.poll() == 0
    assert npm.cloudflare_share > 0.9
    assert npm.enabled and npm.status["ok"]
    private = NPMLogs(Database(tmp_path / "e.db"), logs)  # documentation ranges count as non-public
    assert private.poll() == 60


# ── classification / config ──────────────────────────────────
def test_jail_labels_override():
    labels = parse_jail_labels("npm-docker=NPM:Web scanning, weird = My App, x=:Bad bots")
    c = Classifier(labels)
    assert c("npm-docker") == ("NPM", "Web scanning")
    assert c("weird") == ("My App", "Other")
    assert c("x")[1] == "Bad bots"
    assert c("sshd") == ("SSH", "Brute force")
    assert c("npm-navidrome") == ("Navidrome", "Brute force")
    assert c.jails_matching({"sshd", "npm-docker"}, attack_types={"Brute force"}) == {"sshd"}


def test_cloudflare_ranges():
    assert is_cloudflare("172.70.1.1") and is_cloudflare("2606:4700::1")
    assert not is_cloudflare("203.0.113.1") and not is_cloudflare("nonsense")


def test_is_public():
    assert is_public("8.8.8.8") and not is_public("192.168.10.20") and not is_public("100.64.0.1")
    assert not is_public("::ffff:192.168.1.1") and not is_public("not-an-ip")


# ── auth ─────────────────────────────────────────────────────
def test_auth_tokens_and_lockout(tmp_path):
    a = Auth(tmp_path, "admin", "s3cret", session_hours=1)
    assert (tmp_path / ".secret_key").exists()
    token, _ = a.issue(remember=False)
    assert a.verify(token) == "admin"
    assert a.verify(token[:-2] + "xx") is None
    assert a.verify("garbage") is None
    # a password change invalidates sessions; the stored key is reused
    b = Auth(tmp_path, "admin", "changed")
    assert b.verify(token) is None
    for _ in range(5):
        assert not a.check("admin", "wrong", "198.51.100.1")
    assert a.locked_for("198.51.100.1") > 0
    assert a.locked_for("198.51.100.2") == 0
    assert a.check("admin", "s3cret", "198.51.100.2")
    log = (tmp_path / "auth.log").read_text()
    assert log.count("Failed login for 'admin' from 198.51.100.1") == 5


def test_auth_proxy_header_must_be_an_ip(tmp_path):
    def req(headers, peer="10.0.0.2"):
        return SimpleNamespace(headers=headers, client=SimpleNamespace(host=peer))

    a = Auth(tmp_path, "admin", "x", trust_proxy=True)
    assert a.client_ip(req({"x-forwarded-for": "evil\nline"})) == "10.0.0.2"
    # the first X-Forwarded-For entry is the visitor's own text; the nearest proxy appends the real hop
    assert a.client_ip(req({"x-forwarded-for": "192.0.2.66, 198.51.100.4"})) == "198.51.100.4"
    assert a.client_ip(req({"x-real-ip": "198.51.100.5", "x-forwarded-for": "192.0.2.66"})) == "198.51.100.5"
    # CF-Connecting-IP counts only when the hop really is Cloudflare
    assert a.client_ip(req({"x-real-ip": "198.51.100.5", "cf-connecting-ip": "192.0.2.66"})) == "198.51.100.5"
    assert a.client_ip(req({"x-real-ip": "104.16.0.1", "cf-connecting-ip": "198.51.100.3"})) == "198.51.100.3"
    assert a.client_ip(req({"cf-connecting-ip": "198.51.100.3"}, peer="172.64.0.9")) == "198.51.100.3"
    assert a.client_ip(req({"x-real-ip": "198.51.100.5"}, peer="127.0.0.1")) == "198.51.100.5"
    # without TRUST_PROXY headers are ignored
    b = Auth(tmp_path, "admin", "x")
    assert b.client_ip(req({"x-real-ip": "198.51.100.5"})) == "10.0.0.2"


def test_auth_log_uses_configured_timezone(tmp_path):
    a = Auth(tmp_path, "admin", "x", tz=ZoneInfo("Pacific/Kiritimati"))  # UTC+14, never the host's zone
    a.check("admin", "nope", "198.51.100.1")
    stamp = (tmp_path / "auth.log").read_text()[:19]
    expected = datetime.now(ZoneInfo("Pacific/Kiritimati"))
    assert abs((datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S") - expected.replace(tzinfo=None)).total_seconds()) < 5


# ── fail2ban socket replies ──────────────────────────────────
def test_unpickler_builds_plain_data_and_remote_errors():
    assert _loads(pickle.dumps((0, [("Number of jail", 1), ("Jail list", "sshd")]))) == (0, [("Number of jail", 1), ("Jail list", "sshd")])
    err = _loads(pickle.dumps((1, KeyError("sshd"))))
    assert isinstance(err[1], RemoteError) and "sshd" in str(err[1])

    class Evil:
        def __reduce__(self):
            import os
            return (os.system, ("echo pwned",))
    with pytest.raises(pickle.UnpicklingError):
        _loads(pickle.dumps(Evil()))


# ── GeoIP ────────────────────────────────────────────────────
def test_geoip_lookup_with_local_files(tmp_path):
    mmdb_writer = pytest.importorskip("mmdb_writer")
    from netaddr import IPSet
    city = mmdb_writer.MMDBWriter(ip_version=4, database_type="DBIP-City-Lite")
    city.insert_network(IPSet(["8.8.8.0/24"]), {
        "city": {"names": {"en": "Mountain View"}}, "country": {"iso_code": "US", "names": {"en": "United States"}},
        "continent": {"names": {"en": "North America"}}, "location": {"latitude": 37.4, "longitude": -122.1},
        "subdivisions": [{"names": {"en": "California"}}]})
    city.to_db_file(str(tmp_path / "city.mmdb"))
    asn = mmdb_writer.MMDBWriter(ip_version=4, database_type="DBIP-ASN-Lite")
    asn.insert_network(IPSet(["8.8.8.0/24"]), {"autonomous_system_number": 15169,
                                               "autonomous_system_organization": "Google LLC"})
    asn.to_db_file(str(tmp_path / "asn.mmdb"))
    g = GeoIP(tmp_path, city_file=str(tmp_path / "city.mmdb"), asn_file=str(tmp_path / "asn.mmdb"))
    g.ensure(force_check=True)
    assert g.status["ok"] and g.version
    r = g.lookup("8.8.8.8")
    assert r["cc"] == "US" and r["city"] == "Mountain View" and r["region"] == "California"
    assert r["asn"] == 15169 and r["lat"] == pytest.approx(37.4)
    assert g.lookup("192.168.1.1") is None
    assert g.lookup("1.1.1.1") is None


# ── Cloudflare ───────────────────────────────────────────────
class _CFHandler(BaseHTTPRequestHandler):
    requests: list = []
    page_limit = 3

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _CFHandler.requests.append((self.headers.get("Authorization"), body))
        q = body["query"]
        if "settings" in q:
            data = {"viewer": {"zones": [{"settings": {"firewallEventsAdaptive": {
                "enabled": True, "maxDuration": 86400, "maxPageSize": 50, "notOlderThan": 86400 * 7}}}]}}
            payload = {"data": data, "errors": None}
        elif "clientASNDescription" in q:
            payload = {"data": None, "errors": [{"message": "unknown field \"clientASNDescription\""}]}
        else:
            now = int(time.time())
            rows = [{"datetime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 600 + i)), "action": "block",
                     "source": "firewallCustom", "clientIP": f"203.0.113.{i}", "clientCountryName": "US",
                     "clientAsn": "64500", "clientRequestPath": "/wp-login.php", "clientRequestQuery": "",
                     "userAgent": "zgrab"} for i in range(3)]
            payload = {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": rows}]}}, "errors": None}
        out = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def test_cloudflare_poll_adapts_and_dedupes(tmp_path):
    server = HTTPServer(("127.0.0.1", 0), _CFHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "d.db")
        cf = Cloudflare(db, "tok", ["zone123"], endpoint=f"http://127.0.0.1:{server.server_port}/graphql",
                        backfill_hours=2)
        n, ips = cf.poll()
        assert n == 3 and len(ips) == 3, cf.status
        assert cf.status["ok"]
        assert "clientASNDescription" not in " ".join(cf.fields)  # fell back to the basic field set
        assert cf.limits["zone123"]["page"] == 50
        assert all(r[0] == "Bearer tok" for r in _CFHandler.requests)
        n2, _ = cf.poll()  # overlapping window: same events are not stored twice
        assert n2 == 0
        assert db.one("SELECT COUNT(*) FROM cf_events")[0] == 3
        assert db.one("SELECT COUNT(*) FROM ips")[0] == 3
    finally:
        server.shutdown()
