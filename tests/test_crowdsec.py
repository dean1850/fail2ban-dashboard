import json
import socket
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from app import cf_rules, report
from app.cf_block import CloudflareAPIError, MemoryAccessRules
from app.cf_rules import CloudflareRules
from app.classify import scenario_attack_type
from app.config import load_settings
from app.crowdsec import CrowdSec, CrowdSecError, LapiClient, parse_duration, parse_metrics, parse_time
from app.db import Database
from test_api import client, login  # noqa: F401  (the fixture)

POST = {"X-Requested-With": "fetch"}


def iso(age: float) -> str:
    return datetime.fromtimestamp(time.time() - age, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def alert(n, ip, scenario="crowdsecurity/http-probing", age=60, duration="3h59m0s"):
    meta = {"http_verb": "GET", "http_path": "/.env?api_key=SECRET", "http_status": "403",
            "http_user_agent": "curl/8", "target_fqdn": "app.example.com"}
    return {"id": n, "uuid": f"u{n}", "created_at": iso(age), "scenario": scenario, "events_count": 11, "message": "m",
            "source": {"scope": "Ip", "value": ip},
            "events": [{"timestamp": iso(age), "meta": [{"key": k, "value": v} for k, v in meta.items()]}],
            "decisions": [{"duration": duration, "origin": "crowdsec", "type": "ban", "value": ip}] if duration else []}


class FakeLapi:
    def __init__(self, alerts=(), listed=()):
        self.local, self.listed, self.deleted, self.fail = list(alerts), list(listed), [], None

    def alerts(self, **q):
        if self.fail:
            raise CrowdSecError(self.fail)
        if q.get("origin") == "CAPI":
            return [{"decisions": [{"value": v, "duration": "90h", "type": "ban", "origin": "CAPI", "scenario": "http:scan"}
                                   for v in self.listed]}]
        return [] if "origin" in q else self.local

    def allowlists(self):
        return [{"name": "home", "items": [{"value": "9.9.9.0/24", "description": "me"}]}]

    def delete_decisions(self, ip):
        if self.fail:
            raise CrowdSecError(self.fail)
        self.deleted.append(ip)
        return 1

    def metrics(self):
        return 'cs_info{version="v1.8.3-abc"} 1\ncs_filesource_hits_total{source="/logs/a.log"} 1.2e+03\n'


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "d.db")


def test_parsers():
    assert parse_duration("3h59m12.5s") == 14352.5
    assert parse_duration("-5m0s") == -300 and parse_duration("500ms") == 0.5 and parse_duration(None) == 0
    assert parse_time("2026-12-23T06:41:52Z") == parse_time("2026-12-23T17:41:52.123+11:00")
    assert parse_time("2026-12-23 06:41:52 +0000 UTC") == parse_time("2026-12-23T06:41:52Z")
    assert parse_time("nonsense") is None
    assert parse_metrics('# HELP x\ncs_a{b="c,d",e="f\\"g"} 3\ngo_x 1') == [("cs_a", {"b": "c,d", "e": 'f"g'}, 3.0)]


@pytest.mark.parametrize("name,kind", [
    ("crowdsecurity/http-probing", "Web scanning"), ("crowdsecurity/http-sensitive-files", "Web scanning"),
    ("LePresidente/http-generic-401-bf", "Brute force"), ("crowdsecurity/ssh-slow-bf", "Brute force"),
    ("crowdsecurity/http-crawl-non_statics", "Bad bots"), ("crowdsecurity/http-cve-2021-41773", "Exploit attempt"),
])
def test_scenario_attack_types(name, kind):
    assert scenario_attack_type(name) == kind


def test_alerts_are_kept_and_decisions_followed(db):
    lapi = FakeLapi([alert(1, "8.8.8.8"), alert(2, "1.2.3.4", duration=None)])
    cs = CrowdSec(db, lapi)
    assert cs.poll() and cs.status["ok"] and cs.active_count() == 1
    assert not cs.sync_alerts()  # nothing new
    lapi.local = []  # lifted in CrowdSec
    assert cs.sync_alerts() and cs.active_count() == 0
    assert db.one("SELECT COUNT(*) FROM cs_alerts")[0] == 2
    lapi.fail = "cannot connect (refused)"
    cs.poll()
    assert not cs.status["ok"] and "refused" in cs.status["detail"]


def test_blocklist_ranges_and_stopped(db):
    cs = CrowdSec(db, FakeLapi(listed=["5.5.5.5", "6.6.0.0/16"]))
    cs.poll()
    now = time.time()
    row = {"status": 403, "ts": now}
    cs.record_stopped([{**row, "ip": "5.5.5.5"}, {**row, "ip": "6.6.1.2"}, {**row, "ip": "7.7.7.7"},
                       {**row, "ip": "5.5.5.5", "status": 200}, {**row, "ip": "5.5.5.5", "ts": now - 9 * 3600}])
    assert db.one("SELECT SUM(n) FROM cs_stopped")[0] == 2
    assert CrowdSec(db, FakeLapi()).listing("5.5.5.5")["reason"] == "http:scan"  # survives a restart
    cs.clear("5.5.5.5")
    assert cs.listing("5.5.5.5") is None and cs.listing("6.6.1.2")


def test_client_logs_in_again_and_hides_the_password():
    seen = Counter()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, code, body):
            self.send_response(code)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_POST(self):
            assert self.headers["User-Agent"].count("/") == 1
            ok = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["password"] == "s3cret"
            seen["login"] += 1
            self.answer(200 if ok else 401, {"token": f"t{seen['login']}"} if ok else {"message": "bad"})

        def do_GET(self):
            if self.headers["Authorization"] != "Bearer t2":
                return self.answer(401, {"message": "expired"})
            self.answer(200, [parse_qs(urlsplit(self.path).query)])

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        assert LapiClient(url, "u", "s3cret").alerts(since="60s") == [{"limit": ["0"], "since": ["60s"]}]
        with pytest.raises(CrowdSecError) as exc:
            LapiClient(url, "u", "wr0ng").alerts()
        assert "CROWDSEC_PASSWORD" in str(exc.value) and "wr0ng" not in str(exc.value)
    finally:
        server.shutdown()


@pytest.mark.parametrize("code,body,said", [
    (404, "404 Not Found", "isn't CrowdSec's (HTTP 404)"),  # what its web UI answers
    (200, "<html>web ui</html>", "isn't CrowdSec's (unexpected reply)"),
    (200, "[]", "isn't CrowdSec's (unexpected reply)"),
    (401, '{"error": "Unauthorized"}', "isn't CrowdSec's (HTTP 401)"),
    (401, '{"code": 401, "message": "incorrect Username or Password"}', "AGENT_PASSWORD"),
    (502, "", "HTTP 502"),
])
def test_wrong_settings_are_explained(code, body, said):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(code)
            self.end_headers()
            self.wfile.write(body.encode())

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(CrowdSecError) as exc:
            LapiClient(f"http://127.0.0.1:{server.server_port}", "u", "s3cret").alerts()
    finally:
        server.shutdown()
        server.server_close()
    assert said in str(exc.value) and "s3cret" not in str(exc.value)
    with pytest.raises(CrowdSecError, match="no answer from 127.0.0.1 .*refused.*http://crowdsec:8080"):
        LapiClient(f"http://127.0.0.1:{server.server_port}", "u", "p").alerts()


def test_missing_docker_network_is_explained(monkeypatch):
    def unknown(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    with pytest.raises(CrowdSecError, match='can\'t find "crowdsec".*Docker network'):
        LapiClient("http://crowdsec:8080", "u", "p").alerts()
    with pytest.raises(CrowdSecError, match="CROWDSEC_URL isn't CrowdSec's"):
        LapiClient("http://:8080", "u", "p").alerts()


def test_older_crowdsec_without_allowlists(monkeypatch):
    lapi = LapiClient("http://crowdsec:8080", "u", "p")

    def answer(code):
        def call(*a, **k):
            raise CrowdSecError(f"HTTP {code}", code)
        return call
    monkeypatch.setattr(lapi, "call", answer(404))
    assert lapi.allowlists() == []
    monkeypatch.setattr(lapi, "call", answer(500))
    with pytest.raises(CrowdSecError):
        lapi.allowlists()


def test_connection_is_logged_once(db, caplog):
    caplog.set_level("INFO")
    lapi = FakeLapi()
    lapi.fail = "no answer"
    cs = CrowdSec(db, lapi)
    cs.poll(), cs.poll()
    lapi.fail = None
    cs.poll(), cs.poll()
    assert [r.message for r in caplog.records if r.name == "f2bd.crowdsec"] == ["CrowdSec: no answer", "CrowdSec: connected"]


def test_settings(monkeypatch):
    monkeypatch.delenv("CROWDSEC_URL", raising=False)
    monkeypatch.delenv("CROWDSEC_PASSWORD", raising=False)
    assert not load_settings().crowdsec_enabled and not load_settings().crowdsec_url
    monkeypatch.setenv("CROWDSEC_PASSWORD", "s3cret")  # the password alone is enough
    assert load_settings().crowdsec_enabled and load_settings().crowdsec_url == "http://crowdsec:8080"
    assert load_settings().crowdsec_metrics_url == "http://crowdsec:6060/metrics"
    monkeypatch.setenv("CROWDSEC_URL", "crowdsec:8080/")
    monkeypatch.setenv("CROWDSEC_PASSWORD", "s3cret")
    monkeypatch.setenv("CF_API_TOKEN", "t0ken")
    s = load_settings()
    assert s.crowdsec_enabled and s.crowdsec_url == "http://crowdsec:8080"
    assert s.crowdsec_metrics_url == "http://crowdsec:6060/metrics"
    assert "s3cret" not in repr(s) and "t0ken" not in repr(s)


def test_cloudflare_rules():
    api, zone, active = MemoryAccessRules(), ("zones", "z1"), {"1.1.1.2": []}
    api.create(zone, "1.1.1.1", "block", "Fail2Ban npm-401")
    api.create(zone, "1.1.1.2", "block", "Fail2Ban npm-401")
    api.create(zone, "1.1.1.3", "whitelist", "me")
    rules = CloudflareRules(api, [zone], lambda: active, lambda: True)
    rules.refresh()
    assert not any(r["leftover"] for r in rules.items())  # too new to call
    for r in api.rules.values():
        r["created_on"] = iso(3600)
    rules.refresh()
    assert [(r["ip"], r["leftover"], r["made_by"]) for r in rules.items()][0] == ("1.1.1.1", True, "fail2ban")
    assert sum(r["leftover"] for r in rules.items()) == 1
    rules.bans_known = lambda: False  # without the socket nobody can say
    assert not any(r["leftover"] for r in rules.items())
    rules.remove(rules.for_ip("1.1.1.1")["id"])
    assert len(api.rules) == 2
    with pytest.raises(KeyError):
        rules.remove("someone-elses")

    def refuse(_):
        raise CloudflareAPIError("Authentication error", 403)
    api.custom_rules = refuse
    rules.refresh()
    assert "Zone WAF › Read" in rules.custom_error and rules.error is None and len(rules.rules) == 2


def test_cloudflare_token_with_one_of_the_two_permissions(caplog):
    caplog.set_level("INFO")
    api, news = MemoryAccessRules(), []
    listed, mine = api.list_rules, [{"id": "c1", "action": "block", "description": "Old scanners", "expression": "x"}]

    def refuse(*_):
        raise CloudflareAPIError("Authentication error", 403, (10000,))

    def offline(*_):
        raise CloudflareAPIError("Cannot reach Cloudflare: timed out")
    api.list_rules, api.custom_rules = refuse, refuse
    rules = CloudflareRules(api, [("zones", "z1")], dict, lambda: True, notify=news.append)
    rules.refresh(), rules.refresh()
    assert "Firewall Services › Edit" in rules.error and "Zone WAF › Read" in rules.custom_error
    assert caplog.text.count("Cannot list") == 2 and len(news) == 1  # each said once

    api.custom_rules = lambda zone: mine  # Zone WAF was added, Firewall Services wasn't
    rules.refresh()
    assert "Firewall Services › Edit" in rules.error and "WAF" not in rules.error and rules.checked is None
    assert [r["name"] for r in rules.custom] == ["Old scanners"] and rules.custom_error is None
    assert "custom rules: 1 listed" in caplog.text and len(news) == 2

    api.list_rules, api.custom_rules = offline, refuse  # no connection says nothing about permissions
    rules.refresh()
    assert rules.error.startswith("Cannot reach") and rules.custom and rules.custom_error is None

    api.list_rules, api.custom_rules = listed, lambda zone: mine
    rules.refresh()
    assert rules.error is None and rules.checked and "IP access rules: 0 listed" in caplog.text

    account = CloudflareRules(api, [("accounts", "a1")], dict, lambda: True)
    account.refresh()
    assert account.checked and account.custom_checked is None  # custom rules belong to a domain


def test_cloudflare_token_without_the_permission(monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.setattr(cf_rules, "SETTLE_SECONDS", 0)
    api, asked, news = MemoryAccessRules(), [], []
    listed = api.list_rules

    def refuse(scope):
        asked.append(scope)
        raise CloudflareAPIError("Authentication error", 403, (10000,))
    api.list_rules = refuse
    rules = CloudflareRules(api, [("zones", "z1")], dict, lambda: True, notify=news.append)
    rules.start()
    try:
        deadline = time.time() + 5
        while not news and time.time() < deadline:
            time.sleep(0.01)
        for _ in range(3):  # every ban and unban wakes it
            rules.wake()
            time.sleep(0.05)
        assert len(asked) == 1 and rules.checked is None
        assert "Authentication error" in rules.error and "add Zone › Firewall Services › Edit" in rules.error
        rules.refresh()
        assert caplog.text.count("Cannot list") == 1 and len(news) == 1  # said once
        api.list_rules = listed  # the permission was added
        rules.refresh()
        assert rules.error is None and rules.checked and len(news) == 2 and "0 listed" in caplog.text
    finally:
        rules.stop()

    def offline(scope):
        raise CloudflareAPIError("Cannot reach Cloudflare: timed out")
    api.list_rules = offline
    rules.refresh()
    assert rules.error == "Cannot reach Cloudflare: timed out" and not rules.refused


def test_api(client):  # noqa: F811
    col = client.collector
    lapi = FakeLapi([alert(1, "1.2.3.4"), alert(2, "9.9.9.9", "crowdsecurity/http-crawl-non_statics", duration=None)],
                    ["5.5.5.5"])
    col.crowdsec = CrowdSec(col.db, lapi)
    col.crowdsec.poll()
    api = MemoryAccessRules()
    api.create(("zones", "z1"), "8.8.8.8", "block", "Fail2Ban sshd")
    col.cf_rules = CloudflareRules(api, [("zones", "z1")], col.active_by_ip, lambda: True)
    col.cf_rules.refresh()
    for path in ("/api/alerts", "/api/cf-rules", "/api/ip/1.2.3.4/report"):
        assert client.get(path).status_code == 401
    assert client.post("/api/ip/1.2.3.4/cs-clear", headers=POST).status_code in (401, 403)
    login(client)
    a = client.get("/api/alerts").json()
    assert a["total"] == 2 and {i["state"] for i in a["items"]} == {"active", "recorded"}
    assert client.get("/api/alerts?state=active&q=probing").json()["total"] == 1
    k = client.get("/api/summary").json()["kpis"]
    assert k["cs_alerts"] == 2 and k["cs_listed"] == 1 and k["cf_rules"] == 1
    card = client.get("/api/ip/9.9.9.9").json()["crowdsec"]
    assert card["allowlists"] == ["home"] and card["active_until"] is None
    assert client.get("/api/ip/5.5.5.5").json()["crowdsec"]["listing"]["reason"] == "http:scan"
    assert client.get("/api/analytics").json()["crowdsec"]["engine"]["version"] == "v1.8.3"
    assert "9.9.9.9" not in json.dumps(client.get("/api/map").json())  # recorded only: not on the map
    text = client.get("/api/ip/1.2.3.4/report").json()["text"]
    assert "http-probing" in text and "example.com" not in text and "SECRET" not in text
    assert client.post("/api/ip/1.2.3.4/cs-clear", headers=POST).json()["count"] == 1 and lapi.deleted == ["1.2.3.4"]
    rule = client.get("/api/cf-rules").json()["items"][0]
    assert client.post(f"/api/cf-rules/{rule['id']}/remove").status_code == 403  # no CSRF header
    assert client.post(f"/api/cf-rules/{rule['id']}/remove", headers=POST).json()["ok"] and not api.rules
    assert client.post(f"/api/cf-rules/{rule['id']}/remove", headers=POST).status_code == 404


class FakeSocket:
    version, status = "1.1.0", {"ok": True, "detail": ""}

    def exists(self):
        return True

    def unban(self, ip, jail=None):
        return 1


def test_unban_clears_crowdsec(client):  # noqa: F811
    login(client)
    col, lapi = client.collector, FakeLapi([alert(1, "1.2.3.4")])
    col.socket, col.crowdsec = FakeSocket(), CrowdSec(col.db, lapi)
    held = {"1.2.3.4": [{"jail": "crowdsec"}, {"jail": "sshd"}]}
    col.active_by_ip = lambda: held
    col.snapshot = {"time": time.time(), "jails": [{"name": "crowdsec"}, {"name": "sshd"}], "bans": []}

    def unban(jail):
        return client.post("/api/ip/1.2.3.4/unban", json={"jail": jail}, headers=POST).json()
    assert unban("sshd")["ok"] and lapi.deleted == []  # CrowdSec's own jail still holds it
    assert unban(None)["crowdsec_cleared"] == 1
    lapi.fail = "cannot connect"
    r = unban(None)
    assert r["ok"] and "CrowdSec still lists it" in r["message"]


def test_one_ban_button_prefers_a_jail_that_reaches_cloudflare(client):  # noqa: F811
    login(client)
    col, banned = client.collector, []
    col.socket = FakeSocket()
    col.socket.ban = lambda ip, jail: banned.append((ip, jail)) or 1
    cf = {"actions": ["iptables-allports", "cloudflare-token"], "cloudflare_unban": {"cloudflare-token": "fixed"}}
    jails = [{"name": "sshd", "bantime": -1, "actions": ["iptables"]}, {"name": "crowdsec", "bantime": 14400, **cf},
             {"name": "npm-401", "bantime": 3600, **cf}]
    col.snapshot = {"time": time.time(), "jails": jails, "bans": []}
    assert [o["jail"] for o in client.get("/api/ip/1.2.3.4").json()["ban_options"]] == ["npm-401", "crowdsec", "sshd"]
    jails[2]["bantime"] = -1  # a jail that never lets go is for the permanent button
    card = client.get("/api/ip/1.2.3.4").json()
    assert card["ban_options"][0]["jail"] == "crowdsec" and card["ban_forever"]["jail"] == "npm-401"
    assert client.post("/api/ban", json={"ip": "1.2.3.4", "permanent": True}, headers=POST).json()["jail"] == "npm-401"
    assert col.kept_bans() == {} and banned.pop()  # fail2ban keeps this one by itself
    jails[2]["bantime"] = 3600
    r = client.post("/api/ban", json={"ip": "1.2.3.4"}, headers=POST).json()
    assert r["cloudflare"] and "Cloudflare" in r["message"]
    r = client.post("/api/ban", json={"ip": "1.2.3.4", "jail": "sshd"}, headers=POST).json()
    assert not r["cloudflare"] and "Cloudflare" not in r["message"]
    assert banned == [("1.2.3.4", "npm-401"), ("1.2.3.4", "sshd")]


def test_report_masks_private_details():
    names = report.own_names(["music.home.example.org", "192.168.0.10:443", "localhost"])
    assert "example.org" in names and "org" not in names
    reqs = [{"ts": 1797500000 + i, "method": "GET", "status": 403, "ua": "bot https://music.home.example.org",
             "path": p} for i, p in enumerate([
                 "/a?token=abc", "/Items/0123456789abcdef0123456789abcdef/x", "/r/https://home.example.org/",
                 "/ip/192.168.0.10", "/ip/203.0.113.9"])]
    r = report.build("8.8.4.4", ["Web scanning"], [], ["http-probing"], reqs, [q["ts"] for q in reqs], 1, 0, names)
    for secret in ("example.org", "abc\n", "token", "0123456789abcdef", "192.168.0.10", "203.0.113.9"):
        assert secret not in r["text"]
    assert "8.8.4.4" in r["text"] and [c["id"] for c in r["categories"]] == [19, 21]
    many = [{**reqs[0], "path": f"/{'x' * 20}{i}"} for i in range(300)]
    long = report.build("8.8.4.4", [], [], [], many, [1.0], 0, 0, [])["text"]
    assert len(long) <= 1024 and "more)" in long


def test_full_analytics_for_the_csv_export(client):  # noqa: F811
    login(client)
    col = client.collector
    col.crowdsec = CrowdSec(col.db, FakeLapi([alert(i, f"9.9.8.{i}", f"x/scenario-{i}") for i in range(1, 31)]))
    col.crowdsec.poll()
    assert len(client.get("/api/analytics").json()["crowdsec"]["scenarios"]) == 15
    full = client.get("/api/analytics?full=true").json()
    assert len(full["crowdsec"]["scenarios"]) == 30 and full["totals"]["bans"] == 3
