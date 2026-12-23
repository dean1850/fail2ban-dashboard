"""Blocking at Cloudflare: the IP Access Rules client against a fake Cloudflare, and the sync logic."""

import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import cf_block
from app.cf_block import (NOTE_PREFIX, AccessRulesAPI, CloudflareAPIError, EdgeBlocker, MemoryAccessRules,
                          parse_note, rule_ip)
from app.config import load_settings
from app.db import Database
from app.npm_logs import NPMLogs

Z1, Z2 = ("zones", "zone-one"), ("zones", "zone-two")


class FakeCloudflare:
    """Just enough of api.cloudflare.com/client/v4/.../firewall/access_rules/rules."""

    def __init__(self):
        self.rules: dict[str, dict] = {}  # id -> rule (with "_scope")
        self.calls: list[tuple] = []
        self.auth_fail = False
        self.n = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, payload):
                out = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def _route(self):
                url = urllib.parse.urlparse(self.path)
                parts = url.path.strip("/").split("/")
                # client/v4/<kind>/<id>/firewall/access_rules/rules[/<rule>]
                assert parts[:2] == ["client", "v4"] and parts[4:7] == ["firewall", "access_rules", "rules"], parts
                return (parts[2], parts[3]), (parts[7] if len(parts) > 7 else None), urllib.parse.parse_qs(url.query)

            def _check(self, method):
                fake.calls.append((method, self.path, self.headers.get("Authorization")))
                if fake.auth_fail:
                    self._send(403, {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
                    return False
                return True

            def do_GET(self):
                if not self._check("GET"):
                    return
                scope, _, q = self._route()
                rules = [r for r in fake.rules.values() if r["_scope"] == scope]
                if q.get("configuration.target", ["ip"])[0] not in ("ip", "ip_range", "asn", "country"):
                    # Cloudflare's list filter has no "ip6" target
                    self._send(400, {"success": False, "errors": [{"code": 10001, "message": "bad target"}]})
                    return
                if "configuration.value" in q:
                    rules = [r for r in rules if r["configuration"]["value"] == q["configuration.value"][0]]
                page, per = int(q.get("page", ["1"])[0]), int(q.get("per_page", ["20"])[0])
                chunk = rules[(page - 1) * per: page * per]
                pages = max(1, -(-len(rules) // per))
                self._send(200, {"success": True, "errors": [], "result": [fake.public(r) for r in chunk],
                                 "result_info": {"page": page, "per_page": per, "total_pages": pages,
                                                 "total_count": len(rules)}})

            def do_POST(self):
                if not self._check("POST"):
                    return
                scope, _, _ = self._route()
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                value = body["configuration"]["value"]
                if any(r["_scope"] == scope and r["configuration"]["value"] == value for r in fake.rules.values()):
                    self._send(400, {"success": False, "errors": [
                        {"code": 10009, "message": "firewallaccessrules.api.duplicate_of_existing"}]})
                    return
                rule = fake.add(scope, value, body["mode"], body.get("notes", ""), body["configuration"]["target"])
                self._send(200, {"success": True, "errors": [], "result": fake.public(rule)})

            def do_DELETE(self):
                if not self._check("DELETE"):
                    return
                scope, rule_id, _ = self._route()
                rule = fake.rules.get(rule_id)
                if rule is None or rule["_scope"] != scope:
                    self._send(404, {"success": False, "errors": [{"code": 10001, "message": "not_found"}]})
                    return
                del fake.rules[rule_id]
                self._send(200, {"success": True, "errors": [], "result": {"id": rule_id}})

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}/client/v4"

    def add(self, scope, value, mode="block", notes="", target=None):
        self.n += 1
        rule = {"id": f"r{self.n:04d}", "mode": mode, "notes": notes, "_scope": scope,
                "configuration": {"target": target or ("ip6" if ":" in value else "ip"), "value": value}}
        self.rules[rule["id"]] = rule
        return rule

    @staticmethod
    def public(rule):
        return {k: v for k, v in rule.items() if not k.startswith("_")}

    def values(self, scope):
        return sorted(r["configuration"]["value"] for r in self.rules.values() if r["_scope"] == scope)


@pytest.fixture
def cf(monkeypatch):
    monkeypatch.setattr(cf_block, "MIN_INTERVAL", 0)
    fake = FakeCloudflare()
    yield fake
    fake.server.shutdown()


def make(tmp_path, fake, active, **kw):
    db = Database(tmp_path / "d.db")
    opts = dict(policy="auto", mode="block", is_public=lambda ip: not ip.startswith(("10.", "192.168.")))
    opts.update(kw)
    return db, EdgeBlocker(db, AccessRulesAPI("tok", base=fake.base), [Z1, Z2], active_fn=lambda: active, **opts)


def ban(jail="npm-401"):
    return [{"jail": jail, "since": time.time(), "until": None, "permanent": True}]


def test_api_client_roundtrip_and_pagination(cf, monkeypatch):
    monkeypatch.setattr(cf_block, "PER_PAGE", 2)
    api = AccessRulesAPI("tok", base=cf.base)
    made = [api.create(Z1, ip, "block", f"{NOTE_PREFIX}: sshd") for ip in ("203.0.113.1", "203.0.113.2", "2001:db8::7")]
    assert made[2]["configuration"] == {"target": "ip6", "value": "2001:db8::7"}
    assert len(api.list_rules(Z1)) == 3  # two pages
    assert api.list_rules(Z2) == []
    assert api.find(Z1, "203.0.113.2")["id"] == made[1]["id"]
    assert api.find(Z1, "2001:db8::7")["id"] == made[2]["id"]
    with pytest.raises(CloudflareAPIError) as dup:
        api.create(Z1, "203.0.113.1", "block", "x")
    assert dup.value.duplicate and not dup.value.auth
    api.delete(Z1, made[0]["id"])
    with pytest.raises(CloudflareAPIError) as gone:
        api.delete(Z1, made[0]["id"])
    assert gone.value.not_found
    assert all(c[2] == "Bearer tok" for c in cf.calls)
    assert any("/zones/zone-one/firewall/access_rules/rules" in c[1] for c in cf.calls)


def test_auto_blocks_follow_bans_with_guards(cf, tmp_path, monkeypatch):
    monkeypatch.setattr(cf_block, "REMOVE_GRACE", 0)
    active = {"203.0.113.7": ban(), "2001:db8::9": ban("npm-jellyfin"), "104.16.0.1": ban(),
              "10.1.2.3": ban(), "198.51.100.5": ban(), "198.51.100.77": ban("sshd")}
    import ipaddress
    db, edge = make(tmp_path, cf, active, ignore_networks=[ipaddress.ip_network("198.51.100.0/28")])
    edge.reconcile(full=True)
    want = ["198.51.100.77", "2001:db8::9", "203.0.113.7"]
    assert cf.values(Z1) == want and cf.values(Z2) == want
    assert all(r["notes"].startswith(NOTE_PREFIX) for r in cf.rules.values())
    assert edge.blocked_ips() == set(want) and edge.blocked_count() == 3
    assert edge.ineligible("104.16.0.1") == "one of Cloudflare's own proxy addresses"
    assert edge.ineligible("10.1.2.3") == "a private or reserved address"
    assert edge.ineligible("198.51.100.5") == "listed in IGNORE_IPS"
    assert edge.status["ok"] and "3 IPs blocked in 2 zones" in edge.status["detail"]

    # the ban ends: the rule goes; a rule someone made by hand in Cloudflare is never touched
    cf.add(Z1, "192.0.2.50", notes="my own rule")
    del active["203.0.113.7"]
    edge.reconcile()
    assert cf.values(Z1) == ["192.0.2.50", "198.51.100.77", "2001:db8::9"]
    detail = edge.detail("203.0.113.7")
    assert not detail["blocked"] and not detail["wanted"]
    tl = edge.timeline("203.0.113.7")
    assert [t["type"] for t in sorted(tl, key=lambda t: t["type"])] == ["edge-block", "edge-unblock"]
    assert "2 zones" in tl[0]["detail"]


def test_jail_filter_and_grace_period(cf, tmp_path):
    active = {"203.0.113.7": ban("sshd"), "203.0.113.8": ban("npm-401")}
    db, edge = make(tmp_path, cf, active, jails=["npm-401"])
    edge.reconcile()
    assert cf.values(Z1) == ["203.0.113.8"]
    assert edge.detail("203.0.113.7")["auto_jail"] is None
    # a fail2ban restart unbans and restores: the block survives a short gap
    active.clear()
    edge.reconcile()
    assert cf.values(Z1) == ["203.0.113.8"] and edge.detail("203.0.113.8")["removing"]
    active["203.0.113.8"] = ban("npm-401")
    edge.reconcile()
    assert cf.values(Z1) == ["203.0.113.8"] and not edge.detail("203.0.113.8")["removing"]
    # an unban from the dashboard skips the grace period
    active.clear()
    edge.expedite("203.0.113.8")
    edge.reconcile()
    assert cf.values(Z1) == []


def test_existing_rule_is_adopted_or_left_alone(cf, tmp_path, monkeypatch):
    monkeypatch.setattr(cf_block, "REMOVE_GRACE", 0)
    cf.add(Z1, "203.0.113.20", notes="Fail2Ban npm-401")  # what fail2ban's cloudflare-token action writes
    cf.add(Z2, "203.0.113.20", mode="whitelist", notes="my phone")
    active = {"203.0.113.20": ban()}
    db, edge = make(tmp_path, cf, active)
    edge.reconcile()
    d = edge.detail("203.0.113.20")
    assert d["foreign"] and d["blocked"] and d["allowed_by_rule"] and d["scopes"] == 1
    assert d["foreign_note"] in ("Made by fail2ban's own Cloudflare action (jail npm-401)",
                                 "A rule you made in Cloudflare")
    assert cf_block.foreign_note("Fail2Ban npm-401") == "Made by fail2ban's own Cloudflare action (jail npm-401)"
    assert cf_block.foreign_note("my phone") == "A rule you made in Cloudflare"
    active.clear()
    edge.reconcile()
    assert len(cf.rules) == 2  # neither rule was ours, so both stay
    assert not edge.detail("203.0.113.20")["blocked"]


def test_full_sync_restores_deleted_rules_and_removes_orphans(cf, tmp_path, monkeypatch):
    monkeypatch.setattr(cf_block, "REMOVE_GRACE", 0)
    active = {"203.0.113.30": ban()}
    db, edge = make(tmp_path, cf, active)
    edge.reconcile(full=True)
    # someone deletes our rule in Cloudflare's dashboard; a leftover of ours exists for an IP no longer banned
    victim = next(r["id"] for r in cf.rules.values() if r["_scope"] == Z1)
    del cf.rules[victim]
    cf.add(Z2, "198.51.100.200", notes=f"{NOTE_PREFIX}: sshd")
    edge.reconcile(full=True)
    assert cf.values(Z1) == ["203.0.113.30"] and cf.values(Z2) == ["203.0.113.30"]
    notes = [t["detail"] for t in edge.timeline("203.0.113.30") if t["type"] == "edge-unblock"]
    assert notes and "Deleted in Cloudflare" in notes[0]


def test_mode_change_replaces_our_rules(cf, tmp_path):
    active = {"203.0.113.40": ban()}
    db, edge = make(tmp_path, cf, active)
    edge.reconcile()
    edge.mode = "managed_challenge"
    edge.reconcile()
    assert {r["mode"] for r in cf.rules.values()} == {"managed_challenge"} and len(cf.rules) == 2


def test_manual_block_and_unblock(cf, tmp_path, monkeypatch):
    monkeypatch.setattr(cf_block, "REMOVE_GRACE", 0)
    active = {"203.0.113.50": ban()}
    db, edge = make(tmp_path, cf, active)
    r = edge.block("192.0.2.9", "admin")
    assert r["blocked"] == 2 and cf.values(Z1) == ["192.0.2.9"]
    assert all("manual" in x["notes"] for x in cf.rules.values())
    assert edge.detail("192.0.2.9")["manual"]
    with pytest.raises(ValueError):
        edge.block("104.16.0.1")
    # still banned by fail2ban: unblocking by hand keeps the automatic block
    edge.block("203.0.113.50")
    kept = edge.unblock("203.0.113.50")
    assert kept["kept"] and kept["jail"] == "npm-401"
    assert "203.0.113.50" in cf.values(Z1)
    gone = edge.unblock("192.0.2.9")
    assert gone["removed"] == 2 and "192.0.2.9" not in cf.values(Z1)
    # manual policy: fail2ban bans are not copied, and leftover automatic blocks go
    edge.policy = "manual"
    edge.reconcile()
    assert cf.values(Z1) == []


def test_auth_error_is_reported(cf, tmp_path):
    active = {"203.0.113.60": ban()}
    db, edge = make(tmp_path, cf, active)
    cf.auth_fail = True
    with pytest.raises(CloudflareAPIError) as err:
        edge.reconcile()
    assert err.value.auth
    edge._failed(err.value)
    assert edge.auth_error and not edge.status["ok"]
    with pytest.raises(CloudflareAPIError):
        edge.block("203.0.113.61")


def test_memory_rules_and_notes():
    m = MemoryAccessRules()
    r = m.create(Z1, "2001:db8::1", "block", f"{NOTE_PREFIX}: manual")
    assert rule_ip(r) == "2001:db8::1" and m.find(Z1, "2001:db8::1")["id"] == r["id"]
    with pytest.raises(CloudflareAPIError):
        m.create(Z1, "2001:db8::1", "block", "x")
    assert parse_note(f"{NOTE_PREFIX}: manual") == ("manual", None)
    assert parse_note(f"{NOTE_PREFIX}: npm-401") == ("auto", "npm-401")
    assert rule_ip({"configuration": {"target": "ip_range", "value": "203.0.113.0/24"}}) is None


def test_settings(monkeypatch):
    monkeypatch.setenv("CF_API_TOKEN", "t")
    monkeypatch.setenv("CF_ZONE_IDS", "a,b")
    monkeypatch.setenv("CF_BLOCK", "AUTO")
    monkeypatch.setenv("CF_BLOCK_MODE", "nonsense")
    monkeypatch.setenv("CF_BLOCK_JAILS", "NPM-401, sshd")
    s = load_settings()
    assert s.cf_block == "auto" and s.cf_block_mode == "block" and s.cf_block_jails == ["npm-401", "sshd"]
    assert s.cf_block_scopes == [("zones", "a"), ("zones", "b")] and s.cf_block_enabled
    monkeypatch.setenv("CF_ACCOUNT_ID", "acct")
    monkeypatch.setenv("CF_BLOCK_MODE", "managed_challenge")
    s = load_settings()
    assert s.cf_block_scopes == [("accounts", "acct")] and s.cf_block_mode == "managed_challenge"
    monkeypatch.setenv("CF_API_TOKEN", "")
    assert not load_settings().cf_block_enabled
    monkeypatch.setenv("CF_BLOCK", "maybe")
    assert load_settings().cf_block == "off"


def test_npm_cloudflare_share_ignores_lan_clients(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    line = ('[17/Dec/2026:13:05:10 +1100] - 401 401 - POST https ha.example.com "/auth/login" [Client {ip}] '
            '[Length 12] [Gzip -] [Sent-to 192.168.10.20] "curl/8" "-"')
    rows = [line.format(ip="192.168.1.20")] * 400 + [line.format(ip="172.70.9.9")] * 60
    (logs / "proxy-host-1_access.log").write_text("\n".join(rows) + "\n")
    npm = NPMLogs(Database(tmp_path / "d.db"), logs)
    npm.poll()
    assert npm.cloudflare_share == 1.0  # LAN traffic no longer hides it
    assert "Cloudflare addresses" in npm.status["detail"]
    (logs / "proxy-host-1_access.log").write_text("\n".join([line.format(ip="8.8.8.8")] * 80) + "\n")
    fine = NPMLogs(Database(tmp_path / "e.db"), logs)
    fine.poll()
    assert fine.cloudflare_share == 0 and "visitor IPs look right" in fine.status["detail"]


def test_worker_thread_syncs_after_the_first_cycle(cf, tmp_path):
    active = {"203.0.113.70": ban()}
    ready = threading.Event()
    db, edge = make(tmp_path, cf, active)
    edge.ready_fn = ready.is_set
    edge.start()
    try:
        time.sleep(0.3)
        assert cf.rules == {}  # waits until the collector has read the log once
        ready.set()
        for _ in range(50):
            if len(cf.rules) == 2:
                break
            time.sleep(0.1)
        assert cf.values(Z1) == ["203.0.113.70"] and cf.values(Z2) == ["203.0.113.70"]
        assert edge.status["ok"]
    finally:
        edge.stop()


def test_rules_in_a_dropped_zone_are_removed(cf, tmp_path):
    active = {"203.0.113.80": ban()}
    db, edge = make(tmp_path, cf, active)
    edge.reconcile()
    assert len(cf.rules) == 2
    edge.scopes = [Z2]  # zone-one taken out of CF_ZONE_IDS
    edge.reconcile()
    assert cf.values(Z1) == [] and cf.values(Z2) == ["203.0.113.80"]
    assert edge.detail("203.0.113.80")["scopes"] == 1
