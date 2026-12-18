import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from app.collector import Collector
from app.config import load_settings
from app.db import Database
from app.main import create_app

TZ = ZoneInfo("Australia/Sydney")


def stamp(seconds_ago: float) -> str:
    return datetime.fromtimestamp(time.time() - seconds_ago, TZ).strftime("%Y-%m-%d %H:%M:%S")


class FakeGeo:
    enabled = True
    version = "fake-1"
    status = {"ok": True, "detail": "fake"}

    def ensure(self, force_check=False):
        pass

    def lookup(self, ip):
        table = {"8.8.8.8": ("US", "United States", 37.4, -122.1), "1.2.3.4": ("AU", "Australia", -33.8, 151.2),
                 "5.6.7.8": ("CN", "China", 39.9, 116.4)}
        if ip not in table:
            return None
        cc, country, lat, lon = table[ip]
        return {"cc": cc, "country": country, "city": "X", "region": None, "continent": None, "lat": lat, "lon": lon,
                "asn": 64500, "as_org": "Example Net"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    log = tmp_path / "fail2ban.log"
    lines = [
        f"{stamp(7200)},000 fail2ban.filter [1]: INFO    [sshd] Found 8.8.8.8 - {stamp(7200)}",
        f"{stamp(7100)},000 fail2ban.actions [1]: NOTICE  [sshd] Ban 8.8.8.8",
        f"{stamp(3600)},000 fail2ban.actions [1]: NOTICE  [sshd] Unban 8.8.8.8",
        f"{stamp(600)},000 fail2ban.filter [1]: INFO    [npm-jellyfin] Found 1.2.3.4 - {stamp(600)}",
        f"{stamp(500)},000 fail2ban.actions [1]: NOTICE  [npm-jellyfin] Ban 1.2.3.4",
        f"{stamp(499)},500 fail2ban.observer [1]: NOTICE  [npm-jellyfin] Increase Ban 1.2.3.4 (2 # 2h -> {stamp(-6700)})",
        f"{stamp(300)},000 fail2ban.filter [1]: INFO    [sshd] Found 5.6.7.8 - {stamp(300)}",
        f"{stamp(200)},000 fail2ban.actions [1]: NOTICE  [sshd] Ban 104.16.0.1",
    ]
    log.write_text("\n".join(lines) + "\n")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("F2B_LOG_FILE", str(log))
    monkeypatch.setenv("F2B_SOCKET_FILE", str(tmp_path / "missing.sock"))
    monkeypatch.setenv("NPM_LOG_PATH", str(tmp_path / "no-npm"))
    monkeypatch.setenv("TZ", "Australia/Sydney")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "pw")
    monkeypatch.setenv("HOME_LAT", "51.51")
    monkeypatch.setenv("HOME_LON", "-0.13")
    settings = load_settings()
    settings.data_dir.mkdir(parents=True)
    db = Database(settings.data_dir / "dashboard.db")
    collector = Collector(settings, db, geoip=FakeGeo())
    collector.rdns.enabled = False
    collector.cycle()
    app = create_app(settings, collector=collector, start_collector=False)
    with TestClient(app) as c:
        c.collector = collector
        yield c


def login(c):
    r = c.post("/api/login", json={"username": "admin", "password": "pw"}, headers={"X-Requested-With": "fetch"})
    assert r.status_code == 200
    return c


def test_auth_required(client):
    assert client.get("/api/summary").status_code == 401
    assert client.get("/api/session").json()["authenticated"] is False
    assert client.get("/api/health").status_code == 200
    assert client.get("/").status_code == 200  # the page itself loads (it shows the login screen)
    r = client.post("/api/login", json={"username": "admin", "password": "nope"}, headers={"X-Requested-With": "fetch"})
    assert r.status_code == 401
    r = client.post("/api/login", json={"username": "admin", "password": "pw"})
    assert r.status_code == 403  # CSRF header missing


def test_summary_and_active_bans(client):
    login(client)
    s = client.get("/api/summary?range=24h").json()
    k = s["kpis"]
    assert k["bans"] == 3 and k["failures"] == 3 and k["escalations"] == 1
    assert k["active_bans"] == 2  # 1.2.3.4 and the Cloudflare address; 8.8.8.8 was unbanned
    assert s["home"] == {"lat": 51.51, "lon": -0.13, "label": "HOME"}
    assert len(s["spark"]["bans"]) == 24 and sum(s["spark"]["bans"]) == 3
    assert any("Cloudflare" in w for w in s["warnings"])
    assert s["sources"]["socket"]["enabled"] is False
    assert s["sources"]["log"]["ok"] is True
    assert client.get("/api/session").json()["can_control"] is False


def test_log_derived_expiry(client):
    login(client)
    item = next(i for i in client.get("/api/ips?range=24h").json()["items"] if i["ip"] == "1.2.3.4")
    assert item["active"] and abs(item["ban_end"] - (time.time() + 6700)) < 5
    assert item["services"] == ["Jellyfin"] and item["attack_types"] == ["Brute force"]


def test_map_and_filters(client):
    login(client)
    m = client.get("/api/map?range=24h").json()
    assert {p["ip"] for p in m["points"]} == {"8.8.8.8", "1.2.3.4", "5.6.7.8"}
    assert m["unlocated"] == 1
    kinds = {p["ip"]: p["kind"] for p in m["points"]}
    assert kinds == {"8.8.8.8": "ban", "1.2.3.4": "ban", "5.6.7.8": "attempt"}

    r = client.get("/api/ips?range=24h&country=CN,AU").json()
    assert {i["ip"] for i in r["items"]} == {"1.2.3.4", "5.6.7.8"}
    # facets ignore their own filter: all countries stay selectable
    assert {c["cc"] for c in r["facets"]["countries"]} == {"US", "AU", "CN", "--"}
    r = client.get("/api/ips?range=24h&attack_type=Brute%20force&status=active").json()
    assert {i["ip"] for i in r["items"]} == {"1.2.3.4", "104.16.0.1"}
    r = client.get("/api/ips?range=24h&q=jellyfin").json()
    assert [i["ip"] for i in r["items"]] == ["1.2.3.4"]
    r = client.get("/api/ips?range=24h&sort=ip&order=asc").json()
    assert [i["ip"] for i in r["items"]][:2] == ["1.2.3.4", "5.6.7.8"]


def test_events(client):
    login(client)
    r = client.get("/api/events?range=24h").json()
    assert r["total"] == 5 and r["items"][0]["ip"] == "104.16.0.1"
    assert all(i["action"] != "Found" for i in r["items"])
    r = client.get("/api/events?range=24h&action=found&country=US").json()
    assert r["total"] == 1 and r["items"][0]["action"] == "Found" and r["items"][0]["cc"] == "US"
    r = client.get("/api/events?range=24h&service=Jellyfin").json()
    assert {i["action"] for i in r["items"]} == {"Ban", "Increase Ban"}
    r = client.get("/api/events?range=1h&ip=8.8.8.8").json()
    assert r["total"] == 0
    assert "facets" in r


def test_ip_detail(client):
    login(client)
    d = client.get("/api/ip/1.2.3.4").json()
    assert d["active"] and d["bans_active"][0]["jail"] == "npm-jellyfin"
    assert d["stats"]["bans"] == 1 and d["stats"]["failures"] == 1 and d["stats"]["escalations"] == 1
    assert d["timeline"][0]["type"] == "increase" and "2h" in d["timeline"][0]["detail"]
    assert d["geo"]["cc"] == "AU" and d["http"] is None and d["cloudflare"] is None
    assert d["can_control"] is False
    assert client.get("/api/ip/9.9.9.9").status_code == 404
    assert client.get("/api/ip/not-an-ip").status_code == 400
    assert client.get("/api/ip/104.16.0.1").json()["is_cloudflare"] is True


def test_analytics(client):
    login(client)
    a = client.get("/api/analytics?range=24h").json()
    assert a["bucket"] == 3600 and a["tz"] == "Australia/Sydney"
    assert a["totals"]["bans"] == 3 and a["totals"]["failures"] == 3
    assert sum(t["bans"] for t in a["timeline"]) == 3
    assert {x["name"] for x in a["by_service"]} >= {"SSH", "Jellyfin"}
    assert sum(c[2] for c in a["heatmap"]["cells"]) == 6
    for rng in ("1h", "7d", "30d", "90d", "1y", "all", "bogus"):
        assert client.get(f"/api/analytics?range={rng}").status_code == 200
        assert client.get(f"/api/summary?range={rng}").status_code == 200


def test_control_needs_socket(client):
    login(client)
    h = {"X-Requested-With": "fetch"}
    assert client.post("/api/ip/1.2.3.4/unban", json={"jail": None}, headers=h).status_code == 503
    assert client.post("/api/ip/1.2.3.4/unban", json={"jail": None}).status_code == 403
    assert client.post("/api/ban", json={"ip": "1.2.3.4", "jail": "sshd"}, headers=h).status_code == 503


def test_static_files_are_served(client):
    assert client.get("/js/main.js").status_code == 200
    assert client.get("/vendor/d3.min.js").status_code == 200
    assert client.get("/data/countries-50m.json").status_code == 200
    assert client.get("/../app/main.py").status_code == 404


def test_cloudflare_block_off_by_default(client):
    login(client)
    h = {"X-Requested-With": "fetch"}
    assert client.post("/api/ip/1.2.3.4/cf-block", headers=h).status_code == 503
    d = client.get("/api/ip/1.2.3.4").json()
    assert d["edge"] == {"enabled": False, "cloudflare_events": False, "f2b_action_jails": [],
                         "f2b_action_unban": None}
    s = client.get("/api/summary").json()
    assert s["sources"]["edge"]["enabled"] is False and s["kpis"]["edge_blocked"] is None


def test_cloudflare_block_endpoints(client, monkeypatch):
    from app import cf_block
    from app.cf_block import EdgeBlocker, MemoryAccessRules
    monkeypatch.setattr(cf_block, "REMOVE_GRACE", 0)
    col = client.collector
    rules = MemoryAccessRules()
    col.edge = EdgeBlocker(col.db, rules, [("zones", "z1")], "auto", active_fn=col.active_by_ip,
                           is_public=col.is_public, notify=col.notify)
    col.edge.reconcile(full=True)
    # 1.2.3.4 is banned; 104.16.0.1 is banned too but is a Cloudflare proxy address, so it is never blocked
    assert {rule["configuration"]["value"] for rule in rules.rules.values()} == {"1.2.3.4"}

    h = {"X-Requested-With": "fetch"}
    assert client.post("/api/ip/8.8.8.8/cf-block", headers=h).status_code == 401  # not logged in
    login(client)
    d = client.get("/api/ip/1.2.3.4").json()
    assert d["edge"]["blocked"] and d["edge"]["auto_jail"] == "npm-jellyfin" and d["edge"]["can_control"]
    assert any(t["type"] == "edge-block" for t in d["timeline"])
    items = {i["ip"]: i for i in client.get("/api/ips?range=24h").json()["items"]}
    assert items["1.2.3.4"]["edge_blocked"] and not items["8.8.8.8"]["edge_blocked"]
    s = client.get("/api/summary").json()
    assert s["kpis"]["edge_blocked"] == 1 and s["sources"]["edge"]["ok"]
    assert "1 IP blocked in 1 zone" in s["sources"]["edge"]["detail"]

    r = client.post("/api/ip/8.8.8.8/cf-block", headers=h)
    assert r.status_code == 200 and "Blocked 8.8.8.8" in r.json()["message"]
    assert client.get("/api/ip/8.8.8.8").json()["edge"]["manual"]
    assert client.post("/api/ip/104.16.0.1/cf-block", headers=h).status_code == 400
    assert client.post("/api/ip/8.8.8.8/cf-block").status_code == 403  # CSRF header missing

    r = client.post("/api/ip/1.2.3.4/cf-unblock", headers=h).json()
    assert r["kept"] and "still banned" in r["message"]
    r = client.post("/api/ip/8.8.8.8/cf-unblock", headers=h).json()
    assert r["removed"] == 1 and not client.get("/api/ip/8.8.8.8").json()["edge"]["blocked"]


def test_fail2ban_cloudflare_action_detected(client):
    """A jail running fail2ban's own cloudflare-token action changes the card and the warnings,
    according to what its unban command does."""
    col = client.collector
    now = time.time()
    jail = {"name": "npm-jellyfin", "bantime": 3600, "actions": ["iptables-allports", "cloudflare-token"],
            "cloudflare_unban": {"cloudflare-token": "unfiltered"},
            "currently_failed": 0, "total_failed": 1, "currently_banned": 1, "total_banned": 1}
    col.snapshot = {"time": now, "bans": [
        {"jail": "npm-jellyfin", "ip": "1.2.3.4", "since": now - 500, "until": now + 3000, "permanent": False}],
        "jails": [jail, {"name": "sshd", "bantime": 600, "actions": ["iptables-multiport"], "cloudflare_unban": {},
                         "currently_failed": 0, "total_failed": 0, "currently_banned": 0, "total_banned": 0}]}
    col._refresh_active()
    login(client)

    def cf_warnings():
        col.seq += 1  # the summary is cached per update
        return [w for w in client.get("/api/summary").json()["warnings"] if "Cloudflare action" in w]

    # fail2ban 1.1.0's unban (no -G) can delete the wrong rule
    [msg] = cf_warnings()
    assert "fixed in fail2ban 1.1.1" in msg and "npm-jellyfin" in msg and "SETUP-GUIDE" in msg
    edge = client.get("/api/ip/1.2.3.4").json()["edge"]
    assert edge["f2b_action_jails"] == ["npm-jellyfin"] and edge["f2b_action_unban"] == "unfiltered"
    assert not edge["enabled"]
    jails = {j["name"]: j for j in client.get("/api/jails").json()["jails"]}
    assert jails["npm-jellyfin"]["cloudflare_unban"] == {"cloudflare-token": "unfiltered"}

    # unban switched off: unbanned addresses stay blocked at Cloudflare
    jail["cloudflare_unban"] = {"cloudflare-token": "off"}
    [msg] = cf_warnings()
    assert "switched off" in msg and "npm-jellyfin" in msg
    assert client.get("/api/ip/1.2.3.4").json()["edge"]["f2b_action_unban"] == "off"

    # a filtered unban (fail2ban 1.1.1, LinuxServer.io's copy, or the guide's fix): nothing to warn about,
    # whatever the fail2ban version says
    col.socket.version = "1.1.0"
    jail["cloudflare_unban"] = {"cloudflare-token": "fixed"}
    assert cf_warnings() == []
    assert client.get("/api/ip/1.2.3.4").json()["edge"]["f2b_action_unban"] == "fixed"

    # CF_BLOCK on as well: bans would go to Cloudflare twice
    from app.cf_block import EdgeBlocker, MemoryAccessRules
    col.edge = EdgeBlocker(col.db, MemoryAccessRules(), [("zones", "z1")], "auto", active_fn=col.active_by_ip,
                           is_public=col.is_public, notify=col.notify)
    [msg] = cf_warnings()
    assert "Use one" in msg and "1.1.1" not in msg
