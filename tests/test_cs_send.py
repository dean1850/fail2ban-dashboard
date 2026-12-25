"""fail2ban's bans passed on to CrowdSec (CROWDSEC_SEND_BANS)."""

import json
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

from app.config import load_settings
from app.crowdsec import CrowdSec, CrowdSecError, LapiClient, parse_duration
from app.cs_send import BATCH, FOREVER, LIFTS_PER_PASS, ban_alert, sent_ban
from app.db import Database
from app.queries import Queries
from test_api import client, login  # noqa: F401  (the fixture)
from test_crowdsec import POST, FakeSocket, alert

YEARS = f"{FOREVER}s"


class Lapi:
    """Does what CrowdSec's Local API does with the few requests the dashboard makes."""

    def __init__(self):
        self.items, self.allowed, self.reads = [], [], 0
        self.down = self.refuse = self.answer_lost = None  # an error message each

    def alerts(self, **q):
        if self.down:
            raise CrowdSecError(self.down)
        if "origin" in q:
            return []
        self.reads += 1
        now = time.time()
        return [{**a, "decisions": [{**d, "duration": f"{a['end'] - now:.0f}s"} for d in a["decisions"]]}
                for a in self.items if a["end"] > now or "has_active_decision" not in q]

    def add_alerts(self, alerts):
        if self.down or self.refuse:
            raise CrowdSecError(self.down or self.refuse)
        assert 0 < len(alerts) <= BATCH
        for a in json.loads(json.dumps(alerts)):
            self.add(a)
        if self.answer_lost:
            raise CrowdSecError(self.answer_lost)

    def add(self, a):
        n = len(self.items) + 1
        self.items.append({"created_at": a.get("stop_at"), **a, "id": n, "uuid": f"u{n}",
                           "end": time.time() + parse_duration(a["decisions"][0]["duration"])})

    def delete_decisions(self, ip, **only):
        if self.down:
            raise CrowdSecError(self.down)
        hit = [a for a in self.items if a["end"] > time.time() and a["source"]["value"] == ip
               and all({"scenario": a["scenario"], **a["decisions"][0]}[k] == v for k, v in only.items())]
        for a in hit:
            a["end"] = time.time()
        return len(hit)

    def allowlists(self):
        return [{"name": "home", "items": [{"value": v} for v in self.allowed]}]

    def metrics(self):
        return ""

    def refused(self):
        """What a blocker gets: who to refuse, and why."""
        return sorted((a["source"]["value"], a["scenario"]) for a in self.items if a["end"] > time.time())


class World:
    """fail2ban, CrowdSec and the dashboard between them, on a clock that moves only when told."""

    def __init__(self, path, monkeypatch):
        self.now, self.f2b, self.up = time.time(), {}, True
        monkeypatch.setattr(time, "time", lambda: self.now)
        self.db, self.lapi = Database(path), Lapi()
        self.restart()

    def restart(self, on=True):
        self.cs = CrowdSec(self.db, self.lapi, bans=self.read if on else None,
                           skip=lambda ip: "a private address" if ip.startswith("10.") else None)

    def read(self):
        return (self.now, {ip: list(b.values()) for ip, b in self.f2b.items() if b}) if self.up else None

    def ban(self, ip, jail="npm-401", lasts=None):
        self.f2b.setdefault(ip, {})[jail] = {"ip": ip, "jail": jail, "since": self.now, "permanent": lasts is None,
                                             "until": None if lasts is None else self.now + lasts}

    def unban(self, ip, jail="npm-401"):
        del self.f2b[ip][jail]

    def wait(self, seconds=30):
        """Let time pass, with a poll every 30 seconds."""
        for _ in range(0, seconds, 30):
            self.now += 30
            self.cs.poll()
        return [f"{ip} {why}" for ip, why in self.lapi.refused()]


@pytest.fixture
def world(tmp_path, monkeypatch):
    return World(tmp_path / "d.db", monkeypatch)


def test_the_alert_stays_private_and_is_recognised():
    now = 1798182000.0
    for until, duration in ((None, YEARS), (now + 3600, "3600s")):
        a = ban_alert("2001:db8::7", "npm-401", until, now)
        d = a["decisions"][0]
        assert sent_ban(a) == ("2001:db8::7", "npm-401") and d["duration"] == duration
        # these two keep it out of CrowdSec's community and out of fail2ban's crowdsec jail
        assert d["origin"] == "cscli" and a["remediation"] is False
    assert a["start_at"] == "2026-12-25T07:00:00Z"
    assert sent_ban(alert(1, "1.2.3.4")) is None and sent_ban({}) is None
    assert sent_ban({**a, "message": "manual 'ban' from 'admin'"}) is None  # by hand, with a similar reason


def test_bans_are_passed_on_and_lifted(world, caplog):
    caplog.set_level("INFO")
    world.ban("1.1.1.1"), world.ban("1.1.1.2", "sshd", 3600), world.ban("1.1.1.2", "npm-scan", 7200)
    world.ban("10.0.0.5"), world.ban("1.1.1.3", lasts=50)  # private, and as good as over
    assert world.wait() == ["1.1.1.1 fail2ban/npm-401", "1.1.1.2 fail2ban/npm-scan", "1.1.1.2 fail2ban/sshd"]
    assert [a["decisions"][0]["duration"] for a in world.lapi.items] == [YEARS, "3570s", "7170s"]
    assert len(world.lapi.items) == 3 and world.wait(300) and len(world.lapi.items) == 3  # each sent once
    assert world.cs.status["detail"].endswith("3 bans from fail2ban")
    assert "passed on 3 bans from fail2ban: 1.1.1.1 (npm-401), 1.1.1.2 (sshd), 1.1.1.2 (npm-scan)" in caplog.text
    # they are fail2ban's, so they don't count as CrowdSec's catches
    assert world.db.one("SELECT COUNT(*) FROM cs_alerts")[0] == 0 and world.cs.active_count() == 0
    assert [b["jail"] for b in world.cs.sender.bans_on("1.1.1.2")] == ["npm-scan", "sshd"]

    world.unban("1.1.1.1")
    assert "1.1.1.1 fail2ban/npm-401" in world.wait(60)  # it could have been a restart
    assert "1.1.1.1 fail2ban/npm-401" not in world.wait(60) and "lifted 1 ban from fail2ban: 1.1.1.1" in caplog.text
    world.unban("1.1.1.2", "sshd")
    assert world.wait(120) == ["1.1.1.2 fail2ban/npm-scan"]  # the other jail's ban stays
    world.now += 7200
    world.unban("1.1.1.2", "npm-scan")
    assert world.wait() == [] and world.cs.sender.count() == 0


def test_crowdsecs_own_bans_are_left_alone(world):
    world.lapi.add(alert(1, "1.1.1.1", age=0))
    world.lapi.add({**alert(2, "1.1.1.1", "manual 'ban' from 'admin'", age=0), "message": "by hand"})
    world.ban("1.1.1.1")
    assert len(world.wait()) == 3
    world.unban("1.1.1.1")
    assert world.wait(150) == ["1.1.1.1 crowdsecurity/http-probing", "1.1.1.1 manual 'ban' from 'admin'"]
    assert world.db.one("SELECT COUNT(*) FROM cs_alerts")[0] == 2


def test_what_crowdsec_caught_is_not_sent_back(world):
    world.lapi.add(alert(1, "1.1.1.1", age=0))
    world.ban("1.1.1.1", "crowdsec", 14400)  # through fail2ban's crowdsec jail
    assert world.wait(300) == ["1.1.1.1 crowdsecurity/http-probing"]
    world.ban("1.1.1.2", "crowdsec", 14400)  # the BAN button can use that jail too
    assert world.wait(60) == ["1.1.1.1 crowdsecurity/http-probing", "1.1.1.2 fail2ban/crowdsec"]
    world.ban("1.1.1.1", "sshd")  # caught by both
    assert "1.1.1.1 fail2ban/sshd" in world.wait() and "1.1.1.1 fail2ban/crowdsec" not in world.wait()


def test_restarting_fail2ban_changes_nothing(world):
    ips = [f"1.1.1.{i}" for i in range(20)]
    for ip in ips:
        world.ban(ip)
    assert len(world.wait()) == 20
    world.up = False  # its socket is gone, so nobody knows what is still banned
    world.f2b, held = {}, world.f2b
    assert len(world.wait(3600)) == 20
    world.up = True  # back, and still restoring its bans
    assert len(world.wait(600)) == 20
    world.f2b = held
    assert len(world.wait(3600)) == 20 and len(world.lapi.items) == 20
    world.f2b = {}  # really unbanned, all of them
    assert len(world.wait(600)) == 20 and world.wait(330) == []


def test_an_allowlisted_address_is_not_sent(world):
    world.lapi.allowed = ["1.1.1.0/24"]
    world.ban("1.1.1.1"), world.ban("2.2.2.2")
    assert world.wait(60) == ["2.2.2.2 fail2ban/npm-401"]
    world.lapi.allowed = []  # taken off the list again
    assert len(world.wait(660)) == 2


def test_a_new_end_replaces_the_ban(world):
    world.ban("1.1.1.1", lasts=3600)
    world.wait()
    world.ban("1.1.1.1", lasts=None)  # made permanent
    assert world.wait() == ["1.1.1.1 fail2ban/npm-401"] and world.lapi.items[-1]["decisions"][0]["duration"] == YEARS
    world.ban("1.1.1.1", lasts=7200)
    assert world.wait() == ["1.1.1.1 fail2ban/npm-401"] and world.lapi.items[-1]["decisions"][0]["duration"] == "7170s"


def test_a_lost_answer_does_not_send_twice(world, caplog):
    world.ban("1.1.1.1")
    world.lapi.answer_lost = "timed out"  # it did arrive
    world.wait()
    assert world.cs.send_error == "timed out" and world.cs.sender.count() == 0
    world.lapi.answer_lost = None
    assert world.wait() and len(world.lapi.items) == 1 and world.cs.sender.count() == 1 and world.cs.send_error is None

    world.ban("1.1.1.2")
    world.lapi.refuse = "HTTP 500"  # this one didn't
    world.wait(90)
    assert world.cs.send_error == "HTTP 500" and world.cs.status["ok"] and caplog.text.count("HTTP 500") == 1
    world.lapi.refuse = None
    assert len(world.wait()) == 2 and len(world.lapi.items) == 2 and world.cs.send_error is None


def test_a_ban_deleted_in_crowdsec_comes_back(world):
    world.ban("1.1.1.1")
    world.wait()
    world.lapi.delete_decisions("1.1.1.1")
    assert world.wait() == []  # not right away, or two dashboards could fight over it
    assert world.wait(300) == ["1.1.1.1 fail2ban/npm-401"]


def test_a_new_database_takes_over_what_was_sent(world, tmp_path):
    world.ban("1.1.1.1"), world.ban("1.1.1.2", lasts=3600)
    world.wait()
    world.db = Database(tmp_path / "new.db")
    world.restart()
    world.up = False  # at the start CrowdSec's list is often there before fail2ban's bans are
    world.wait()
    world.up = True
    world.cs.pass_on()
    assert len(world.wait()) == 2 and len(world.lapi.items) == 2  # still there, and not sent again
    world.unban("1.1.1.1")
    assert world.wait(150) == ["1.1.1.2 fail2ban/npm-401"]

    world.db = Database(tmp_path / "newer.db")
    world.restart()
    world.up = False
    world.wait()
    world.cs.clear("1.1.1.2")  # lifted in CrowdSec since its list was read, but fail2ban still has it
    world.up = True
    world.cs.pass_on()
    assert world.lapi.refused() == [("1.1.1.2", "fail2ban/npm-401")] and len(world.lapi.items) == 3


def test_an_unban_here_does_not_wait(world):
    world.ban("1.1.1.1"), world.ban("1.1.1.2")
    world.wait()
    before = world.read()  # fail2ban's bans as they were before the unban
    world.now += 1
    world.unban("1.1.1.1")
    world.cs.clear("1.1.1.1")
    assert world.lapi.refused() == [("1.1.1.2", "fail2ban/npm-401")]
    world.cs.sender.bans = lambda: before
    assert len(world.wait()) == 1  # an old reading must not bring it back
    world.cs.sender.bans = world.read
    world.ban("1.1.1.1")  # but a new ban does
    assert len(world.wait()) == 2
    world.unban("1.1.1.1")
    world.cs.sender.expedite("1.1.1.1")  # unbanned in one jail only: CrowdSec isn't cleared then
    assert len(world.wait()) == 1


def test_switched_off_it_takes_the_bans_back(world):
    world.lapi.add(alert(1, "1.1.1.1", age=0))
    for i in range(LIFTS_PER_PASS + 5):
        world.ban(f"1.1.{i // 250}.{i % 250}")
    assert len(world.wait()) == LIFTS_PER_PASS + 6
    assert len(world.lapi.items) == LIFTS_PER_PASS + 6
    world.restart(on=False)
    world.lapi.down = "no answer"
    world.wait()
    assert world.cs.sender.count() == LIFTS_PER_PASS + 5 and not world.cs._wake.is_set()
    world.lapi.down = None
    assert len(world.wait()) == 6 and world.cs._wake.is_set()  # the rest follows at once
    world.cs.pass_on()
    assert world.lapi.refused() == [("1.1.1.1", "crowdsecurity/http-probing")] and world.cs.sender.count() == 0
    assert "from fail2ban" not in world.wait() and "from fail2ban" not in world.cs.status["detail"]


def test_crowdsec_isnt_kept_busy_reading_a_long_list(world):
    read = world.lapi.alerts

    def slow(**q):
        world.now += 1  # seconds per list, as with thousands of bans on a small server
        return read(**q)
    world.cs.poll()
    world.lapi.alerts, world.lapi.reads = slow, 0
    world.ban("1.1.1.1")
    assert world.wait(30) and world.lapi.reads == 2  # the recent alerts, and the active ones
    world.ban("1.1.1.2")
    assert len(world.wait(60)) == 2 and world.lapi.reads == 2  # new bans don't wait for the next reading
    world.wait(30)
    assert world.lapi.reads == 4


def test_a_new_ban_is_passed_on_at_once(tmp_path):
    lapi, bans = Lapi(), {}
    cs = CrowdSec(Database(tmp_path / "d.db"), lapi, 600, bans=lambda: (time.time(), dict(bans)))

    def until(test):
        end = time.time() + 5
        while not test() and time.time() < end:
            time.sleep(0.01)
        assert test()
    cs.start()
    try:
        until(lambda: cs.status["ok"])
        reads = lapi.reads
        bans["1.1.1.1"] = [{"ip": "1.1.1.1", "jail": "sshd", "since": time.time(), "until": None, "permanent": True}]
        cs.wake()
        until(lambda: lapi.refused() == [("1.1.1.1", "fail2ban/sshd")])
        assert lapi.reads == reads  # without reading CrowdSec's alerts again
    finally:
        cs.stop()


def test_requests(tmp_path):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self):
            body = self.rfile.read(int(self.headers["Content-Length"] or 0))
            url = urlsplit(self.path)
            seen.append((self.command, url.path, dict(parse_qsl(url.query)), json.loads(body) if body else None))
            self.send_response(201 if url.path == "/v1/alerts" else 200)
            self.end_headers()
            self.wfile.write(json.dumps({"token": "t"} if url.path.endswith("/login") else
                                        ["12"] if self.command == "POST" else {"nbDeleted": "2"}).encode())
        do_POST = do_DELETE = answer

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        lapi, alerts = LapiClient(f"http://127.0.0.1:{server.server_port}", "u", "p"), [ban_alert("1.2.3.4", "sshd", None, 0)]
        lapi.add_alerts(alerts)
        assert lapi.delete_decisions("1.2.3.4", scenario="fail2ban/sshd", origin="cscli") == 2
    finally:
        server.shutdown()
        server.server_close()
    assert seen[1:] == [
        ("POST", "/v1/alerts", {}, alerts),
        ("DELETE", "/v1/decisions", {"value": "1.2.3.4", "scenario": "fail2ban/sshd", "origin": "cscli"}, None)]


def test_card_warnings_and_unban(client):  # noqa: F811
    login(client)
    col, lapi, now = client.collector, Lapi(), time.time()
    bans = [{"ip": "8.8.8.8", "jail": "sshd", "since": now, "until": None, "permanent": True}]

    def warnings(on=True, password="p"):
        settings = replace(col.settings, crowdsec_send_bans=on, crowdsec_password=password, crowdsec_url="http://crowdsec:8080")
        return " ".join(w for w in Queries(col.db, None, settings, col).warnings() if "fail2ban's bans" in w)
    col.ready.set()
    assert warnings(on=False) == "" and "needs CROWDSEC_PASSWORD" in warnings(password=None)
    assert "needs fail2ban's socket" in warnings()

    col.socket, col.crowdsec = FakeSocket(), CrowdSec(col.db, lapi, bans=col.current_bans)
    col.crowdsec.poll()
    assert col.current_bans() is None and lapi.items == []  # known from the log alone isn't enough
    col.socket.snapshot = lambda: {"time": now, "jails": [{"name": "sshd"}], "bans": list(bans)}
    col._last_socket = 0
    col.cycle()
    assert col.crowdsec._wake.is_set() and col.current_bans()[1]["8.8.8.8"][0]["jail"] == "sshd"
    lapi.refuse = "HTTP 500"
    col.crowdsec.poll()
    assert "didn't take fail2ban's bans: HTTP 500" in warnings()
    lapi.refuse = None
    col.crowdsec.poll()
    assert warnings() == "" and lapi.refused() == [("8.8.8.8", "fail2ban/sshd")]
    card = client.get("/api/ip/8.8.8.8").json()["crowdsec"]
    assert [b["jail"] for b in card["sent"]] == ["sshd"] and card["total"] == 0 and card["active_until"] is None
    assert client.get("/api/alerts").json()["total"] == 0
    assert client.get("/api/summary").json()["sources"]["crowdsec"]["sends_bans"] is True

    bans.clear()
    r = client.post("/api/ip/8.8.8.8/unban", json={"jail": None}, headers=POST).json()
    assert r["crowdsec_cleared"] == 1 and lapi.refused() == []
    col._last_socket = 0
    col.cycle(), col.crowdsec.poll()
    assert lapi.refused() == [] and client.get("/api/ip/8.8.8.8").json()["crowdsec"]["sent"] == []


def test_setting(monkeypatch):
    monkeypatch.delenv("CROWDSEC_SEND_BANS", raising=False)
    assert load_settings().crowdsec_send_bans is False
    monkeypatch.setenv("CROWDSEC_SEND_BANS", "true")
    assert load_settings().crowdsec_send_bans is True
