"""End-to-end test against a real fail2ban server.

Skipped unless F2B_SRC points at a fail2ban source checkout, for example:

    git clone --depth 1 https://github.com/fail2ban/fail2ban /tmp/f2b
    F2B_SRC=/tmp/f2b python -m pytest tests/test_real_fail2ban.py

It starts fail2ban with a throwaway config (dummy action, nothing touches the firewall),
makes it ban an address, then checks that the dashboard reads the ban from the log and the
socket, and can unban and ban through its API.
"""

import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from app.collector import Collector
from app.config import load_settings
from app.db import Database
from app.f2b_socket import F2BSocket
from app.main import create_app

F2B_SRC = os.environ.get("F2B_SRC")
pytestmark = pytest.mark.skipif(not F2B_SRC or not Path(F2B_SRC, "bin", "fail2ban-client").exists(),
                                reason="set F2B_SRC to a fail2ban source checkout to run")

TZ_NAME = "Australia/Sydney"
TZ = ZoneInfo(TZ_NAME)
CSRF = {"X-Requested-With": "fetch"}


def _client(conf: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=F2B_SRC, TZ=TZ_NAME)
    return subprocess.run([sys.executable, str(Path(F2B_SRC, "bin", "fail2ban-client")), "-c", str(conf), *args],
                          env=env, capture_output=True, text=True, timeout=60)


def _fail(auth_log: Path, ip: str, times: int) -> None:
    now = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")
    with auth_log.open("a") as fh:
        for _ in range(times):
            fh.write(f"{now} fail2ban-dashboard: Failed login for 'admin' from {ip}\n")


def _wait(predicate, timeout: float = 15.0):
    end = time.time() + timeout
    while time.time() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.3)
    raise AssertionError("timed out waiting for fail2ban")


@pytest.fixture
def f2b(tmp_path):
    conf = tmp_path / "conf"
    run = tmp_path / "run"
    logs = tmp_path / "logs"
    run.mkdir()
    logs.mkdir()
    # the stock config gives us paths-*.conf, filter.d and action.d
    subprocess.run(["cp", "-r", str(Path(F2B_SRC, "config")), str(conf)], check=True)
    (conf / "fail2ban.local").write_text(
        "[Definition]\nloglevel = INFO\n"
        f"logtarget = {logs / 'fail2ban.log'}\nsocket = {run / 'fail2ban.sock'}\n"
        f"pidfile = {run / 'fail2ban.pid'}\ndbfile = {run / 'fail2ban.sqlite3'}\n")
    (conf / "filter.d" / "dashtest.conf").write_text(
        "[Definition]\nfailregex = ^.* Failed login for '\\S*' from <HOST>$\nignoreregex =\n"
        "datepattern = ^%%Y-%%m-%%d %%H:%%M:%%S\n")
    (conf / "jail.local").write_text(
        "[DEFAULT]\nbackend = polling\nbanaction = dummy\nbanaction_allports = dummy\n"
        "[sshd]\nenabled = false\n"
        "[dashtest]\nenabled = true\nfilter = dashtest\n"
        f"logpath = {logs / 'auth.log'}\nmaxretry = 3\nfindtime = 600\nbantime = 600\n"
        f"bantime.increment = true\naction = dummy[target={run / 'fail2ban.dummy'}]\n")
    (logs / "auth.log").touch()
    started = _client(conf, "-vv", "-x", "start")
    assert started.returncode == 0, started.stdout + started.stderr
    try:
        yield {"conf": conf, "socket": run / "fail2ban.sock", "log": logs / "fail2ban.log", "auth": logs / "auth.log",
               "tmp": tmp_path}
    finally:
        _client(conf, "stop")


def test_socket_reads_real_bans(f2b):
    sock = F2BSocket(f2b["socket"], TZ)
    _wait(sock.exists)
    assert sock.ping()
    assert sock.jails() == ["dashtest"]
    _fail(f2b["auth"], "203.0.113.50", 4)
    snap = _wait(lambda: (s := sock.snapshot()) and s["bans"] and s)
    ban = snap["bans"][0]
    assert ban["jail"] == "dashtest" and ban["ip"] == "203.0.113.50"
    assert ban["until"] - ban["since"] == 600 and not ban["permanent"]
    assert abs(ban["since"] - time.time()) < 30
    jail = snap["jails"][0]
    assert jail["bantime"] == 600 and jail["currently_banned"] == 1 and jail["total_failed"] >= 3
    assert jail["actions"] == ["dummy"]

    # permanent bans are reported as such; entries that aren't IP addresses are left out
    sock.send("set", "dashtest", "bantime", "-1")
    assert sock.ban("2001:db8::7", "dashtest") == 1
    sock.send("set", "dashtest", "banip", "not-an-ip")
    bans = {b["ip"]: b for b in sock.snapshot()["bans"]}
    assert bans["2001:db8::7"]["permanent"] and bans["2001:db8::7"]["until"] is None
    assert "not-an-ip" not in bans


def test_dashboard_api_against_real_fail2ban(f2b, monkeypatch):
    sock = F2BSocket(f2b["socket"], TZ)
    _wait(sock.exists)
    _fail(f2b["auth"], "203.0.113.60", 3)
    _wait(lambda: sock.snapshot()["bans"])
    _wait(lambda: "Ban 203.0.113.60" in f2b["log"].read_text())

    monkeypatch.setenv("DATA_DIR", str(f2b["tmp"] / "data"))
    monkeypatch.setenv("F2B_LOG_FILE", str(f2b["log"]))
    monkeypatch.setenv("F2B_SOCKET_FILE", str(f2b["socket"]))
    monkeypatch.setenv("NPM_LOG_PATH", str(f2b["tmp"] / "no-npm"))
    monkeypatch.setenv("TZ", TZ_NAME)
    monkeypatch.setenv("DASHBOARD_PASSWORD", "pw")
    monkeypatch.setenv("GEOIP_ENABLED", "false")
    monkeypatch.setenv("RDNS_ENABLED", "false")
    settings = load_settings()
    settings.data_dir.mkdir(parents=True)
    collector = Collector(settings, Database(settings.data_dir / "dashboard.db"))
    collector.is_public = lambda ip: True  # documentation addresses stand in for real attackers
    collector.cycle()
    app = create_app(settings, collector=collector, start_collector=False)
    with TestClient(app) as c:
        assert c.post("/api/login", json={"username": "admin", "password": "pw"}, headers=CSRF).status_code == 200
        summary = c.get("/api/summary").json()
        assert summary["kpis"]["active_bans"] == 1
        assert summary["sources"]["socket"]["ok"] is True
        detail = c.get("/api/ip/203.0.113.60").json()
        assert detail["active"] and detail["bans_active"][0]["jail"] == "dashtest"
        assert detail["bans_active"][0]["until"] is not None and detail["bans_active"][0]["source"] == "socket"

        r = c.post("/api/ip/203.0.113.60/unban", json={"jail": "dashtest"}, headers=CSRF)
        assert r.status_code == 200 and r.json()["count"] == 1
        assert sock.snapshot()["bans"] == []
        _wait(lambda: "Unban 203.0.113.60" in f2b["log"].read_text())
        collector.cycle()
        assert c.get("/api/summary").json()["kpis"]["active_bans"] == 0
        actions = [e["action"] for e in c.get("/api/events?ip=203.0.113.60&action=ban,unban").json()["items"]]
        assert "Unban" in actions and "Ban" in actions

        r = c.post("/api/ip/203.0.113.60/unban", json={"jail": "dashtest"}, headers=CSRF)
        assert r.status_code == 200 and r.json()["count"] == 0

        r = c.post("/api/ban", json={"ip": "198.51.100.9", "jail": "dashtest"}, headers=CSRF)
        assert r.status_code == 200 and r.json()["count"] == 1
        assert c.post("/api/ban", json={"ip": "198.51.100.9", "jail": "nope"}, headers=CSRF).status_code == 400
        assert c.post("/api/ban", json={"ip": "bad", "jail": "dashtest"}, headers=CSRF).status_code == 400
        collector.cycle()
        assert c.get("/api/summary").json()["kpis"]["active_bans"] == 1

        # permanent in a jail whose bans end: banned again when the ban is gone, until UNBAN
        ip = "198.51.100.77"
        r = c.post("/api/ban", json={"ip": ip, "permanent": True}, headers=CSRF)
        assert r.status_code == 200 and "permanently" in r.json()["message"]

        def cycle():
            collector._last_socket = 0
            collector.cycle()
            return {b["ip"] for b in sock.snapshot()["bans"]}
        assert ip in cycle()
        ban = _wait(lambda: (collector.cycle(), c.get(f"/api/ip/{ip}").json().get("bans_active"))[1])[0]
        assert ban["permanent"] and ban["until"] is None
        assert sock.unban(ip) == 1  # as if it ran out
        assert ip in cycle()
        assert c.post(f"/api/ip/{ip}/unban", json={"jail": None}, headers=CSRF).json()["count"] == 1
        assert ip not in cycle()
