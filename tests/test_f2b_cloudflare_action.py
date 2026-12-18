"""fail2ban's own cloudflare-token action, end to end.

Skipped unless F2B_SRC points at a fail2ban source checkout (see test_real_fail2ban.py). Runs a real
fail2ban with the cloudflare-token action pointed at a fake Cloudflare API on 127.0.0.1, and checks:

- the setup guide's dashboard-unban.local makes an unban (as the dashboard sends it) delete exactly
  that jail's rule for that address, IPv6 included, and keeps the rules when fail2ban restarts;
- without it, fail2ban 1.1.0's unban deletes whichever rule Cloudflare lists first;
- the dashboard tells the two apart from the action's unban command.
"""

import json
import os
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

import pytest

from app.f2b_socket import F2BSocket, cloudflare_unban_state
from tests.test_docs import guide_unban_fix

F2B_SRC = os.environ.get("F2B_SRC")
needs_f2b = pytest.mark.skipif(not F2B_SRC or not Path(F2B_SRC, "bin", "fail2ban-client").exists(),
                               reason="set F2B_SRC to a fail2ban source checkout to run")
TOKEN = "test-token"
ZONE = "z1"
LIST_FILTERS = {"mode", "notes", "configuration.target", "configuration.value", "match", "page", "per_page",
                "order", "direction"}


class FakeCloudflare:
    """Just enough of Cloudflare's zone IP Access Rules API, following its OpenAPI description."""

    def __init__(self):
        self.rules: list[dict] = []
        self.lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _route(self):
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    return self._reply(403, {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
                url = urlparse(self.path)
                base = f"/client/v4/zones/{ZONE}/firewall/access_rules/rules"
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                if url.path == base and self.command == "GET":
                    return self._reply(*fake.list(parse_qs(url.query)))
                if url.path == base and self.command == "POST":
                    return self._reply(*fake.create(json.loads(body)))
                if url.path.startswith(base + "/") and self.command == "DELETE":
                    return self._reply(*fake.delete(url.path.rsplit("/", 1)[1]))
                return self._reply(404, {"success": False, "errors": [{"code": 7003, "message": "No route"}]})

            do_GET = do_POST = do_DELETE = _route

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/client/v4/zones/<cfzone>/firewall/access_rules/rules"

    def add(self, value, notes, mode="block", target="ip"):
        with self.lock:
            rule = {"id": uuid.uuid4().hex, "paused": False, "mode": mode, "notes": notes,
                    "allowed_modes": ["whitelist", "block", "challenge", "js_challenge", "managed_challenge"],
                    "configuration": {"target": target, "value": value},
                    "scope": {"id": ZONE, "name": "example.com", "type": "zone"}}
            self.rules.append(rule)
            return rule

    def list(self, q):
        q = {k: v[0] for k, v in q.items()}
        if set(q) - LIST_FILTERS or q.get("configuration.target", "ip") not in ("ip", "ip_range", "asn", "country"):
            return 400, {"success": False, "errors": [{"code": 10001, "message": "invalid filter"}]}
        with self.lock:
            out = [r for r in self.rules
                   if q.get("mode", r["mode"]) == r["mode"]
                   and q.get("configuration.value", r["configuration"]["value"]) == r["configuration"]["value"]
                   and q.get("notes", "").lower() in r["notes"].lower()]
        per_page = int(q.get("per_page", 20))
        return 200, {"success": True, "errors": [], "result": out[:per_page],
                     "result_info": {"page": 1, "per_page": per_page, "count": min(len(out), per_page),
                                     "total_count": len(out)}}

    def create(self, body):
        cfg = body["configuration"]
        with self.lock:
            if any(r["configuration"] == cfg for r in self.rules):
                return 400, {"success": False, "errors": [
                    {"code": 10009, "message": "firewallaccessrules.api.duplicate_of_existing"}]}
        return 200, {"success": True, "errors": [], "result": self.add(cfg["value"], body.get("notes", ""),
                                                                        body["mode"], cfg["target"])}

    def delete(self, rule_id):
        with self.lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r["id"] != rule_id]
            if len(self.rules) == before:
                return 404, {"success": False, "errors": [{"code": 10001, "message": "not found"}]}
        return 200, {"success": True, "errors": [], "result": {"id": rule_id}}

    def has(self, value, notes):
        with self.lock:
            return any(r["configuration"]["value"] == value and r["notes"] == notes for r in self.rules)

    def notes(self):
        with self.lock:
            return sorted((r["configuration"]["value"], r["notes"]) for r in self.rules)


def _wait(predicate, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return
        time.sleep(0.2)
    raise AssertionError("timed out")


@pytest.fixture
def cloudflare():
    fake = FakeCloudflare()
    # rules that sort before fail2ban's: the 1.1.0 bug deletes the first one listed
    fake.add("192.0.2.10", "my own rule")
    fake.add("198.51.100.9", "my own rule")
    fake.add("192.0.2.20", "Fail2Ban npm-401-extra")
    yield fake
    fake.server.shutdown()


def _fail2ban(tmp_path, cloudflare, with_fix):
    conf, run = tmp_path / "conf", tmp_path / "run"
    run.mkdir()
    subprocess.run(["cp", "-r", str(Path(F2B_SRC, "config")), str(conf)], check=True)
    (conf / "fail2ban.local").write_text(
        f"[Definition]\nloglevel = INFO\nlogtarget = {tmp_path / 'fail2ban.log'}\n"
        f"socket = {run / 'f2b.sock'}\npidfile = {run / 'f2b.pid'}\ndbfile = {run / 'f2b.sqlite3'}\n")
    action_d = conf / "action.d"
    # the user's own token file, as fail2ban's documentation suggests
    (action_d / "cloudflare-token.local").write_text(f"[Init]\ncftoken = {TOKEN}\ncfzone = {ZONE}\n")
    (action_d / "cloudflare-token.d").mkdir()
    if with_fix:
        (action_d / "cloudflare-token.d" / "dashboard-unban.local").write_text(guide_unban_fix())
    # test only: send the action's requests to the fake (read after the guide's file)
    (action_d / "cloudflare-token.d" / "zz-test.local").write_text(f"[Definition]\n_cf_api_url = {cloudflare.url}\n")
    (tmp_path / "x.log").write_text("")
    (conf / "jail.local").write_text(
        "[DEFAULT]\nbackend = polling\n[sshd]\nenabled = false\n"
        f"[npm-401]\nenabled = true\nfilter = sshd\nlogpath = {tmp_path / 'x.log'}\nbantime = -1\n"
        f"action = dummy[target={run / 'dummy'}]\n         cloudflare-token\n"
        # a second jail whose name starts the first one's: Cloudflare's notes search matches both
        f"[npm]\nenabled = true\nfilter = sshd\nlogpath = {tmp_path / 'x.log'}\nbantime = -1\n"
        f"action = dummy[target={run / 'dummy2'}]\n         cloudflare-token\n")
    env = dict(os.environ, PYTHONPATH=F2B_SRC, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")

    def client(*args):
        return subprocess.run([sys.executable, str(Path(F2B_SRC, "bin", "fail2ban-client")), "-c", str(conf), *args],
                              env=env, capture_output=True, text=True, timeout=60)

    def start():
        out = client("-x", "start")
        assert out.returncode == 0, out.stdout + out.stderr

    sock = F2BSocket(run / "f2b.sock", ZoneInfo("UTC"))
    return client, start, sock


@needs_f2b
def test_guide_fix_unbans_the_right_rule_and_survives_restarts(tmp_path, cloudflare):
    client, start, sock = _fail2ban(tmp_path, cloudflare, with_fix=True)
    start()
    try:
        _wait(sock.exists)
        for ip in ("198.51.100.7", "2001:db8::5", "198.51.100.8", "198.51.100.9"):
            assert sock.ban(ip, "npm-401") == 1
        _wait(lambda: all(cloudflare.has(ip, "Fail2Ban npm-401") for ip in ("198.51.100.7", "2001:db8::5", "198.51.100.8")))
        # the dashboard sees a filtered unban, so it raises no warning
        assert {j["name"]: j["cloudflare_unban"] for j in sock.snapshot()["jails"]} == {
            "npm": {"cloudflare-token": "fixed"}, "npm-401": {"cloudflare-token": "fixed"}}

        # banned in both jails: only npm-401's rule exists (Cloudflare refuses the duplicate), and
        # unbanning in npm must not delete it, although "Fail2Ban npm" is in its note
        assert sock.ban("198.51.100.30", "npm-401") == 1
        _wait(lambda: cloudflare.has("198.51.100.30", "Fail2Ban npm-401"))
        assert sock.ban("198.51.100.30", "npm") == 1
        time.sleep(1)
        assert sock.unban("198.51.100.30", "npm") == 1
        time.sleep(1.5)
        assert cloudflare.has("198.51.100.30", "Fail2Ban npm-401")
        assert sock.unban("198.51.100.30", "npm-401") == 1
        _wait(lambda: not cloudflare.has("198.51.100.30", "Fail2Ban npm-401"))

        # the dashboard's UNBAN: only that address's rule from that jail goes
        assert sock.unban("198.51.100.7", "npm-401") == 1
        _wait(lambda: not cloudflare.has("198.51.100.7", "Fail2Ban npm-401"))
        assert sock.unban("2001:db8::5") == 1  # every jail, IPv6
        _wait(lambda: not cloudflare.has("2001:db8::5", "Fail2Ban npm-401"))
        # 198.51.100.9 already had a rule of the user's, so fail2ban's POST was refused as a duplicate:
        # unbanning it must leave the user's rule alone
        assert sock.unban("198.51.100.9", "npm-401") == 1
        time.sleep(1.5)
        expected = [("192.0.2.10", "my own rule"), ("192.0.2.20", "Fail2Ban npm-401-extra"),
                    ("198.51.100.8", "Fail2Ban npm-401"), ("198.51.100.9", "my own rule")]
        assert cloudflare.notes() == expected
    finally:
        client("stop")

    # stopping fail2ban leaves the rules in Cloudflare, and starting again doesn't duplicate them
    time.sleep(1)
    assert cloudflare.notes() == expected
    start()
    try:
        _wait(lambda: sock.exists() and "198.51.100.8" in {b["ip"] for b in (sock.snapshot() or {}).get("bans", [])})
        time.sleep(1.5)
        assert cloudflare.notes() == expected
        assert sock.unban("198.51.100.8", "npm-401") == 1
        _wait(lambda: not cloudflare.has("198.51.100.8", "Fail2Ban npm-401"))
    finally:
        client("stop")
    assert cloudflare.notes() == [("192.0.2.10", "my own rule"), ("192.0.2.20", "Fail2Ban npm-401-extra"),
                                  ("198.51.100.9", "my own rule")]


@needs_f2b
def test_stock_unban_in_fail2ban_1_1_0(tmp_path, cloudflare):
    """Control: the action as fail2ban 1.1.0 ships it, without the guide's file."""
    client, start, sock = _fail2ban(tmp_path, cloudflare, with_fix=False)
    start()
    try:
        _wait(sock.exists)
        version = sock.send("version")
        state = {j["name"]: j for j in sock.snapshot()["jails"]}["npm-401"]["cloudflare_unban"]["cloudflare-token"]
        if version != "1.1.0":
            pytest.skip(f"fail2ban {version}: the unfiltered unban is in 1.1.0")
        assert state == "unfiltered"
        assert sock.ban("198.51.100.7", "npm-401") == 1
        _wait(lambda: cloudflare.has("198.51.100.7", "Fail2Ban npm-401"))
        assert sock.unban("198.51.100.7", "npm-401") == 1
        # the lookup goes unfiltered, so the first rule listed (the user's) is deleted instead
        _wait(lambda: not cloudflare.has("192.0.2.10", "my own rule"))
        assert cloudflare.has("198.51.100.7", "Fail2Ban npm-401")
    finally:
        client("stop")


LSIO_UNBAN = (  # linuxserver/fail2ban-confs action.d/cloudflare-token.conf, as the LinuxServer.io image uses it
    'id=$(curl -s -G -X GET "<_cf_api_url>" \\\n'
    '--data-urlencode "mode=<cfmode>" --data-urlencode "notes=<notes>" '
    '--data-urlencode "configuration.target=<cftarget>" --data-urlencode "configuration.value=<ip>" \\\n'
    '<_cf_api_prms> \\\n| awk -F"[,:}]" \'{for(i=1;i<=NF;i++){if($i~/\'id\'\\042/){print $(i+1)}}}\' \\\n'
    '| tr -d \' "\' \\\n| head -n 1)\n'
    'if [ -z "$id" ]; then echo "<name>: id for <ip> cannot be found using target <cftarget>"; exit 0; fi; \\\n'
    'curl -s -X DELETE "<_cf_api_url>/$id" \\\n<_cf_api_prms> \\\n--data \'{"cascade": "none"}\'')


def test_unban_states():
    assert cloudflare_unban_state(LSIO_UNBAN) == "fixed"
    assert cloudflare_unban_state(LSIO_UNBAN.replace("curl -s -G -X GET", "curl -s -X GET")) == "unfiltered"
    assert cloudflare_unban_state(guide_unban_fix().split("actionunban = ", 1)[1]) == "fixed"
    legacy = ('id=$(curl -s -X GET <_cf_api_prms> "<_cf_api_url>?mode=block&configuration_target=<cftarget>'
              '&configuration_value=<ip>&page=1&per_page=1&notes=Fail2Ban%%20<name>" | jq -r \'.result[0].id\')')
    assert cloudflare_unban_state(legacy) == "fixed"
    assert cloudflare_unban_state("") == "off"
    assert cloudflare_unban_state("   ") == "off"
    assert cloudflare_unban_state(None) == "unknown"
    assert cloudflare_unban_state("/usr/local/bin/my-script <ip>") == "unknown"
