"""CrowdSec: alerts, decisions, the community blocklist, allowlists and engine health.

Reads CrowdSec's Local API with a machine login (the same kind its web UI uses) and its
Prometheus metrics:

    POST   /v1/watchers/login                     {"machine_id": ..., "password": ...} -> {"token": ...}
    GET    /v1/alerts?include_capi=false&since=   what CrowdSec caught on this server
    GET    /v1/alerts?origin=CAPI                 the community blocklist, as the decisions of each pull
    GET    /v1/allowlists?with_content=true
    DELETE /v1/decisions?value=<ip>               when an IP is unbanned from the dashboard
    GET    :6060/metrics                          engine version, lines read, active decisions

Alerts are copied into the dashboard's database, so they outlive CrowdSec's own 7-day history.
With CROWDSEC_SEND_BANS, fail2ban's bans are passed on to CrowdSec too: see cs_send.py.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Callable

from .classify import scenario_attack_type
from .config import VERSION
from .cs_send import BanSender, sent_ban
from .db import Database

log = logging.getLogger("f2bd.crowdsec")

LIST_ORIGINS = ("CAPI", "lists")  # decisions that come from CrowdSec's online lists, not from this server
OVERLAP = 6 * 3600  # re-read this much on each poll: an alert is dated by its first event, not its last
BLOCKLIST_SECONDS = 1800
ALLOWLIST_SECONDS = 600
METRICS_SECONDS = 60
READ_SHARE = 40  # listing thousands of bans keeps CrowdSec busy: spend at most 1/40 of the time on it
MAX_READ_PAUSE = 600
MAX_REQUESTS = 50  # requests kept per alert
STOPPED_MAX_AGE = 6 * 3600  # older log lines may predate the blocker, so they aren't counted

# what the header light, the warning and the log say when the settings are off
WRONG_ADDRESS = ("the address in CROWDSEC_URL isn't CrowdSec's ({why}). Use CrowdSec itself, normally "
                 "http://crowdsec:8080, not its web UI")
WRONG_LOGIN = ("login refused. CROWDSEC_USER and CROWDSEC_PASSWORD must be a CrowdSec machine login (the AGENT_USERNAME "
               "and AGENT_PASSWORD on its container), not the web UI's")
NO_ANSWER = "no answer from {host} ({why}). For CrowdSec in Docker, use http://crowdsec:8080 over its own network"
NO_SUCH_HOST = ("can't find \"{host}\". Is it running, and is the dashboard on its Docker network (the networks lines "
                "in docker-compose.yml)?")


class CrowdSecError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


_DURATION = re.compile(r"(\d+(?:\.\d+)?)(h|ms|us|µs|ns|m|s)")
_UNIT = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}


def parse_duration(value: str | None) -> float:
    """Seconds in a Go duration such as "3h59m12s" or "-5m0s"."""
    text = str(value or "").strip()
    total = sum(float(n) * _UNIT[u] for n, u in _DURATION.findall(text))
    return -total if text.startswith("-") else total


_TIME = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?")


def parse_time(value: str | None) -> float | None:
    """RFC 3339 ("2026-12-23T06:41:52Z") and Go's own format ("2026-12-23 06:41:52 +0000 UTC")."""
    m = _TIME.match(str(value or ""))
    if not m:
        return None
    try:
        dt = datetime.strptime(f"{m[1]} {m[2]}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    zone = (m[3] or "Z").replace(":", "")
    offset = timedelta() if zone == "Z" else \
        timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5])) * (-1 if zone[0] == "-" else 1)
    return (dt.replace(tzinfo=timezone.utc) - offset).timestamp()


def clean_ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return None


_SAMPLE = re.compile(r"^([a-zA-Z_:][\w:]*)(?:\{(.*)\})?\s+(\S+)")
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def parse_metrics(text: str) -> list[tuple[str, dict, float]]:
    """Samples from Prometheus' text format."""
    out = []
    for line in text.splitlines():
        if not line.startswith("cs_"):
            continue
        m = _SAMPLE.match(line)
        if not m:
            continue
        try:
            value = float(m[3])
        except ValueError:
            continue
        labels = {k: v.replace('\\"', '"').replace("\\\\", "\\") for k, v in _LABEL.findall(m[2] or "")}
        out.append((m[1], labels, value))
    return out


class LapiClient:
    """CrowdSec's Local API and metrics over HTTP. Never puts the password in an error or a log line."""

    def __init__(self, url: str, user: str, password: str, metrics_url: str = "", timeout: float = 30.0):
        self.url = url.rstrip("/")
        self.user = user
        self.password = password
        self.metrics_url = metrics_url
        self.timeout = timeout
        self._token: str | None = None
        self._lock = threading.Lock()

    def _open(self, req: urllib.request.Request) -> bytes:
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            try:
                message = json.loads(exc.read().decode() or "{}").get("message")
            except (ValueError, AttributeError):
                message = None
            raise CrowdSecError(str(message or f"HTTP {exc.code}")[:200], exc.code) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            reason, host = getattr(exc, "reason", exc), urllib.parse.urlsplit(req.full_url).hostname
            if not host:
                raise CrowdSecError(WRONG_ADDRESS.format(why="there is no name or IP in it")) from None
            if isinstance(reason, socket.gaierror):
                raise CrowdSecError(NO_SUCH_HOST.format(host=host)) from None
            why = str(getattr(reason, "strerror", None) or reason)[:100]
            raise CrowdSecError(NO_ANSWER.format(host=host, why=why)) from None

    def _headers(self) -> dict:
        # CrowdSec refuses a login whose User-Agent isn't exactly "name/version"
        return {"User-Agent": f"fail2ban-dashboard/{VERSION}", "Content-Type": "application/json",
                "Accept": "application/json"}

    def _login(self) -> str:
        body = json.dumps({"machine_id": self.user, "password": self.password, "scenarios": []}).encode()
        try:
            raw = self._open(urllib.request.Request(f"{self.url}/v1/watchers/login", data=body, method="POST",
                                                    headers=self._headers()))
        except CrowdSecError as exc:
            why = f"HTTP {exc.status}"
            if exc.status in (401, 403) and str(exc) != why:  # CrowdSec always says why it refused
                raise CrowdSecError(WRONG_LOGIN, exc.status) from None
            if exc.status and exc.status < 500:
                raise CrowdSecError(WRONG_ADDRESS.format(why=why), exc.status) from None
            raise
        try:
            token = json.loads(raw.decode()).get("token")
        except (ValueError, AttributeError):
            token = None
        if not token:
            raise CrowdSecError(WRONG_ADDRESS.format(why="unexpected reply"))
        return token

    def call(self, method: str, path: str, query: dict | None = None, body=None):
        url = f"{self.url}/v1/{path}" + ("?" + urllib.parse.urlencode(query) if query else "")
        data = None if body is None else json.dumps(body).encode()
        with self._lock:
            for attempt in (0, 1):
                if self._token is None:
                    self._token = self._login()
                req = urllib.request.Request(url, data=data, method=method, headers={
                    **self._headers(), "Authorization": f"Bearer {self._token}"})
                try:
                    raw = self._open(req)
                    break
                except CrowdSecError as exc:
                    if exc.status != 401 or attempt:
                        raise
                    self._token = None  # expired (they last an hour)
        try:
            return json.loads(raw.decode() or "null")
        except ValueError:
            raise CrowdSecError(WRONG_ADDRESS.format(why="unexpected reply")) from None

    def alerts(self, **query) -> list[dict]:
        return self.call("GET", "alerts", {"limit": 0, **query}) or []

    def allowlists(self) -> list[dict]:
        try:
            return self.call("GET", "allowlists", {"with_content": "true"}) or []
        except CrowdSecError as exc:
            if exc.status == 404:  # older CrowdSec versions have none
                return []
            raise

    def add_alerts(self, alerts: list[dict]) -> None:
        self.call("POST", "alerts", body=alerts)

    def delete_decisions(self, ip: str, **only) -> int:
        # by exact value: "ip=" would also delete a range that contains the address
        result = self.call("DELETE", "decisions", {"value": ip, **only}) or {}
        return int(result.get("nbDeleted") or 0)

    def metrics(self) -> str:
        if not self.metrics_url:
            return ""
        return self._open(urllib.request.Request(self.metrics_url, headers={
            "User-Agent": f"fail2ban-dashboard/{VERSION}"})).decode("utf-8", "replace")


def alert_requests(alert: dict) -> tuple[list[dict], str | None]:
    """The web requests behind an alert (oldest first), and the site most of them were for."""
    out, hosts = [], Counter()
    for event in alert.get("events") or []:
        meta = {m.get("key"): m.get("value") for m in event.get("meta") or [] if isinstance(m, dict)}
        host = meta.get("target_fqdn") or meta.get("http_host") or meta.get("target_host")
        if host:
            hosts[host] += 1
        path = meta.get("http_path")
        if path is None and not meta.get("http_status"):
            continue
        out.append({"ts": parse_time(event.get("timestamp")), "method": meta.get("http_verb"),
                    "host": (host or "")[:253] or None, "path": str(path or "")[:512],
                    "status": meta.get("http_status"), "ua": str(meta.get("http_user_agent") or "")[:400] or None})
    out.sort(key=lambda r: r["ts"] or 0)
    return out[:MAX_REQUESTS], hosts.most_common(1)[0][0][:253] if hosts else None


class CrowdSec:
    """Keeps a copy of CrowdSec's alerts and lists, refreshed by its own thread."""

    def __init__(self, db: Database, client=None, poll_seconds: int = 30, retention_days: int = 365,
                 notify: Callable[[dict], None] | None = None, bans: Callable[[], tuple[float, dict] | None] | None = None,
                 skip: Callable[[str], str | None] | None = None):
        self.db = db
        self.client = client
        self.enabled = client is not None
        self.poll_seconds = max(5, poll_seconds)
        self.retention_days = retention_days
        self.notify = notify
        self.status = {"ok": False, "detail": "Waiting for the first check" if self.enabled else "Not configured"}
        self.error: str | None = None
        self.metrics_error: str | None = None
        self.sender = BanSender(self, bans, skip)
        self.send_error: str | None = None
        self._alerts_read = 0.0
        self.allowlists: list[dict] = []
        self.engine: dict = {}
        self.listed: dict[str, dict] = {}
        self.listed_ranges: list[tuple] = []
        self._pulls: dict[str, tuple[float, float]] = {}  # bouncer -> (request count, when it last went up)
        self._next = {"alerts": 0.0, "blocklist": 0.0, "allowlists": 0.0, "metrics": 0.0}
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if self.enabled:
            self._load_blocklist()

    # ── lifecycle ────────────────────────────────────────────
    def start(self) -> None:
        if self.enabled and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="crowdsec", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def wake(self) -> None:
        """fail2ban's bans changed: pass that on now instead of at the next poll."""
        if self.sender.enabled:
            self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll()
            except Exception:
                log.exception("Reading CrowdSec failed")
            due = time.monotonic() + self.poll_seconds
            while self._wake.wait(max(0, due - time.monotonic())) and not self._stop.is_set():
                self._wake.clear()
                try:
                    self.pass_on()
                except Exception:
                    log.exception("Passing bans on to CrowdSec failed")

    def poll(self) -> bool:
        """One pass over everything that's due. Returns True when something changed."""
        now = time.time()
        try:
            with self._lock:  # or an IP unbanned halfway could be sent again
                changed = False
                if now >= self._next["alerts"]:
                    changed = self.sync_alerts()
                    pause = min(READ_SHARE * (time.time() - now), MAX_READ_PAUSE)
                    self._next["alerts"] = now + pause if pause > self.poll_seconds else 0.0
                changed |= self._send_bans()
            if now >= self._next["blocklist"]:
                changed |= self.sync_blocklist()
                self._next["blocklist"] = now + BLOCKLIST_SECONDS
            if now >= self._next["allowlists"]:
                self.refresh_allowlists()
            if self.error or not self.status["ok"]:
                log.info("CrowdSec: connected")
            self.error = None
        except CrowdSecError as exc:
            if str(exc) != self.error:
                log.warning("CrowdSec: %s", exc)
            self.error = str(exc)
            changed = False
        if now >= self._next["metrics"]:
            self._next["metrics"] = now + METRICS_SECONDS
            try:
                self.read_metrics(self.client.metrics())
                self.metrics_error = None
            except CrowdSecError as exc:
                self.metrics_error = str(exc)
                self.engine = {}
        self._set_status()
        if changed and self.notify:
            self.notify({"crowdsec": 1})
        return changed

    def pass_on(self) -> None:
        """Only fail2ban's bans, between polls."""
        if self.error or not self.status["ok"]:
            return  # not connected: the next poll tries again
        changed = self._send_bans()
        self._set_status()
        if changed and self.notify:
            self.notify({"crowdsec": 1})

    def _send_bans(self) -> bool:
        with self._lock:
            try:
                changed = self.sender.sync()
                self.send_error = None
            except CrowdSecError as exc:
                if str(exc) != self.send_error:
                    log.warning("CrowdSec didn't take fail2ban's bans: %s", exc)
                self.send_error, changed = str(exc), False
        if self.sender.more and self.send_error is None:
            self._wake.set()
        return changed

    def _set_status(self) -> None:
        if self.error:
            self.status = {"ok": False, "detail": self.error}
            return
        active = self.active_count()
        parts = [f"{active} active decision{'' if active == 1 else 's'}", f"{len(self.listed):,} on the community list"]
        sent = self.sender.count()
        if self.sender.enabled or sent:
            parts.append(f"{sent:,} ban{'' if sent == 1 else 's'} from fail2ban")
        if self.engine.get("version"):
            parts.insert(0, self.engine["version"])
        if self.metrics_error:
            parts.append(f"no metrics: {self.metrics_error}")
        self.status = {"ok": True, "detail": " · ".join(parts)}

    # ── alerts ───────────────────────────────────────────────
    def sync_alerts(self) -> bool:
        with self._lock:
            now = time.time()
            last = self.db.get_state("cs_last_poll")
            window = self.retention_days * 86400 if last is None else now - float(last) + OVERLAP
            recent = self.client.alerts(include_capi="false", since=f"{int(window)}s")
            active = self.client.alerts(include_capi="false", has_active_decision="true")
            self._alerts_read = now
            self.sender.listed = listed = {}
            for alert in active:
                if key := sent_ban(alert):
                    ends = [now + parse_duration(d.get("duration")) for d in alert.get("decisions") or []]
                    listed[key] = max([listed.get(key, 0.0), *ends])
            changed, live = False, set()
            with self.db.write() as w:
                before = w.total_changes
                for alert in {a.get("uuid") or a.get("id"): a for a in [*recent, *active]}.values():
                    if sent_ban(alert):
                        continue  # fail2ban's catch, not CrowdSec's
                    row = self._alert_row(alert, now)
                    if row is None:
                        continue
                    if (row["until"] or 0) > now:
                        live.add(row["uid"])
                    # the WHERE keeps an unchanged alert from counting as news (its end time wobbles by a second)
                    w.execute(
                        """INSERT INTO cs_alerts (uid, ts, ip, scope, value, scenario, attack_type, message, events,
                                                  target, origin, until, simulated, requests)
                           VALUES (:uid, :ts, :ip, :scope, :value, :scenario, :attack_type, :message, :events,
                                   :target, :origin, :until, :simulated, :requests)
                           ON CONFLICT(uid) DO UPDATE SET until = excluded.until, origin = excluded.origin,
                                                          events = excluded.events
                           WHERE ABS(COALESCE(cs_alerts.until, 0) - COALESCE(excluded.until, 0)) > 5""", row)
                    if row["ip"]:
                        w.execute(
                            """INSERT INTO ips (ip, first_seen, last_seen) VALUES (:ip, :ts, :ts)
                               ON CONFLICT(ip) DO UPDATE SET
                                 first_seen = MIN(COALESCE(ips.first_seen, excluded.first_seen), excluded.first_seen),
                                 last_seen  = MAX(COALESCE(ips.last_seen, excluded.last_seen), excluded.last_seen)
                               WHERE excluded.first_seen < COALESCE(ips.first_seen, 1e12)
                                  OR excluded.last_seen > COALESCE(ips.last_seen, 0)""", row)
                # decisions lifted early in CrowdSec
                for r in w.execute("SELECT uid FROM cs_alerts WHERE until > ?", (now + 5,)).fetchall():
                    if r["uid"] not in live:
                        w.execute("UPDATE cs_alerts SET until = ? WHERE uid = ?", (now, r["uid"]))
                changed = w.total_changes != before
                self.db.set_state("cs_last_poll", now, conn=w)
            return changed

    @staticmethod
    def _alert_row(alert: dict, now: float) -> dict | None:
        ts = parse_time(alert.get("created_at")) or parse_time(alert.get("start_at"))
        if ts is None:
            return None
        source = alert.get("source") or {}
        scope, value = str(source.get("scope") or ""), str(source.get("value") or "")
        ip = clean_ip(value) if scope.lower() == "ip" else clean_ip(source.get("ip"))
        decisions = [d for d in alert.get("decisions") or [] if isinstance(d, dict)]
        best = max(decisions, key=lambda d: parse_duration(d.get("duration")), default=None)
        scenario = str(alert.get("scenario") or "unknown")
        requests, target = alert_requests(alert)
        return {
            "uid": str(alert.get("uuid") or f"{alert.get('id')}@{int(ts)}"), "ts": ts, "ip": ip, "scope": scope,
            "value": value, "scenario": scenario, "attack_type": scenario_attack_type(scenario),
            "message": str(alert.get("message") or "")[:500], "events": int(alert.get("events_count") or 0),
            "target": target, "origin": best.get("origin") if best else None,
            "until": now + parse_duration(best.get("duration")) if best else None,
            "simulated": int(bool(alert.get("simulated"))), "requests": json.dumps(requests),
        }

    # ── community blocklist ──────────────────────────────────
    def sync_blocklist(self) -> bool:
        now = time.time()
        rows: dict[str, tuple] = {}
        for origin in LIST_ORIGINS:
            for alert in self.client.alerts(origin=origin, has_active_decision="true"):
                for d in alert.get("decisions") or []:
                    left = parse_duration(d.get("duration"))
                    value = str(d.get("value") or "").strip()
                    if left <= 0 or d.get("type") != "ban" or not value or d.get("origin") not in LIST_ORIGINS:
                        continue
                    if value not in rows or rows[value][3] < now + left:
                        rows[value] = (value, str(d.get("scenario") or ""), d.get("origin"), now + left)
        changed = set(rows) != {r["value"] for r in self.db.query("SELECT value FROM cs_blocklist")}
        with self.db.write() as w:
            w.execute("DELETE FROM cs_blocklist")
            w.executemany("INSERT INTO cs_blocklist (value, reason, origin, until) VALUES (?, ?, ?, ?)", rows.values())
        self._load_blocklist()
        return changed

    def _load_blocklist(self) -> None:
        listed, ranges = {}, []
        for r in self.db.query("SELECT * FROM cs_blocklist"):
            info = {"reason": r["reason"], "origin": r["origin"], "until": r["until"]}
            ip = clean_ip(r["value"])
            if ip:
                listed[ip] = info
                continue
            try:
                ranges.append((ipaddress.ip_network(r["value"], strict=False), info))
            except ValueError:
                continue  # a country or network-wide decision
        self.listed, self.listed_ranges = listed, ranges

    def listing(self, ip: str) -> dict | None:
        """The community-list entry covering an address, if there is one in force."""
        info = self.listed.get(ip)
        if info is None and self.listed_ranges:
            addr = ipaddress.ip_address(ip)
            info = next((i for net, i in self.listed_ranges if net.version == addr.version and addr in net), None)
        return info if info and info["until"] > time.time() else None

    def record_stopped(self, rows: list[dict]) -> None:
        """Count requests NPM answered with 403 because the visitor is on the community list."""
        if not self.enabled or not (self.listed or self.listed_ranges):
            return
        oldest = time.time() - STOPPED_MAX_AGE
        counts, last = Counter(), {}
        for r in rows:
            if r["status"] == 403 and r["ts"] >= oldest and self.listing(r["ip"]):
                counts[(int(r["ts"] // 3600) * 3600, r["ip"])] += 1
                last[r["ip"]] = max(last.get(r["ip"], 0), r["ts"])
        if not counts:
            return
        with self.db.write() as w:
            w.executemany("INSERT INTO cs_stopped (ts, ip, n) VALUES (?, ?, ?) "
                          "ON CONFLICT(ts, ip) DO UPDATE SET n = n + excluded.n",
                          [(ts, ip, n) for (ts, ip), n in counts.items()])
            w.executemany("INSERT INTO ips (ip, first_seen, last_seen) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET "
                          "last_seen = MAX(COALESCE(ips.last_seen, 0), excluded.last_seen)",
                          [(ip, ts, ts) for ip, ts in last.items()])

    # ── allowlists and metrics ───────────────────────────────
    def refresh_allowlists(self) -> None:
        self.allowlists = [
            {"name": a.get("name"), "description": a.get("description"),
             "items": [{"value": i.get("value"), "note": i.get("description")} for i in a.get("items") or []]}
            for a in self.client.allowlists()]
        self._next["allowlists"] = time.time() + ALLOWLIST_SECONDS

    def allowlisted(self, ip: str) -> list[str]:
        """The names of the allowlists an address is on."""
        addr, names = ipaddress.ip_address(ip), []
        for a in self.allowlists:
            for i in a["items"]:
                try:
                    net = ipaddress.ip_network(str(i["value"]), strict=False)
                except ValueError:
                    continue
                if net.version == addr.version and addr in net:
                    names.append(a["name"])
                    break
        return names

    def read_metrics(self, text: str) -> None:
        now = time.time()
        engine = {"version": None, "last_pull": None, "read": 0, "parsed": 0, "whitelisted": Counter()}
        files: dict[str, dict] = {}
        pulls = Counter()
        for name, labels, value in parse_metrics(text):
            if name == "cs_info":
                engine["version"] = (labels.get("version") or "").split("-")[0] or None
            elif name == "cs_capi_last_pull_timestamp" and value > 0:
                engine["last_pull"] = value
            elif name in ("cs_filesource_hits_total", "cs_parser_hits_ok_total"):
                key = "read" if name == "cs_filesource_hits_total" else "parsed"
                source = (labels.get("source") or "?").rsplit("/", 1)[-1]
                files.setdefault(source, {"name": source, "read": 0, "parsed": 0})[key] += int(value)
                engine[key] += int(value)
            elif name == "cs_node_wl_hits_ok_total":
                engine["whitelisted"][labels.get("reason") or labels.get("name") or "?"] += int(value)
            elif name == "cs_lapi_bouncer_requests_total":
                pulls[labels.get("bouncer") or "?"] += value
        for bouncer, count in pulls.items():
            seen = self._pulls.get(bouncer)
            if seen is None or count != seen[0]:
                self._pulls[bouncer] = (count, now)
        engine["files"] = sorted(files.values(), key=lambda f: f["read"], reverse=True)
        engine["whitelisted"] = [{"name": k, "count": n} for k, n in engine["whitelisted"].most_common(10)]
        engine["bouncers"] = [{"name": b, "last_pull": self._pulls[b][1]} for b in sorted(pulls)]
        self.engine = engine

    # ── control ──────────────────────────────────────────────
    def clear(self, ip: str) -> int:
        """Lift every CrowdSec decision on one address, its community-list entry included."""
        with self._lock:
            count = self.client.delete_decisions(ip)
            now = time.time()
            with self.db.write() as w:
                w.execute("UPDATE cs_alerts SET until = ? WHERE ip = ? AND until > ?", (now, ip, now))
                w.execute("DELETE FROM cs_blocklist WHERE value = ?", (ip,))
            self.listed.pop(ip, None)
            self.sender.cleared(ip)
        self._set_status()
        if self.notify:
            self.notify({"crowdsec": 1})
        return count

    # ── read side ────────────────────────────────────────────
    def caught(self, ip: str, since: float | None) -> bool:
        """Whether a ban in fail2ban's CrowdSec jail came from CrowdSec, which then was blocking the IP already.
        Also True while the ban is too new to tell."""
        if since is None or since > self._alerts_read - 5:
            return True
        return self.db.one("SELECT 1 FROM cs_alerts WHERE ip = ? AND ts <= ? AND until > ? AND simulated = 0 LIMIT 1",
                           (ip, since + 60, since - 60)) is not None

    def active_count(self) -> int:
        row = self.db.one("SELECT COUNT(DISTINCT value) FROM cs_alerts WHERE until > ? AND simulated = 0", (time.time(),))
        return int(row[0] or 0)
