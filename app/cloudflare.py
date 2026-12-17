"""Cloudflare security events through the GraphQL Analytics API.

Uses the `firewallEventsAdaptive` dataset, which Cloudflare documents as available on every
plan, Free included (https://developers.cloudflare.com/analytics/graphql-api/limits/).
The token needs Zone › Analytics › Read for each zone in CF_ZONE_IDS.

Limits differ per plan, so the poller asks the dataset's `settings` node for them first and
also adapts when Cloudflare reports a limit in an error (time range, page size, lookback).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .db import Database

log = logging.getLogger("f2bd.cloudflare")

ENDPOINT = "https://api.cloudflare.com/client/v4/graphql"

FULL_FIELDS = [
    "datetime", "action", "source", "ruleId", "rayName", "clientIP", "clientCountryName", "clientAsn",
    "clientASNDescription", "clientRequestHTTPHost", "clientRequestHTTPMethodName", "clientRequestPath",
    "clientRequestQuery", "userAgent",
]
# The fields used in Cloudflare's own firewall-events example, as a fallback
BASIC_FIELDS = [
    "datetime", "action", "source", "clientIP", "clientCountryName", "clientAsn", "clientRequestPath",
    "clientRequestQuery", "userAgent",
]

# Variable types as in Cloudflare's documented example; the limit is inlined as a literal
QUERY = """query ListFirewallEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer { zones(filter: {zoneTag: $zoneTag}) {
    firewallEventsAdaptive(filter: $filter, limit: %d, orderBy: [datetime_ASC]) { %s }
  } }
}"""

SETTINGS_QUERY = """query ($zoneTag: string) {
  viewer { zones(filter: {zoneTag: $zoneTag}) {
    settings { firewallEventsAdaptive { enabled maxDuration maxPageSize notOlderThan } }
  } }
}"""

MAX_QUERIES_PER_POLL = 20


class CloudflareError(Exception):
    pass


def iso(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> float | None:
    try:
        return datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


class Cloudflare:
    def __init__(self, db: Database, token: str, zones: list[str], poll_seconds: int = 120,
                 backfill_hours: int = 24, endpoint: str = ENDPOINT):
        self.db = db
        self.token = token
        self.zones = zones
        self.poll_seconds = poll_seconds
        self.backfill_hours = backfill_hours
        self.endpoint = endpoint
        self.enabled = bool(token and zones)
        self.fields = list(FULL_FIELDS)
        self.limits: dict[str, dict] = {}
        self._next_poll = 0.0
        self.status = {"ok": False, "detail": "Waiting for first poll" if self.enabled else "Not configured"}
        self.last_error: str | None = None

    def due(self) -> bool:
        return self.enabled and time.time() >= self._next_poll

    # ── HTTP ─────────────────────────────────────────────────
    def _request(self, query: str, variables: dict) -> dict:
        body = json.dumps({"query": query, "variables": variables}).encode()
        req = urllib.request.Request(
            self.endpoint, data=body, method="POST",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                     "Accept": "application/json", "User-Agent": "fail2ban-dashboard"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode() or "{}")
            except ValueError:
                payload = {}
            if not payload.get("errors"):
                raise CloudflareError(f"HTTP {exc.code} from Cloudflare") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise CloudflareError(f"Cannot reach Cloudflare: {exc}") from None
        errors = payload.get("errors") or []
        if errors:
            raise CloudflareError("; ".join(str(e.get("message", e)) for e in errors))
        return payload.get("data") or {}

    # ── limits ───────────────────────────────────────────────
    def _zone_limits(self, zone: str) -> dict:
        limits = self.limits.get(zone)
        if limits is not None:
            return limits
        limits = {"max_duration": 21600, "page": 1000, "not_older": 2678400, "enabled": True}
        try:
            data = self._request(SETTINGS_QUERY, {"zoneTag": zone})
            node = data["viewer"]["zones"][0]["settings"]["firewallEventsAdaptive"]
            if node:
                limits["enabled"] = bool(node.get("enabled", True))
                if node.get("maxDuration"):
                    limits["max_duration"] = int(node["maxDuration"])
                if node.get("maxPageSize"):
                    limits["page"] = min(int(node["maxPageSize"]), 10000)
                if node.get("notOlderThan"):
                    limits["not_older"] = int(node["notOlderThan"])
        except (CloudflareError, KeyError, IndexError, TypeError, ValueError) as exc:
            log.info("Cloudflare settings query for zone %s failed (%s); using defaults", zone[:8], exc)
        self.limits[zone] = limits
        return limits

    # ── polling ──────────────────────────────────────────────
    def poll(self) -> tuple[int, set]:
        """Fetch new events for every zone. Returns (inserted rows, IPs touched)."""
        self._next_poll = time.time() + self.poll_seconds
        inserted, ips, errors = 0, set(), []
        for zone in self.zones:
            try:
                n, zone_ips = self._poll_zone(zone)
                inserted += n
                ips |= zone_ips
            except CloudflareError as exc:
                errors.append(f"zone {zone[:8]}…: {exc}")
                msg = str(exc).lower()
                if "rate" in msg or "budget" in msg:
                    self._next_poll = time.time() + 300
                elif "auth" in msg or "permission" in msg or "access" in msg or "token" in msg:
                    self._next_poll = time.time() + 1800
        if errors:
            self.last_error = errors[0]
            self.status = {"ok": False, "detail": errors[0][:200]}
        else:
            total = self.db.one("SELECT COUNT(*) AS n FROM cf_events WHERE ts > ?", (time.time() - 86400,))["n"]
            self.status = {"ok": True, "detail": f"{len(self.zones)} zone(s) · {total} events in 24h"}
        return inserted, ips

    def _poll_zone(self, zone: str) -> tuple[int, set]:
        limits = self._zone_limits(zone)
        if not limits.get("enabled", True):
            raise CloudflareError("firewallEventsAdaptive is not enabled for this zone")
        now = time.time()
        key = f"cf_cursor:{zone}"
        cursor = self.db.get_state(key)
        end = now - 60  # events take a little while to show up
        start = float(cursor) - 300 if cursor else now - self.backfill_hours * 3600
        start = max(start, now - limits["not_older"] + 120)
        inserted, ips, queries = 0, set(), 0
        while start < end and queries < MAX_QUERIES_PER_POLL:
            win_end = min(end, start + limits["max_duration"] - 1)
            queries += 1
            try:
                rows = self._fetch(zone, start, win_end, limits["page"])
            except CloudflareError as exc:
                if self._adapt(str(exc), limits):
                    continue
                raise
            n, row_ips = self._store(zone, rows)
            inserted += n
            ips |= row_ips
            if len(rows) >= limits["page"]:
                last = max((parse_iso(r.get("datetime")) or start) for r in rows)
                start = last if last > start else start + 1
            else:
                start = win_end
        self.db.set_state(key, start if start < end else end)
        return inserted, ips

    def _adapt(self, message: str, limits: dict) -> bool:
        """Adjust to a limit Cloudflare reported. True if the query should be retried."""
        msg = message.lower()
        if ("unknown field" in msg or "error parsing" in msg or "not available" in msg) and self.fields != BASIC_FIELDS:
            log.info("Cloudflare rejected some fields (%s); falling back to the basic field set", message)
            self.fields = list(BASIC_FIELDS)
            return True
        if "time range" in msg and limits["max_duration"] > 300:
            limits["max_duration"] = max(300, limits["max_duration"] // 2)
            return True
        m = re.search(r"not greater than (\d+)", msg)
        if m and int(m.group(1)) < limits["page"]:
            limits["page"] = int(m.group(1))
            return True
        m = re.search(r"older than (\d+)s", msg)
        if m and int(m.group(1)) < limits["not_older"]:
            limits["not_older"] = int(m.group(1))
            return False  # the next poll starts inside the allowed window
        return False

    def _fetch(self, zone: str, start: float, end: float, limit: int) -> list[dict]:
        query = QUERY % (int(limit), " ".join(self.fields))
        variables = {"zoneTag": zone, "filter": {"datetime_geq": iso(start), "datetime_leq": iso(end)}}
        data = self._request(query, variables)
        try:
            return data["viewer"]["zones"][0]["firewallEventsAdaptive"] or []
        except (KeyError, IndexError, TypeError):
            return []

    def _store(self, zone: str, rows: list[dict]) -> tuple[int, set]:
        inserted, ips = 0, {}
        with self.db.write() as w:
            for r in rows:
                ts = parse_iso(r.get("datetime"))
                ip = r.get("clientIP")
                if ts is None or not ip:
                    continue
                uid_src = "|".join(str(r.get(k) or "") for k in (
                    "datetime", "clientIP", "action", "source", "ruleId", "rayName", "clientRequestPath",
                    "clientRequestQuery", "userAgent"))
                uid = hashlib.sha1(f"{zone}|{uid_src}".encode()).hexdigest()[:32]
                try:
                    asn = int(r.get("clientAsn")) if r.get("clientAsn") not in (None, "") else None
                except (TypeError, ValueError):
                    asn = None
                cur = w.execute(
                    """INSERT OR IGNORE INTO cf_events
                       (uid, ts, ip, zone, action, source, rule_id, ray, host, method, path, query, ua, country, asn, as_org)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (uid, ts, ip, zone, r.get("action"), r.get("source"), r.get("ruleId"), r.get("rayName"),
                     (r.get("clientRequestHTTPHost") or "")[:253] or None, r.get("clientRequestHTTPMethodName"),
                     (r.get("clientRequestPath") or "")[:512], (r.get("clientRequestQuery") or "")[:512],
                     (r.get("userAgent") or "")[:400], r.get("clientCountryName"), asn,
                     r.get("clientASNDescription")),
                )
                if cur.rowcount:
                    inserted += 1
                    seen = ips.setdefault(ip, [ts, ts])
                    seen[0], seen[1] = min(seen[0], ts), max(seen[1], ts)
            for ip, (first, last) in ips.items():
                w.execute(
                    """INSERT INTO ips (ip, first_seen, last_seen) VALUES (?, ?, ?)
                       ON CONFLICT(ip) DO UPDATE SET
                         first_seen = MIN(COALESCE(ips.first_seen, excluded.first_seen), excluded.first_seen),
                         last_seen  = MAX(COALESCE(ips.last_seen, excluded.last_seen), excluded.last_seen)""",
                    (ip, first, last),
                )
        return inserted, set(ips)
