"""Read side: everything the API returns is computed here from the database."""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import report
from .cf_ranges import is_cloudflare
from .classify import Classifier, cf_attack_type, is_crowdsec_jail
from .db import Database
from .geoip import is_public

RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400,
          "1y": 365 * 86400, "all": None}
BUCKETS = {"1h": 300, "24h": 3600, "7d": 21600}
BAN_LIKE = ("Ban", "Increase Ban", "Restore Ban")
ACTION_KEYS = {"ban": "Ban", "unban": "Unban", "increase": "Increase Ban", "restore": "Restore Ban",
               "repeal": "Repeal Ban", "found": "Found"}
TIMELINE_TYPES = {"Ban": "ban", "Unban": "unban", "Increase Ban": "increase", "Restore Ban": "restore",
                  "Repeal Ban": "repeal"}
MAP_POINT_LIMIT = 3000
CF_SHARE_WARN = 0.2  # share of public NPM clients that are Cloudflare proxies before warning


def normalize_range(value: str | None) -> str:
    return value if value in RANGES else "24h"


def _csv(value: str | None) -> set[str]:
    if not value:
        return set()
    return {v.strip() for v in value.split(",") if v.strip()}


def _ordinal(n: int) -> str:
    if 10 <= n % 100 <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


@dataclass
class Filters:
    countries: set = field(default_factory=set)
    attack_types: set = field(default_factory=set)
    services: set = field(default_factory=set)
    jails: set = field(default_factory=set)
    status: str = "all"
    kind: str = "all"
    q: str = ""

    @classmethod
    def from_params(cls, country=None, attack_type=None, service=None, jail=None, status=None, kind=None, q=None):
        return cls(
            countries={c.upper() if c != "--" else c for c in _csv(country)},
            attack_types=_csv(attack_type),
            services=_csv(service),
            jails=_csv(jail),
            status=status if status in ("active", "inactive") else "all",
            kind=kind if kind in ("ban", "attempt", "edge") else "all",
            q=(q or "").strip().lower()[:100],
        )


class Queries:
    def __init__(self, db: Database, classifier: Classifier, settings, runtime):
        self.db = db
        self.classify = classifier
        self.settings = settings
        self.rt = runtime  # the Collector: active bans, socket snapshot, source status, seq
        self._cache: dict = {}
        self._cache_lock = threading.Lock()

    # ── helpers ──────────────────────────────────────────────
    def window(self, rng: str) -> tuple[float, float, float | None]:
        """(now, since, span) for a range name."""
        now = time.time()
        span = RANGES[rng]
        if span is None:
            first = self.db.one(
                "SELECT MIN(t) AS t FROM (SELECT MIN(ts) AS t FROM events UNION ALL SELECT MIN(ts) FROM failures "
                "UNION ALL SELECT MIN(ts) FROM cf_events UNION ALL SELECT MIN(ts) FROM cs_alerts)")
            since = 0.0
            span_all = now - (first["t"] or now - 86400)
            return now, since, max(span_all, 3600)
        return now, now - span, span

    def _cached(self, key, builder, ttl=5.0):
        now = time.time()
        full_key = (key, self.rt.seq)
        with self._cache_lock:
            hit = self._cache.get(full_key)
            if hit and now - hit[0] < ttl:
                return hit[1]
        value = builder()
        with self._cache_lock:
            self._cache[full_key] = (now, value)
            if len(self._cache) > 32:
                for k in sorted(self._cache, key=lambda k: self._cache[k][0])[:16]:
                    self._cache.pop(k, None)
        return value

    def known_jails(self) -> list[str]:
        def build():
            rows = self.db.query("SELECT DISTINCT jail FROM events UNION SELECT DISTINCT jail FROM failures")
            names = {r["jail"] for r in rows}
            snap = self.rt.snapshot
            if snap:
                names |= {j["name"] for j in snap["jails"]}
            return sorted(names)
        return self._cached("jails", build, ttl=30)

    def geo_rows(self, ips) -> dict[str, dict]:
        ips = list(ips)
        if not ips:
            return {}
        out = {}
        if len(ips) > 800:
            for r in self.db.query("SELECT * FROM ips"):
                out[r["ip"]] = dict(r)
            return out
        marks = ",".join("?" * len(ips))
        for r in self.db.query(f"SELECT * FROM ips WHERE ip IN ({marks})", ips):
            out[r["ip"]] = dict(r)
        return out

    def _jail_filter(self, f: Filters) -> set[str] | None:
        """Jails allowed by the service/attack-type/jail filters (None = no restriction)."""
        if not (f.services or f.attack_types or f.jails):
            return None
        jails = set(self.known_jails())
        if f.jails:
            jails &= f.jails
        if f.services or f.attack_types:
            jails = self.classify.jails_matching(jails, f.services or None, f.attack_types or None)
        return jails

    # ── CrowdSec ─────────────────────────────────────────────
    def scenario_types(self) -> dict[str, str]:
        """IP -> attack type of its latest CrowdSec alert that led to a ban."""
        return self._cached("scenario_types", lambda: {r["ip"]: r["attack_type"] for r in self.db.query(
            "SELECT ip, attack_type, MAX(ts) FROM cs_alerts WHERE ip IS NOT NULL AND until IS NOT NULL GROUP BY ip")})

    def _alert_item(self, r: dict, now: float) -> dict:
        item = {k: r.get(k) for k in ("ip", "ts", "scope", "value", "scenario", "attack_type", "message", "events",
                                      "target", "origin", "until")}
        state = "simulated" if r["simulated"] else "recorded" if r["until"] is None else \
            "active" if r["until"] > now else "ended"
        return {"id": r["id"], **item, "state": state, "requests": json.loads(r["requests"] or "[]"),
                "cc": r.get("cc"), "country": r.get("country")}

    ALERT_STATES = {"active": "a.simulated = 0 AND a.until > :now", "ended": "a.simulated = 0 AND a.until <= :now",
                    "recorded": "(a.until IS NULL OR a.simulated = 1)"}

    def alerts(self, rng: str, q: str = "", scenario: str = "", state: str = "all", country: str = "",
               limit: int = 100, offset: int = 0) -> dict:
        now, since, _ = self.window(rng)
        params = {"since": since, "now": now, "limit": max(1, min(int(limit), 1000)), "offset": max(0, int(offset))}
        where = {"range": "(a.ts >= :since OR a.until > :now)"}
        if q.strip():
            params["q"] = f"%{q.strip().lower()[:100]}%"
            where["q"] = ("LOWER(COALESCE(a.value, '') || ' ' || a.scenario || ' ' || COALESCE(a.target, '') || ' ' || "
                          "COALESCE(i.country, '') || ' ' || COALESCE(i.as_org, '') || ' ' || COALESCE(i.rdns, '')) LIKE :q")
        if scenario:
            params["scenario"] = scenario
            where["scenario"] = "a.scenario = :scenario"
        if state in self.ALERT_STATES:
            where["state"] = self.ALERT_STATES[state]
        countries = sorted(_csv(country))
        if countries:
            params.update({f"c{i}": c for i, c in enumerate(countries)})
            where["country"] = f"COALESCE(i.cc, '--') IN ({', '.join(f':c{i}' for i in range(len(countries)))})"

        def source(skip=None):
            return ("FROM cs_alerts a LEFT JOIN ips i ON i.ip = a.ip WHERE "
                    + " AND ".join(v for k, v in where.items() if k != skip))
        return {
            "range": rng, "since": int(since), "total": self._count(f"SELECT COUNT(*) {source()}", params),
            "items": [self._alert_item(dict(r), now) for r in self.db.query(
                f"SELECT a.*, i.cc, i.country {source()} ORDER BY a.ts DESC, a.id DESC LIMIT :limit OFFSET :offset", params)],
            "facets": {
                "scenarios": [dict(r) for r in self.db.query(
                    f"SELECT a.scenario AS name, COUNT(*) AS count {source('scenario')} GROUP BY a.scenario "
                    "ORDER BY count DESC", params)],
                "countries": [dict(r) for r in self.db.query(
                    f"SELECT COALESCE(i.cc, '--') AS cc, COALESCE(i.country, 'Unknown') AS country, COUNT(*) AS count "
                    f"{source('country')} GROUP BY 1 ORDER BY count DESC", params)],
            },
        }

    def ban_options(self) -> list[dict]:
        """Jails for the BAN button, best first: one that also blocks at Cloudflare and whose bans end."""
        edge = self.rt.edge
        out = []
        for j in (self.rt.snapshot or {}).get("jails", []):
            unban = j.get("cloudflare_unban") or {}
            copied = edge.enabled and edge.policy == "auto" and (not edge.jails or j["name"] in edge.jails)
            own = any("cloudflare" in str(a).lower() for a in j.get("actions") or [])
            out.append({"jail": j["name"], "bantime": j.get("bantime"), "cloudflare": bool(own or copied),
                        # an action whose unban is broken or off would leave the rule behind
                        "clean": not {"off", "unfiltered"} & set(unban.values())})
        out.sort(key=lambda o: (not o["cloudflare"], not o["clean"], (o["bantime"] or 0) < 0,
                                is_crowdsec_jail(o["jail"]), -(o["bantime"] or 0), o["jail"]))
        return [{k: v for k, v in o.items() if k != "clean"} for o in out]

    @staticmethod
    def forever_option(options: list[dict]) -> dict | None:
        """The jail for a permanent ban: Cloudflare first, then one whose own bans never end."""
        return min(options, key=lambda o: (not o["cloudflare"], (o["bantime"] or 0) >= 0), default=None)

    def ip_crowdsec(self, ip: str) -> dict | None:
        cs = self.rt.crowdsec
        if not cs.enabled:
            return None
        now = time.time()
        rows = [self._alert_item(dict(r), now) for r in self.db.query(
            "SELECT * FROM cs_alerts WHERE ip = ? ORDER BY ts DESC LIMIT 20", (ip,))]
        listing = cs.listing(ip)
        active = [r for r in rows if r["state"] == "active"]
        return {"alerts": rows, "total": self._count("SELECT COUNT(*) FROM cs_alerts WHERE ip = ?", (ip,)),
                "active_until": max((r["until"] for r in active), default=None), "listing": listing,
                "stopped": self._count("SELECT SUM(n) FROM cs_stopped WHERE ip = ?", (ip,)),
                "allowlists": cs.allowlisted(ip), "sent": cs.sender.bans_on(ip)}

    def _crowdsec_analytics(self, since: float, full: bool = False) -> dict | None:
        cs = self.rt.crowdsec
        if not cs.enabled:
            return None

        def rows(sql):
            return [dict(r) for r in self.db.query(sql + f" LIMIT {-1 if full else 15}", (since,))]
        reasons = Counter(i["reason"] or "unknown" for i in cs.listed.values())
        return {
            "engine": cs.engine, "metrics_error": cs.metrics_error, "active": cs.active_count(),
            "listed": len(cs.listed) + len(cs.listed_ranges), "allowlists": cs.allowlists,
            "alerts": self._count("SELECT COUNT(*) FROM cs_alerts WHERE ts >= ?", (since,)),
            "stopped": self._count("SELECT SUM(n) FROM cs_stopped WHERE ts >= ?", (since,)),
            "scenarios": rows("SELECT scenario AS name, COUNT(*) AS count, COUNT(DISTINCT value) AS ips FROM cs_alerts "
                              "WHERE ts >= ? GROUP BY scenario ORDER BY count DESC"),
            "targets": rows("SELECT target AS name, COUNT(*) AS count, COUNT(DISTINCT value) AS ips FROM cs_alerts "
                            "WHERE ts >= ? AND target IS NOT NULL GROUP BY target ORDER BY count DESC"),
            "stopped_ips": rows("SELECT s.ip, i.cc, i.country, i.as_org, SUM(s.n) AS count, MAX(s.ts) AS last_seen "
                                "FROM cs_stopped s LEFT JOIN ips i ON i.ip = s.ip WHERE s.ts >= ? "
                                "GROUP BY s.ip ORDER BY count DESC"),
            "list_reasons": [{"name": k, "count": n} for k, n in reasons.most_common(None if full else 10)],
        }

    # ── /api/cf-rules ────────────────────────────────────────
    def cf_rules(self) -> dict:
        r = self.rt.cf_rules
        items = r.items()
        geo = self.geo_rows([i["ip"] for i in items if i["ip"]])
        for i in items:
            g = geo.get(i["ip"]) or {}
            i["cc"], i["country"] = g.get("cc"), g.get("country")
        return {"enabled": r.enabled, "checked": r.checked, "error": r.error, "items": items,
                "leftovers": sum(i["leftover"] for i in items), "zones": len(r.scopes),
                "custom": r.custom, "custom_checked": r.custom_checked, "custom_error": r.custom_error}

    # ── /api/ip/{ip}/report ──────────────────────────────────
    def abuse_report(self, ip: str) -> dict | None:
        """The last 7 days of one IP as an AbuseIPDB comment."""
        since = time.time() - 7 * 86400
        requests = [dict(r) for r in self.db.query(
            "SELECT ts, method, path, status, ua FROM http_requests WHERE ip = ? AND ts >= ? ORDER BY ts DESC LIMIT 200",
            (ip, since))]
        alerts = self.db.query("SELECT * FROM cs_alerts WHERE ip = ? AND ts >= ? ORDER BY ts DESC", (ip, since))
        if not requests:
            for a in alerts:
                requests += [r for r in json.loads(a["requests"] or "[]") if r.get("ts")]
        events = self.db.query("SELECT ts, jail, action FROM events WHERE ip = ? AND ts >= ?", (ip, since))
        fails = self.db.query("SELECT ts, jail FROM failures WHERE ip = ? AND ts >= ?", (ip, since))
        edge = self.db.query("SELECT ts, method, path, action AS status, ua, source FROM cf_events "
                             "WHERE ip = ? AND ts >= ? ORDER BY ts DESC LIMIT 100", (ip, since))
        requests += [dict(r) for r in edge]
        if not (requests or events or fails or alerts):
            return None
        types, services = Counter(a["attack_type"] for a in alerts), set()
        for jail in {r["jail"] for r in [*events, *fails]}:
            svc, atk = self.classify(jail)
            services.add(svc)
            if not (is_crowdsec_jail(jail) and types):
                types[atk] += 1
        types.update(cf_attack_type(r["source"]) for r in edge)
        kinds = [t for t, _ in types.most_common() if t not in ("Other", "Edge block")]
        hosts = {r["h"] for r in self.db.query(
            "SELECT DISTINCT host AS h FROM http_requests UNION SELECT DISTINCT host FROM cf_events "
            "UNION SELECT DISTINCT target FROM cs_alerts")} | set(self.rt.cf_rules.zone_names())
        attacks = [r["ts"] for r in [*requests, *fails, *alerts] if r["ts"]]
        return report.build(
            ip, kinds, sorted(services), list(dict.fromkeys(a["scenario"].split("/")[-1] for a in alerts)), requests,
            attacks or [r["ts"] for r in events], sum(r["action"] == "Ban" for r in events), len(fails),
            report.own_names(hosts), self.settings.ignore_ips)

    # ── IP aggregation (map, list, analytics) ────────────────
    def aggregate(self, rng: str) -> list[dict]:
        return self._cached(("agg", rng), lambda: self._aggregate(rng))

    def _aggregate(self, rng: str) -> list[dict]:
        _, since, _ = self.window(rng)
        agg: dict[str, dict] = {}

        def item(ip):
            it = agg.get(ip)
            if it is None:
                it = {"ip": ip, "bans": 0, "failures": 0, "escalations": 0, "unbans": 0, "cf_events": 0,
                      "ban_events": 0, "first_seen": None, "last_seen": None, "jails": set(),
                      "cf_types": set()}
                agg[ip] = it
            return it

        def seen(it, first, last):
            it["first_seen"] = first if it["first_seen"] is None else min(it["first_seen"], first)
            it["last_seen"] = last if it["last_seen"] is None else max(it["last_seen"], last)

        for r in self.db.query(
                """SELECT ip, jail, SUM(action = 'Ban') AS bans, SUM(action = 'Increase Ban') AS esc,
                          SUM(action IN ('Unban', 'Repeal Ban')) AS unbans, COUNT(*) AS n,
                          MIN(ts) AS first, MAX(ts) AS last
                   FROM events WHERE ts >= ? GROUP BY ip, jail""", (since,)):
            it = item(r["ip"])
            it["bans"] += r["bans"]
            it["escalations"] += r["esc"]
            it["unbans"] += r["unbans"]
            it["ban_events"] += r["n"]
            it["jails"].add(r["jail"])
            seen(it, r["first"], r["last"])
        for r in self.db.query(
                """SELECT ip, jail, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last
                   FROM failures WHERE ts >= ? GROUP BY ip, jail""", (since,)):
            it = item(r["ip"])
            it["failures"] += r["n"]
            it["jails"].add(r["jail"])
            seen(it, r["first"], r["last"])
        for r in self.db.query(
                """SELECT ip, source, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last
                   FROM cf_events WHERE ts >= ? GROUP BY ip, source""", (since,)):
            it = item(r["ip"])
            it["cf_events"] += r["n"]
            it["cf_types"].add(cf_attack_type(r["source"]))
            seen(it, r["first"], r["last"])

        active = self.rt.active_by_ip()
        for ip, bans in active.items():
            it = item(ip)
            for b in bans:
                it["jails"].add(b["jail"])
                if it["first_seen"] is None and b.get("since"):
                    seen(it, b["since"], b["since"])

        edge = self.rt.edge.blocked_ips() if self.rt.edge.enabled else set()
        edge |= self.rt.cf_rules.blocked_ips()
        caught = self.scenario_types()
        geo = self.geo_rows(agg.keys())
        out = []
        for ip, it in agg.items():
            g = geo.get(ip) or {}
            bans = active.get(ip) or []
            services, attacks = set(), set(it.pop("cf_types"))
            for jail in it["jails"]:
                svc, atk = self.classify(jail)
                services.add(svc)
                attacks.add(caught.get(ip, atk) if is_crowdsec_jail(jail) else atk)
            if it["cf_events"]:
                services.add("Cloudflare edge")
            if it["ban_events"] or bans:
                kind = "ban"
            elif it["failures"]:
                kind = "attempt"
            else:
                kind = "edge"
            permanent = any(b.get("permanent") for b in bans)
            ends = [b["until"] for b in bans if b.get("until")]
            if it["last_seen"] is None:
                it["last_seen"] = g.get("last_seen")
                it["first_seen"] = g.get("first_seen")
            it.update(
                cc=g.get("cc"), country=g.get("country"), city=g.get("city"), region=g.get("region"),
                lat=g.get("lat"), lon=g.get("lon"), asn=g.get("asn"), as_org=g.get("as_org"),
                rdns=g.get("rdns"), kind=kind, active=bool(bans),
                ban_end=None if permanent or not ends else max(ends), permanent=permanent,
                jails=sorted(it["jails"]), services=sorted(services), attack_types=sorted(attacks),
                is_cloudflare=is_cloudflare(ip), edge_blocked=ip in edge,
                listed=self.rt.crowdsec.listing(ip) is not None,
            )
            del it["ban_events"]
            it["_search"] = " ".join(str(x).lower() for x in (
                ip, it["rdns"] or "", it["city"] or "", it["country"] or "", it["as_org"] or "", it["cc"] or "",
                " ".join(it["jails"])))
            out.append(it)
        out.sort(key=lambda x: x["last_seen"] or 0, reverse=True)
        return out

    @staticmethod
    def _matches(it: dict, f: Filters, skip: str | None = None) -> bool:
        if skip != "country" and f.countries and (it["cc"] or "--") not in f.countries:
            return False
        if skip != "attack_type" and f.attack_types and not f.attack_types.intersection(it["attack_types"]):
            return False
        if skip != "service" and f.services and not f.services.intersection(it["services"]):
            return False
        if skip != "jail" and f.jails and not f.jails.intersection(it["jails"]):
            return False
        if skip != "status":
            if f.status == "active" and not it["active"]:
                return False
            if f.status == "inactive" and it["active"]:
                return False
        if skip != "kind" and f.kind != "all" and it["kind"] != f.kind:
            return False
        if f.q and f.q not in it["_search"]:
            return False
        return True

    @staticmethod
    def _public(it: dict) -> dict:
        return {k: v for k, v in it.items() if not k.startswith("_") and k not in ("lat", "lon", "region")}

    # ── /api/summary ─────────────────────────────────────────
    def summary(self, rng: str) -> dict:
        return self._cached(("summary", rng), lambda: self._summary(rng))

    def _count(self, sql: str, params) -> int:
        row = self.db.one(sql, params)
        return int(row[0] or 0) if row else 0

    def _summary(self, rng: str) -> dict:
        now, since, span = self.window(rng)
        prev_since = since - span if RANGES[rng] else None

        def window_counts(lo, hi):
            return {
                "bans": self._count("SELECT COUNT(*) FROM events WHERE action = 'Ban' AND ts >= ? AND ts < ?", (lo, hi)),
                "failures": self._count("SELECT COUNT(*) FROM failures WHERE ts >= ? AND ts < ?", (lo, hi)),
                "cf_events": self._count("SELECT COUNT(*) FROM cf_events WHERE ts >= ? AND ts < ?", (lo, hi)),
                "cs_alerts": self._count("SELECT COUNT(*) FROM cs_alerts WHERE ts >= ? AND ts < ?", (lo, hi)),
                "cs_stopped": self._count("SELECT SUM(n) FROM cs_stopped WHERE ts >= ? AND ts < ?", (lo, hi)),
                "unique_ips": self._count(
                    """SELECT COUNT(*) FROM (SELECT ip FROM events WHERE ts >= ? AND ts < ?
                       UNION SELECT ip FROM failures WHERE ts >= ? AND ts < ?
                       UNION SELECT ip FROM cf_events WHERE ts >= ? AND ts < ?)""", (lo, hi) * 3),
            }

        cur = window_counts(since, now + 1)
        prev = window_counts(prev_since, since) if prev_since is not None else None
        countries = self._count(
            """SELECT COUNT(DISTINCT cc) FROM ips WHERE cc IS NOT NULL AND ip IN (
                   SELECT ip FROM events WHERE ts >= ? UNION SELECT ip FROM failures WHERE ts >= ?
                   UNION SELECT ip FROM cf_events WHERE ts >= ?)""", (since,) * 3)
        repeat = self._count(
            "SELECT COUNT(*) FROM (SELECT ip FROM events WHERE action = 'Ban' AND ts >= ? GROUP BY ip HAVING COUNT(*) > 1)",
            (since,))
        escalations = self._count("SELECT COUNT(*) FROM events WHERE action = 'Increase Ban' AND ts >= ?", (since,))
        active_ips = self.rt.active_by_ip()

        kpis = {
            "active_bans": len(active_ips),
            "edge_blocked": self.rt.edge.blocked_count() if self.rt.edge.enabled else None,
            "bans": cur["bans"], "bans_prev": prev["bans"] if prev else None,
            "failures": cur["failures"], "failures_prev": prev["failures"] if prev else None,
            "unique_ips": cur["unique_ips"], "unique_ips_prev": prev["unique_ips"] if prev else None,
            "countries": countries,
            "repeat_offenders": repeat,
            "escalations": escalations,
            "cf_events": cur["cf_events"], "cf_events_prev": prev["cf_events"] if prev else None,
            "cs_alerts": cur["cs_alerts"], "cs_alerts_prev": prev["cs_alerts"] if prev else None,
            "cs_stopped": cur["cs_stopped"], "cs_stopped_prev": prev["cs_stopped"] if prev else None,
            "cs_listed": len(self.rt.crowdsec.listed) + len(self.rt.crowdsec.listed_ranges),
            "cf_rules": len(self.rt.cf_rules.rules) if self.rt.cf_rules.checked else None,
        }

        n = 24
        start = since if RANGES[rng] else now - span
        bucket = max(60.0, span / n)
        spark = {"bucket": int(bucket), "start": int(start), "bans": [0] * n, "failures": [0] * n, "cf_events": [0] * n,
                 "cs_alerts": [0] * n, "cs_stopped": [0] * n}
        for key, sql in (
            ("bans", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM events WHERE action = 'Ban' AND ts >= ? GROUP BY b"),
            ("failures", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM failures WHERE ts >= ? GROUP BY b"),
            ("cf_events", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM cf_events WHERE ts >= ? GROUP BY b"),
            ("cs_alerts", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM cs_alerts WHERE ts >= ? GROUP BY b"),
            ("cs_stopped", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, SUM(n) AS n FROM cs_stopped WHERE ts >= ? GROUP BY b"),
        ):
            for r in self.db.query(sql, (start, bucket, start)):
                if 0 <= r["b"] < n:
                    spark[key][r["b"]] += r["n"]
                elif r["b"] == n:  # the current, still-filling moment
                    spark[key][n - 1] += r["n"]

        return {
            "now": int(now), "range": rng, "since": int(since), "seq": self.rt.seq,
            "refresh_seconds": self.settings.refresh_seconds,
            "kpis": kpis, "spark": spark,
            "sources": self.rt.sources(),
            "warnings": self.warnings(),
            "jails": self.known_jails(),
            "home": self.settings.home,
        }

    def f2b_cloudflare_actions(self) -> dict[str, list[str]]:
        """Jails that run one of fail2ban's own Cloudflare actions (cloudflare, cloudflare-token), by jail."""
        out = {}
        for j in (self.rt.snapshot or {}).get("jails", []):
            names = [a for a in j.get("actions") or [] if "cloudflare" in str(a).lower()]
            if names:
                out[j["name"]] = names
        return out

    def f2b_cloudflare_unban(self) -> dict[str, dict[str, str]]:
        """How each jail's Cloudflare actions lift a ban: fixed, unfiltered, off or unknown (see f2b_socket)."""
        return {j["name"]: j["cloudflare_unban"] for j in (self.rt.snapshot or {}).get("jails", [])
                if j.get("cloudflare_unban")}

    def _f2b_cloudflare_warning(self) -> str | None:
        by_jail = self.f2b_cloudflare_actions()
        if not by_jail:
            return None
        jails = ", ".join(sorted(by_jail))
        names = sorted({a for v in by_jail.values() for a in v})
        states = self.f2b_cloudflare_unban()
        unfiltered = sorted(j for j, acts in states.items() if "unfiltered" in acts.values())
        off = sorted(j for j, acts in states.items() if "off" in acts.values())
        guide = "The deployment guide (docs/DEPLOYMENT.md) shows how to fix it."
        bug = (f"Its unban in {', '.join(unfiltered)} is fail2ban 1.1.0's, which can delete the wrong rule in "
               "Cloudflare (fixed in fail2ban 1.1.1).") if unfiltered else ""
        if self.rt.edge.enabled:
            return (f"fail2ban's own Cloudflare action ({', '.join(names)}) runs in {jails}, and CF_BLOCK copies "
                    "the same bans to Cloudflare. Use one: remove the action from the jail, or turn CF_BLOCK off. "
                    f"{bug}").strip()
        if unfiltered:
            return f"fail2ban's own Cloudflare action: {bug} {guide}"
        if off:
            return (f"fail2ban's own Cloudflare action in {', '.join(off)} has its unban switched off, so addresses "
                    f"you unban stay blocked at Cloudflare. {guide}")
        return None

    def warnings(self) -> list[str]:
        out = []
        s = self.settings
        f2b_cf = self._f2b_cloudflare_warning()
        if f2b_cf:
            out.append(f2b_cf)
        if s.cf_block in ("manual", "auto") and not s.cf_block_enabled:
            out.append(f"CF_BLOCK={s.cf_block} is set, but blocking at Cloudflare needs CF_API_TOKEN and either "
                       "CF_ZONE_IDS or CF_ACCOUNT_ID. Nothing is being blocked at Cloudflare.")
        if self.rt.edge.enabled and self.rt.edge.auth_error:
            perm = ("Account › Account Firewall Access Rules › Edit" if s.cf_account_id
                    else "Zone › Firewall Services › Edit")
            out.append(f"Cloudflare refused to manage IP Access Rules ({self.rt.edge.auth_error[:120]}). "
                       f"Give the API token the permission {perm}; banned IPs are not being blocked at Cloudflare.")
        if s.crowdsec_url and not s.crowdsec_enabled:
            out.append("CROWDSEC_URL is set, but CROWDSEC_PASSWORD isn't, so nothing is read from CrowdSec.")
        if self.rt.crowdsec.error:
            why = self.rt.crowdsec.error
            out.append(f"CrowdSec isn't connected: {why}{'' if why.endswith('?') else '.'}"
                       + (" The alerts and lists here are from the last time it answered."
                          if self.db.get_state("cs_last_poll") is not None else ""))
        if s.crowdsec_send_bans:
            why = "CROWDSEC_SEND_BANS is on, but fail2ban's bans aren't sent to CrowdSec: "
            if not s.crowdsec_enabled:
                out.append(why + "it needs CROWDSEC_PASSWORD.")
            elif self.rt.ready.is_set() and self.rt.snapshot is None:
                out.append(why + "it needs fail2ban's socket, which isn't answering.")
            elif self.rt.crowdsec.send_error and not self.rt.crowdsec.error:
                out.append(f"CrowdSec didn't take fail2ban's bans: {self.rt.crowdsec.send_error[:200]}")
        cf_banned = [ip for ip in self.rt.active_by_ip() if is_cloudflare(ip)]
        if cf_banned:
            out.append(
                f"{len(cf_banned)} banned IP{'s' if len(cf_banned) != 1 else ''} belong to Cloudflare. An app is "
                "logging Cloudflare's address instead of the visitor's, so the ban blocks Cloudflare, not the attacker. "
                "Configure the real visitor IP (CF-Connecting-IP) in NPM and the app.")
        share = getattr(self.rt.npm, "cloudflare_share", 0) if self.rt.npm else 0
        if share > CF_SHARE_WARN:
            out.append(
                f"{share:.0%} of recent NPM requests from the internet show a Cloudflare address as the client, not "
                "the visitor's. Add real_ip_header CF-Connecting-IP; to NPM (see the deployment guide), or fail2ban "
                "bans Cloudflare instead of the attacker.")
        if self.rt.geoip.enabled and not self.rt.geoip.status.get("ok"):
            out.append("No GeoIP database is loaded yet, so new IPs can't be placed on the map. "
                       "It downloads automatically; check the container's internet access if this stays.")
        return out

    # ── /api/map ─────────────────────────────────────────────
    def map_data(self, rng: str) -> dict:
        _, since, _ = self.window(rng)
        items = self.aggregate(rng)
        points, unlocated = [], 0
        countries: dict[str, dict] = {}
        for it in items:
            if it["cc"]:
                c = countries.setdefault(it["cc"], {"cc": it["cc"], "country": it["country"], "ips": 0,
                                                    "bans": 0, "failures": 0, "cf_events": 0})
                c["ips"] += 1
                c["bans"] += it["bans"]
                c["failures"] += it["failures"]
                c["cf_events"] += it["cf_events"]
            if it["lat"] is None or it["lon"] is None:
                unlocated += 1
                continue
            if len(points) < MAP_POINT_LIMIT:
                points.append({k: it[k] for k in (
                    "ip", "lat", "lon", "cc", "country", "city", "asn", "as_org", "kind", "active", "bans",
                    "failures", "cf_events", "first_seen", "last_seen", "jails", "services", "attack_types")})
        return {
            "range": rng, "since": int(since), "home": self.settings.home, "points": points,
            "countries": sorted(countries.values(), key=lambda c: (c["bans"], c["failures"], c["ips"]), reverse=True),
            "unlocated": unlocated,
        }

    # ── /api/ips ─────────────────────────────────────────────
    SORT_KEYS = {"last_seen", "first_seen", "bans", "failures", "cf_events", "ip", "country"}

    def ip_list(self, rng: str, f: Filters, sort: str = "last_seen", order: str = "desc",
                limit: int = 100, offset: int = 0) -> dict:
        _, since, _ = self.window(rng)
        items = self.aggregate(rng)
        matched = [it for it in items if self._matches(it, f)]
        sort = sort if sort in self.SORT_KEYS else "last_seen"
        reverse = order != "asc"

        def key(it):
            if sort == "ip":
                try:
                    a = ipaddress.ip_address(it["ip"])
                    return (a.version, int(a))
                except ValueError:
                    return (9, 0)
            if sort == "country":
                return (it["country"] or "~").lower()
            return it[sort] or 0
        matched.sort(key=key, reverse=reverse)

        facets = {"countries": [], "attack_types": [], "services": [], "jails": [],
                  "status": {"active": 0, "inactive": 0}, "kinds": {"ban": 0, "attempt": 0, "edge": 0}}
        cc_counter, cc_names = Counter(), {}
        atk, svc, jl = Counter(), Counter(), Counter()
        for it in items:
            if self._matches(it, f, skip="country"):
                cc = it["cc"] or "--"
                cc_counter[cc] += 1
                cc_names[cc] = it["country"] or "Unknown"
            if self._matches(it, f, skip="attack_type"):
                atk.update(it["attack_types"])
            if self._matches(it, f, skip="service"):
                svc.update(it["services"])
            if self._matches(it, f, skip="jail"):
                jl.update(it["jails"])
            if self._matches(it, f, skip="status"):
                facets["status"]["active" if it["active"] else "inactive"] += 1
            if self._matches(it, f, skip="kind"):
                facets["kinds"][it["kind"]] += 1
        facets["countries"] = [{"cc": cc, "country": cc_names[cc], "count": n} for cc, n in cc_counter.most_common()]
        facets["attack_types"] = [{"name": k, "count": n} for k, n in atk.most_common()]
        facets["services"] = [{"name": k, "count": n} for k, n in svc.most_common()]
        facets["jails"] = [{"name": k, "count": n} for k, n in jl.most_common()]

        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        return {
            "range": rng, "since": int(since), "total": len(matched),
            "items": [self._public(it) for it in matched[offset: offset + limit]],
            "facets": facets,
        }

    # ── /api/events ──────────────────────────────────────────
    def events(self, rng: str, f: Filters, actions: set[str] | None = None, ip: str | None = None,
               limit: int = 200, offset: int = 0) -> dict:
        _, since, _ = self.window(rng)
        wanted = {ACTION_KEYS[a] for a in (actions or set()) if a in ACTION_KEYS}
        if not wanted:
            wanted = set(ACTION_KEYS.values()) - {"Found"}
        jail_set = self._jail_filter(f)
        # CrowdSec's jail has no attack type of its own: match the type of what each IP was caught for
        by_scenario = [j for j in self.known_jails() if f.attack_types and is_crowdsec_jail(j)
                       and (not f.jails or j in f.jails) and (not f.services or self.classify.service(j) in f.services)]
        facets = self.ip_list(rng, f, limit=1)["facets"]
        empty = {"range": rng, "since": int(since), "total": 0, "items": [], "facets": facets}

        where, params = ["t.ts >= ?"], [since]
        if jail_set is not None:
            jail_set = jail_set - set(by_scenario)
            if not jail_set and not by_scenario:
                return empty
            options = []
            if jail_set:
                options.append(f"t.jail IN ({','.join('?' * len(jail_set))})")
                params.extend(sorted(jail_set))
            if by_scenario:
                caught = self.scenario_types()
                ips = [ip for ip, kind in caught.items() if kind in f.attack_types]
                options.append(f"(t.jail IN ({','.join('?' * len(by_scenario))}) AND t.ip IN (SELECT value FROM json_each(?)))")
                params.extend([*by_scenario, json.dumps(ips)])
            where.append("(" + " OR ".join(options) + ")")
        if f.countries:
            parts = []
            known = [c for c in f.countries if c != "--"]
            if known:
                parts.append(f"i.cc IN ({','.join('?' * len(known))})")
                params.extend(known)
            if "--" in f.countries:
                parts.append("i.cc IS NULL")
            where.append("(" + " OR ".join(parts) + ")")
        if ip:
            where.append("t.ip = ?")
            params.append(ip)
        if f.q:
            like = f"%{f.q}%"
            where.append("(LOWER(t.ip) LIKE ? OR LOWER(COALESCE(i.country, '')) LIKE ? OR LOWER(COALESCE(i.city, '')) LIKE ? "
                         "OR LOWER(COALESCE(i.as_org, '')) LIKE ? OR LOWER(COALESCE(i.rdns, '')) LIKE ? OR LOWER(t.jail) LIKE ?)")
            params.extend([like] * 6)
        if f.status == "active":
            active_ips = list(self.rt.active_by_ip())
            if not active_ips:
                return empty
            where.append(f"t.ip IN ({','.join('?' * len(active_ips))})")
            params.extend(active_ips)

        parts, part_params = [], []
        event_actions = sorted(wanted - {"Found"})
        if event_actions:
            parts.append(
                f"SELECT 'e' || id AS id, ts, action, jail, ip, count, duration, ban_end, permanent FROM events "
                f"WHERE ts >= ? AND action IN ({','.join('?' * len(event_actions))})")
            part_params.extend([since, *event_actions])
        if "Found" in wanted:
            parts.append("SELECT 'f' || id AS id, ts, 'Found' AS action, jail, ip, NULL, NULL, NULL, 0 FROM failures WHERE ts >= ?")
            part_params.append(since)
        base = " UNION ALL ".join(parts)
        cond = " AND ".join(where)
        sql_from = f"FROM ({base}) t LEFT JOIN ips i ON i.ip = t.ip WHERE {cond}"
        total = self._count(f"SELECT COUNT(*) {sql_from}", [*part_params, *params])
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        rows = self.db.query(
            f"SELECT t.*, i.cc, i.country, i.city, i.lat, i.lon {sql_from} ORDER BY t.ts DESC, t.id DESC LIMIT ? OFFSET ?",
            [*part_params, *params, limit, offset])
        return {"range": rng, "since": int(since), "total": total, "items": [self._event_item(dict(r)) for r in rows],
                "facets": facets}

    def _event_item(self, r: dict) -> dict:
        svc, atk = self.classify(r["jail"])
        if is_crowdsec_jail(r["jail"]):
            atk = self.scenario_types().get(r["ip"], atk)
        return {
            "id": r["id"], "ts": r["ts"], "action": r["action"], "jail": r["jail"], "service": svc,
            "attack_type": atk, "ip": r["ip"], "cc": r.get("cc"), "country": r.get("country"),
            "city": r.get("city"), "lat": r.get("lat"), "lon": r.get("lon"), "count": r.get("count"),
            "duration": r.get("duration"), "ban_end": r.get("ban_end"), "permanent": bool(r.get("permanent")),
        }

    def enrich_new_events(self, events: list[dict]) -> list[dict]:
        """Shape freshly ingested events for the live stream (newest first)."""
        geo = self.geo_rows({e["ip"] for e in events})
        out = []
        for e in sorted(events, key=lambda e: (e["ts"], e["id"]), reverse=True)[:20]:
            g = geo.get(e["ip"]) or {}
            out.append(self._event_item({**e, "id": f"e{e['id']}", **{k: g.get(k) for k in ("cc", "country", "city", "lat", "lon")}}))
        return out

    # ── /api/ip/{ip} ─────────────────────────────────────────
    def ip_detail(self, ip: str, can_control: bool, can_edge: bool = False) -> dict | None:
        row = self.db.one("SELECT * FROM ips WHERE ip = ?", (ip,))
        g = dict(row) if row else {}
        counts = self.db.one(
            """SELECT
                 (SELECT COUNT(*) FROM events WHERE ip = :ip AND action = 'Ban') AS bans,
                 (SELECT COUNT(*) FROM events WHERE ip = :ip AND action = 'Increase Ban') AS escalations,
                 (SELECT COUNT(*) FROM events WHERE ip = :ip AND action IN ('Unban', 'Repeal Ban')) AS unbans,
                 (SELECT COUNT(*) FROM events WHERE ip = :ip) AS all_events,
                 (SELECT COUNT(*) FROM failures WHERE ip = :ip) AS failures,
                 (SELECT COUNT(*) FROM cf_events WHERE ip = :ip) AS cf_events,
                 (SELECT COUNT(*) FROM http_requests WHERE ip = :ip) AS http_requests,
                 (SELECT MIN(ts) FROM http_requests WHERE ip = :ip) AS http_first,
                 (SELECT MAX(ts) FROM http_requests WHERE ip = :ip) AS http_last,
                 (SELECT COUNT(*) FROM cf_blocks WHERE ip = :ip) + (SELECT COUNT(*) FROM cf_manual WHERE ip = :ip)
                   AS edge_rows""", {"ip": ip})
        active = self.rt.active_by_ip().get(ip, [])
        crowdsec = self.ip_crowdsec(ip)
        listed = bool(crowdsec and (crowdsec["listing"] or crowdsec["total"]))
        if not listed and not row and not active and not (counts["all_events"] or counts["failures"] or counts["cf_events"]
                                          or counts["http_requests"] or counts["edge_rows"]):
            return None
        if not g.get("geo_db") and self.rt.geoip:
            looked = self.rt.geoip.lookup(ip)
            if looked:
                g.update(looked)

        try:
            addr = ipaddress.ip_address(ip)
            version, private = addr.version, not self.rt.is_public(ip)
        except ValueError:
            version, private = None, False

        # per jail
        per_jail: dict[str, dict] = {}
        for r in self.db.query(
                "SELECT jail, SUM(action = 'Ban') AS bans, MAX(ts) AS last FROM events WHERE ip = ? GROUP BY jail", (ip,)):
            per_jail[r["jail"]] = {"jail": r["jail"], "bans": r["bans"], "failures": 0, "last": r["last"]}
        for r in self.db.query("SELECT jail, COUNT(*) AS n, MAX(ts) AS last FROM failures WHERE ip = ? GROUP BY jail", (ip,)):
            j = per_jail.setdefault(r["jail"], {"jail": r["jail"], "bans": 0, "failures": 0, "last": r["last"]})
            j["failures"] = r["n"]
            j["last"] = max(j["last"] or 0, r["last"] or 0)
        for b in active:
            per_jail.setdefault(b["jail"], {"jail": b["jail"], "bans": 0, "failures": 0, "last": b.get("since")})
        jails = []
        for j in sorted(per_jail.values(), key=lambda j: j["last"] or 0, reverse=True):
            svc, atk = self.classify(j["jail"])
            if is_crowdsec_jail(j["jail"]):
                atk = self.scenario_types().get(ip, atk)
            jails.append({**j, "service": svc, "attack_type": atk})

        # 30-day activity
        now = time.time()
        bucket, n = 86400, 30
        start = now - n * bucket
        activity = {"bucket": bucket, "start": int(start), "bans": [0] * n, "failures": [0] * n}
        for key, sql in (("bans", "SELECT ts FROM events WHERE ip = ? AND action = 'Ban' AND ts >= ?"),
                         ("failures", "SELECT ts FROM failures WHERE ip = ? AND ts >= ?")):
            for r in self.db.query(sql, (ip, start)):
                idx = min(n - 1, int((r["ts"] - start) // bucket))
                activity[key][idx] += 1

        # timeline
        timeline = []
        for r in self.db.query("SELECT * FROM events WHERE ip = ? ORDER BY ts DESC, id DESC LIMIT 200", (ip,)):
            detail = None
            if r["action"] == "Increase Ban":
                nth = f" ({_ordinal(r['count'])} ban)" if r["count"] else ""
                detail = f"Banned permanently{nth}" if r["permanent"] else f"Ban extended to {r['duration']}{nth}"
            timeline.append({"ts": r["ts"], "type": TIMELINE_TYPES.get(r["action"], "ban"), "jail": r["jail"], "detail": detail})
        for r in self.db.query("SELECT ts, jail FROM failures WHERE ip = ? ORDER BY ts DESC LIMIT 200", (ip,)):
            timeline.append({"ts": r["ts"], "type": "found", "jail": r["jail"], "detail": None})

        http = None
        if self.rt.npm and self.rt.npm.enabled:
            recent = [dict(r) for r in self.db.query(
                "SELECT ts, host, method, uri AS path, status, ua FROM http_requests WHERE ip = ? ORDER BY ts DESC LIMIT 30", (ip,))]
            for r in recent[:100]:
                timeline.append({"ts": r["ts"], "type": "http", "jail": None,
                                 "detail": f"{r['method']} {r['host']}{r['path']} → {r['status']}"})
            http = {
                "total": counts["http_requests"],
                "recent": recent,
                "top_paths": [dict(r) for r in self.db.query(
                    "SELECT path, COUNT(*) AS count FROM http_requests WHERE ip = ? GROUP BY path ORDER BY count DESC LIMIT 10", (ip,))],
                "hosts": [dict(r) for r in self.db.query(
                    "SELECT host, COUNT(*) AS count FROM http_requests WHERE ip = ? GROUP BY host ORDER BY count DESC LIMIT 10", (ip,))],
                "user_agents": [dict(r) for r in self.db.query(
                    "SELECT ua, COUNT(*) AS count FROM http_requests WHERE ip = ? GROUP BY ua ORDER BY count DESC LIMIT 5", (ip,))],
                "statuses": [dict(r) for r in self.db.query(
                    "SELECT status, COUNT(*) AS count FROM http_requests WHERE ip = ? GROUP BY status ORDER BY count DESC", (ip,))],
            }

        cloudflare = None
        if self.rt.cloudflare and self.rt.cloudflare.enabled:
            recent = [dict(r) for r in self.db.query(
                """SELECT ts, action, source, host, method, path, ua, ray, rule_id, country
                   FROM cf_events WHERE ip = ? ORDER BY ts DESC LIMIT 30""", (ip,))]
            for r in recent:
                timeline.append({"ts": r["ts"], "type": "cf", "jail": None,
                                 "detail": " · ".join(x for x in (r["action"], r["source"], r["path"]) if x)})
            cloudflare = {
                "total": counts["cf_events"],
                "recent": recent,
                "actions": [dict(r) for r in self.db.query(
                    "SELECT action, COUNT(*) AS count FROM cf_events WHERE ip = ? GROUP BY action ORDER BY count DESC", (ip,))],
            }
        f2b_cf = self.f2b_cloudflare_actions()
        f2b_jails = sorted({b["jail"] for b in active if b["jail"] in f2b_cf})
        unban_states = {st for j, acts in self.f2b_cloudflare_unban().items() if j in f2b_jails
                        for st in acts.values()}
        edge = {"enabled": False, "cloudflare_events": bool(self.rt.cloudflare and self.rt.cloudflare.enabled),
                # jails holding this IP whose fail2ban config already copies the ban to Cloudflare
                "f2b_action_jails": f2b_jails,
                # what unbanning does to that copy: the worst case across those jails
                "f2b_action_unban": next((st for st in ("unfiltered", "off", "unknown") if st in unban_states),
                                         "fixed" if unban_states else ("unknown" if f2b_jails else None))}
        if self.rt.edge.enabled or counts["edge_rows"]:
            timeline.extend(self.rt.edge.timeline(ip))
        if self.rt.edge.enabled:
            edge.update(self.rt.edge.detail(ip))
            edge["can_control"] = can_edge
        for a in (crowdsec or {}).get("alerts", []):
            timeline.append({"ts": a["ts"], "type": "alert", "jail": None,
                             "detail": f"{a['scenario']} · {a['events']} events" + (f" · {a['target']}" if a["target"] else "")})
        timeline.sort(key=lambda t: t["ts"], reverse=True)
        rule = self.rt.cf_rules.for_ip(ip)

        first_seen = min((x for x in (g.get("first_seen"), counts["http_first"]) if x), default=None)
        last_seen = max((x for x in (g.get("last_seen"), counts["http_last"]) if x), default=None)

        rdns_status = "disabled"
        if self.rt.rdns.enabled and not private:
            if g.get("rdns_status"):
                rdns_status = g["rdns_status"]
            else:
                rdns_status = "pending"
                self.rt.rdns.request([ip])
        elif g.get("rdns"):
            rdns_status = "ok"

        geo = None
        if g.get("cc") or g.get("lat") is not None:
            geo = {k: g.get(k) for k in ("cc", "country", "region", "city", "continent", "lat", "lon")}

        return {
            "ip": ip, "version": version, "is_private": private, "is_cloudflare": is_cloudflare(ip),
            "geo": geo, "asn": g.get("asn"), "as_org": g.get("as_org"),
            "rdns": g.get("rdns"), "rdns_status": rdns_status,
            "active": bool(active),
            "bans_active": [{k: b.get(k) for k in ("jail", "since", "until", "permanent", "source")} for b in active],
            "stats": {
                "bans": counts["bans"], "failures": counts["failures"], "escalations": counts["escalations"],
                "unbans": counts["unbans"], "cf_events": counts["cf_events"], "http_requests": counts["http_requests"],
                "first_seen": first_seen, "last_seen": last_seen,
            },
            "jails": jails,
            "activity": activity,
            "timeline": timeline[:200],
            "http": http,
            "cloudflare": cloudflare,
            "edge": edge,
            "cf_rule": rule,
            "crowdsec": crowdsec,
            "links": {
                "abuseipdb": f"https://www.abuseipdb.com/check/{ip}",
                "shodan": f"https://www.shodan.io/host/{ip}",
                "virustotal": f"https://www.virustotal.com/gui/ip-address/{ip}",
                "ipinfo": f"https://ipinfo.io/{ip}",
            },
            "can_control": can_control,
            "ban_options": (options := self.ban_options()),
            "ban_forever": self.forever_option(options),
            "jails_available": [j["name"] for j in (self.rt.snapshot or {}).get("jails", [])] or self.known_jails(),
        }

    # ── /api/analytics ───────────────────────────────────────
    def analytics(self, rng: str, full: bool = False) -> dict:
        """full: complete lists instead of the top entries (for the CSV export)."""
        return self._cached(("analytics", rng, full), lambda: self._analytics(rng, full), ttl=15)

    def _analytics(self, rng: str, full: bool = False) -> dict:
        n_top, n_http = (None, -1) if full else (15, 20)
        now, since, span = self.window(rng)
        bucket = BUCKETS.get(rng, 86400)
        start = since if RANGES[rng] else now - span
        if (now - start) / bucket > 400:
            bucket = 7 * 86400
        if bucket >= 86400:
            start = self._local_midnight(start, weekly=bucket > 86400)
        nb = int((now - start) // bucket) + 1

        timeline = [{"t": int(start + i * bucket), "bans": 0, "failures": 0, "cf_events": 0, "unique_ips": 0,
                     "cs_alerts": 0, "cs_stopped": 0}
                    for i in range(nb)]

        def fill(key, sql, params):
            for r in self.db.query(sql, params):
                if 0 <= r["b"] < nb:
                    timeline[r["b"]][key] += r["n"]

        fill("bans", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM events WHERE action = 'Ban' AND ts >= ? GROUP BY b",
             (start, bucket, start))
        fill("failures", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM failures WHERE ts >= ? GROUP BY b",
             (start, bucket, start))
        fill("cf_events", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM cf_events WHERE ts >= ? GROUP BY b",
             (start, bucket, start))
        fill("cs_alerts", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM cs_alerts WHERE ts >= ? GROUP BY b",
             (start, bucket, start))
        fill("cs_stopped", "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, SUM(n) AS n FROM cs_stopped WHERE ts >= ? GROUP BY b",
             (start, bucket, start))
        fill("unique_ips",
             """SELECT b, COUNT(DISTINCT ip) AS n FROM (
                    SELECT CAST((ts - ?) / ? AS INTEGER) AS b, ip FROM events WHERE ts >= ?
                    UNION ALL SELECT CAST((ts - ?) / ? AS INTEGER), ip FROM failures WHERE ts >= ?
                    UNION ALL SELECT CAST((ts - ?) / ? AS INTEGER), ip FROM cf_events WHERE ts >= ?) GROUP BY b""",
             (start, bucket, start) * 3)

        nvr = [{"t": int(start + i * bucket), "new": 0, "returning": 0} for i in range(nb)]
        for r in self.db.query(
                """WITH first AS (SELECT ip, MIN(ts) AS f FROM events WHERE action = 'Ban' GROUP BY ip),
                        cur AS (SELECT DISTINCT CAST((ts - ?) / ? AS INTEGER) AS b, ip FROM events
                                WHERE action = 'Ban' AND ts >= ?)
                   SELECT cur.b AS b, SUM(first.f >= ? + cur.b * ?) AS new, SUM(first.f < ? + cur.b * ?) AS ret
                   FROM cur JOIN first ON first.ip = cur.ip GROUP BY cur.b""",
                (start, bucket, start, start, bucket, start, bucket)):
            if 0 <= r["b"] < nb:
                nvr[r["b"]]["new"] = r["new"] or 0
                nvr[r["b"]]["returning"] = r["ret"] or 0

        # weekday × hour, in the configured time zone
        cells = defaultdict(int)
        tz = self.settings.tz
        for r in self.db.query(
                """SELECT CAST(ts / 3600 AS INTEGER) AS h, COUNT(*) AS n FROM (
                       SELECT ts FROM events WHERE action = 'Ban' AND ts >= ?
                       UNION ALL SELECT ts FROM failures WHERE ts >= ?) GROUP BY h""", (since, since)):
            local = datetime.fromtimestamp(r["h"] * 3600, tz)
            cells[(local.weekday(), local.hour)] += r["n"]
        heat = [[d, h, n] for (d, h), n in sorted(cells.items())]

        items = self.aggregate(rng)
        by_country: dict[str, dict] = {}
        by_asn: dict = {}
        for it in items:
            cc = it["cc"] or "--"
            c = by_country.setdefault(cc, {"cc": cc, "country": it["country"] or "Unknown", "ips": 0, "bans": 0,
                                           "failures": 0, "cf_events": 0})
            if it["asn"]:
                a = by_asn.setdefault(it["asn"], {"asn": it["asn"], "as_org": it["as_org"], "ips": 0, "bans": 0,
                                                  "failures": 0, "cf_events": 0})
            else:
                a = None
            for target in (c, a):
                if target is None:
                    continue
                target["ips"] += 1
                target["bans"] += it["bans"]
                target["failures"] += it["failures"]
                target["cf_events"] += it["cf_events"]

        def top(d, n=n_top):
            return sorted(d.values(), key=lambda x: (x["bans"], x["failures"], x["ips"], x.get("cf_events", 0)),
                          reverse=True)[:n]

        # per jail, then rolled up by service and attack type (CrowdSec's jail splits by what it caught)
        caught = self.scenario_types()
        jail_stats: dict[tuple, dict] = {}
        jail_ips: dict[tuple, set] = defaultdict(set)

        def group(r):
            return r["jail"], caught.get(r["ip"]) if is_crowdsec_jail(r["jail"]) else None
        for r in self.db.query("SELECT jail, ip, SUM(action = 'Ban') AS bans FROM events WHERE ts >= ? GROUP BY jail, ip", (since,)):
            s = jail_stats.setdefault(group(r), {"bans": 0, "failures": 0})
            s["bans"] += r["bans"]
            jail_ips[group(r)].add(r["ip"])
        for r in self.db.query("SELECT jail, ip, COUNT(*) AS n FROM failures WHERE ts >= ? GROUP BY jail, ip", (since,)):
            s = jail_stats.setdefault(group(r), {"bans": 0, "failures": 0})
            s["failures"] += r["n"]
            jail_ips[group(r)].add(r["ip"])

        def rollup(label_of):
            groups: dict[str, dict] = {}
            ipsets: dict[str, set] = defaultdict(set)
            for key, s in jail_stats.items():
                name = label_of(*key)
                g = groups.setdefault(name, {"name": name, "ips": 0, "bans": 0, "failures": 0, "cf_events": 0})
                g["bans"] += s["bans"]
                g["failures"] += s["failures"]
                ipsets[name] |= jail_ips[key]
            return groups, ipsets

        by_jail, jail_sets = rollup(lambda jail, _: jail)
        by_service, svc_sets = rollup(lambda jail, _: self.classify.service(jail))
        by_attack, atk_sets = rollup(lambda jail, kind: kind or self.classify.attack_type(jail))
        cf_rows = self.db.query("SELECT ip, source, COUNT(*) AS n FROM cf_events WHERE ts >= ? GROUP BY ip, source", (since,))
        for r in cf_rows:
            name = cf_attack_type(r["source"])
            g = by_attack.setdefault(name, {"name": name, "ips": 0, "bans": 0, "failures": 0, "cf_events": 0})
            g["cf_events"] += r["n"]
            atk_sets[name].add(r["ip"])
            g2 = by_service.setdefault("Cloudflare edge", {"name": "Cloudflare edge", "ips": 0, "bans": 0, "failures": 0,
                                                           "cf_events": 0})
            g2["cf_events"] += r["n"]
            svc_sets["Cloudflare edge"].add(r["ip"])
        for groups, sets in ((by_jail, jail_sets), (by_service, svc_sets), (by_attack, atk_sets)):
            for name, g in groups.items():
                g["ips"] = len(sets[name])

        top_ips = sorted(items, key=lambda it: (it["bans"] + it["failures"] + it["cf_events"]), reverse=True)[:n_top]
        repeat = sorted((it for it in items if it["bans"] >= 2), key=lambda it: (it["bans"], it["last_seen"] or 0),
                        reverse=True)[:n_top]

        def rows(sql, params):
            return [dict(r) for r in self.db.query(sql, params)]

        npm_on = bool(self.rt.npm and self.rt.npm.enabled)
        cf_on = bool(self.rt.cloudflare and self.rt.cloudflare.enabled)
        http_errors = self._count("SELECT COUNT(*) FROM http_requests WHERE ts >= ? AND status >= 400", (since,)) if npm_on else 0
        return {
            "range": rng, "since": int(since), "bucket": bucket, "tz": str(tz.key),
            "totals": {
                "bans": self._count("SELECT COUNT(*) FROM events WHERE action = 'Ban' AND ts >= ?", (since,)),
                "failures": self._count("SELECT COUNT(*) FROM failures WHERE ts >= ?", (since,)),
                "unique_ips": self._count(
                    """SELECT COUNT(*) FROM (SELECT ip FROM events WHERE ts >= ? UNION SELECT ip FROM failures
                       WHERE ts >= ? UNION SELECT ip FROM cf_events WHERE ts >= ?)""", (since,) * 3),
                "countries": len({it["cc"] for it in items if it["cc"]}),
                "cf_events": self._count("SELECT COUNT(*) FROM cf_events WHERE ts >= ?", (since,)),
                "http_errors": http_errors,
                "escalations": self._count("SELECT COUNT(*) FROM events WHERE action = 'Increase Ban' AND ts >= ?", (since,)),
            },
            "timeline": timeline,
            "crowdsec": self._crowdsec_analytics(since, full),
            "new_vs_returning": nvr,
            "by_country": top(by_country),
            "by_attack_type": top(by_attack),
            "by_service": top(by_service),
            "by_jail": top(by_jail),
            "by_asn": top(by_asn),
            "heatmap": {"cells": heat, "max": max((c[2] for c in heat), default=0)},
            "top_ips": [{k: it[k] for k in ("ip", "cc", "country", "bans", "failures", "cf_events", "last_seen", "active")}
                        for it in top_ips],
            "repeat_offenders": [{k: it[k] for k in ("ip", "cc", "country", "bans", "first_seen", "last_seen", "active")}
                                 for it in repeat],
            "top_paths": rows(
                """SELECT path, COUNT(*) AS count, COUNT(DISTINCT ip) AS ips FROM http_requests
                   WHERE ts >= ? AND status >= 400 GROUP BY path ORDER BY count DESC LIMIT ?""", (since, n_http)) if npm_on else [],
            "top_user_agents": rows(
                """SELECT ua, COUNT(*) AS count FROM http_requests WHERE ts >= ? AND status >= 400
                   GROUP BY ua ORDER BY count DESC LIMIT ?""", (since, n_http)) if npm_on else [],
            "http_status": rows(
                """SELECT status, COUNT(*) AS count FROM http_requests WHERE ts >= ? AND status >= 400
                   GROUP BY status ORDER BY count DESC""", (since,)) if npm_on else [],
            "cf_actions": rows(
                "SELECT action, COUNT(*) AS count FROM cf_events WHERE ts >= ? GROUP BY action ORDER BY count DESC",
                (since,)) if cf_on else [],
            "cf_sources": rows(
                "SELECT source, COUNT(*) AS count FROM cf_events WHERE ts >= ? GROUP BY source ORDER BY count DESC",
                (since,)) if cf_on else [],
        }

    def _local_midnight(self, ts: float, weekly: bool = False) -> float:
        """Start of the local day (or ISO week) containing ts, in the configured time zone."""
        local = datetime.fromtimestamp(ts, self.settings.tz)
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
        if weekly:
            midnight = midnight - timedelta(days=midnight.weekday())
        return midnight.timestamp()

    # ── /api/jails ───────────────────────────────────────────
    def jails(self) -> dict:
        snap = self.rt.snapshot
        out = []
        if snap:
            for j in snap["jails"]:
                svc, atk = self.classify(j["name"])
                out.append({"name": j["name"], "service": svc, "attack_type": atk, "bantime": j.get("bantime"),
                            "currently_banned": j.get("currently_banned"), "total_banned": j.get("total_banned"),
                            "currently_failed": j.get("currently_failed"), "total_failed": j.get("total_failed"),
                            "actions": j.get("actions"), "cloudflare_unban": j.get("cloudflare_unban") or {}})
            return {"source": "socket", "jails": out}
        for name in self.known_jails():
            svc, atk = self.classify(name)
            out.append({"name": name, "service": svc, "attack_type": atk, "bantime": None, "currently_banned": None,
                        "total_banned": None, "currently_failed": None, "total_failed": None, "actions": None,
                        "cloudflare_unban": None})
        return {"source": "log", "jails": out}
