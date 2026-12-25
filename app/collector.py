"""The background worker: reads every source, enriches new IPs and tells live clients."""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from .cf_block import AccessRulesAPI, EdgeBlocker
from .cf_rules import CloudflareRules
from .cloudflare import Cloudflare
from .config import Settings
from .crowdsec import CrowdSec, LapiClient
from .db import Database
from .f2b_log import BAN_ACTIONS, LogTailer
from .f2b_socket import F2BError, F2BSocket
from .geoip import GeoIP, is_public
from .npm_logs import NPMLogs
from .rdns import ReverseDNS

log = logging.getLogger("f2bd.collector")

GEO_BATCH = 500


class Collector:
    def __init__(self, settings: Settings, db: Database, geoip: GeoIP | None = None):
        self.settings = settings
        self.db = db
        self.seq = int(db.get_state("seq", 0) or 0)
        self.tailer = LogTailer(db, settings.log_file, settings.tz)
        self.socket = F2BSocket(settings.socket_file, settings.tz)
        self.geoip = geoip or GeoIP(settings.data_dir, settings.geoip_enabled, settings.geoip_city_file,
                                    settings.geoip_asn_file, settings.geoip_update_days)
        self.rdns = ReverseDNS(db, settings.rdns_enabled)
        self.npm = NPMLogs(db, settings.npm_log_dir, settings.npm_log_glob, settings.npm_initial_mb,
                           ignore_networks=settings.ignore_ips)
        self.cloudflare = Cloudflare(db, settings.cf_api_token, settings.cf_zone_ids, settings.cf_poll_seconds,
                                     settings.cf_backfill_hours)
        self.edge = EdgeBlocker(
            db, AccessRulesAPI(settings.cf_api_token) if settings.cf_block_enabled else None,
            settings.cf_block_scopes, settings.cf_block if settings.cf_block_enabled else "off",
            settings.cf_block_mode, settings.cf_block_jails, active_fn=self.active_by_ip,
            is_public=lambda ip: self.is_public(ip), ignore_networks=settings.ignore_ips,
            sync_minutes=settings.cf_block_sync_minutes, notify=self.notify)
        self.crowdsec = CrowdSec(
            db, LapiClient(settings.crowdsec_url, settings.crowdsec_user, settings.crowdsec_password,
                           settings.crowdsec_metrics_url) if settings.crowdsec_enabled else None,
            settings.crowdsec_poll_seconds, settings.retention_days, notify=self.notify,
            bans=self.current_bans if settings.crowdsec_send_bans else None, skip=lambda ip: self.edge.ineligible(ip))
        self.npm.on_rows = lambda rows: self.crowdsec.record_stopped(rows)
        self.cf_rules = CloudflareRules(
            AccessRulesAPI(settings.cf_api_token) if settings.cf_api_token else None,
            [("zones", z) for z in settings.cf_zone_ids] or settings.cf_block_scopes, active_fn=self.active_by_ip,
            bans_known=lambda: self.snapshot is not None, notify=self.notify)
        self.snapshot: dict | None = None
        self._kept_lock = threading.Lock()
        self._active: list[dict] = []
        self._active_by_ip: dict[str, list[dict]] = {}
        self._active_read: float | None = None
        self._active_lock = threading.Lock()
        self._listeners: list[Callable[[dict], None]] = []
        self._publish_lock = threading.Lock()
        self._active_keys: frozenset = frozenset()
        self._active_bans: frozenset = frozenset()
        self._bans_read: float | None = None  # when the bans were read, None: not from fail2ban itself
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_socket = 0.0
        self._last_prune = 0.0
        self._last_rdns_sweep = 0.0
        self._geo_version_done: str | None = None
        self.is_public = is_public  # replaced in demo mode
        self.on_cycle: Callable[[], None] | None = None  # demo hook
        self.ready = threading.Event()
        self.edge.ready_fn = self.ready.is_set

    # ── lifecycle ────────────────────────────────────────────
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="collector", daemon=True)
        self._thread.start()
        threading.Thread(target=self._geo_bootstrap, name="geoip", daemon=True).start()
        self.rdns.start()
        self.edge.start()
        self.crowdsec.start()
        self.cf_rules.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self.edge.stop()
        self.crowdsec.stop()
        self.cf_rules.stop()

    def request_refresh(self) -> None:
        """Re-read fail2ban's state now (after a ban or unban from the dashboard)."""
        self._last_socket = 0.0
        self._wake.set()

    def subscribe(self, callback: Callable[[dict], None]) -> None:
        self._listeners.append(callback)

    def notify(self, new: dict, events: list | None = None) -> None:
        """Tell open pages something changed (bumps the sequence number caches are keyed on)."""
        with self._publish_lock:
            self.seq += 1
            self.db.set_state("seq", self.seq)
            payload = {"seq": self.seq, "new": new, "events": events or []}
        for listener in list(self._listeners):
            try:
                listener(payload)
            except Exception:
                log.exception("Listener failed")

    def _geo_bootstrap(self) -> None:
        try:
            self.geoip.ensure(force_check=True)
        except Exception:
            log.exception("GeoIP setup failed")
        while not self._stop.wait(6 * 3600):
            try:
                self.geoip.ensure(force_check=True)
            except Exception:
                log.exception("GeoIP refresh failed")

    def _run(self) -> None:
        # first pass right away so the page has data on first load
        while not self._stop.is_set():
            started = time.time()
            try:
                self.cycle()
            except Exception:
                log.exception("Collector cycle failed")
            self.ready.set()
            self._wake.wait(max(0.5, self.settings.ingest_interval - (time.time() - started)))
            self._wake.clear()

    # ── one pass over every source ───────────────────────────
    def cycle(self) -> None:
        if self.on_cycle:
            self.on_cycle()
        now = time.time()
        changed = False
        new = {"bans": 0, "unbans": 0, "failures": 0, "cf_events": 0, "http": 0}

        result = self.tailer.poll()
        if result.events or result.failures:
            changed = True
            new["bans"] = result.bans
            new["unbans"] = result.unbans
            new["failures"] = result.failures

        try:
            n_http = self.npm.poll()
        except Exception as exc:
            log.warning("NPM log read failed: %s", exc)
            n_http = 0
        if n_http:
            new["http"] = n_http
            changed = True

        if self.cloudflare.due():
            try:
                n_cf, _ = self.cloudflare.poll()
            except Exception as exc:
                log.warning("Cloudflare poll failed: %s", exc)
                n_cf = 0
            if n_cf:
                new["cf_events"] = n_cf
                changed = True

        socket_due = now - self._last_socket >= self.settings.socket_poll_seconds or result.events
        if socket_due:
            self._last_socket = now
            before = self.snapshot
            self.snapshot = self.socket.snapshot()
            self._bans_read = now if self.snapshot is not None else None
            if (before is None) != (self.snapshot is None) or (
                    before and self.snapshot and _ban_keys(before) != _ban_keys(self.snapshot)):
                changed = True

        if socket_due and self.rebans_due():
            changed = True
            self.snapshot = self.socket.snapshot()

        if changed or socket_due or not self._active_by_ip:
            self._refresh_active()

        self.enrich()

        if now - self._last_rdns_sweep > 60:
            self._last_rdns_sweep = now
            self.rdns.queue_stale()

        if now - self._last_prune > 3600:
            self._last_prune = now
            try:
                removed = self.db.prune(self.settings.retention_days, self.settings.http_retention_days,
                                        self.settings.http_noise_retention_hours)
                if any(removed.values()):
                    log.info("Pruned old rows: %s", removed)
            except Exception:
                log.exception("Pruning failed")

        if changed:
            self.notify(new, result.new_events)

    # ── active bans ──────────────────────────────────────────
    # ── permanent bans made from the dashboard ───────────────
    def ban_permanently(self, ip: str, jail: str, forever: bool, user: str | None = None) -> int:
        """Ban until lifted by hand. forever: the jail's own bans never end, so fail2ban keeps it by itself."""
        with self._kept_lock:
            count = self.socket.ban(ip, jail)
            if not forever:
                with self.db.write() as w:
                    w.execute("INSERT OR REPLACE INTO kept_bans (ip, jail, added, by_user) VALUES (?, ?, ?, ?)",
                              (ip, jail, time.time(), user))
        return count

    def unban(self, ip: str, jail: str | None = None) -> int:
        with self._kept_lock:
            count = self.socket.unban(ip, jail)
            with self.db.write() as w:
                w.execute("DELETE FROM kept_bans WHERE ip = ? AND (? IS NULL OR jail = ?)", (ip, jail, jail))
        return count

    def kept_bans(self) -> dict[str, str]:
        return {r["ip"]: r["jail"] for r in self.db.query("SELECT ip, jail FROM kept_bans")}

    def rebans_due(self) -> int:
        """Ban permanently banned IPs again once their ban ran out. Returns how many."""
        if self.snapshot is None:
            return 0
        jails = {j["name"] for j in self.snapshot["jails"]}
        held = {(b["jail"], b["ip"]) for b in self.snapshot["bans"]}
        done = 0
        with self._kept_lock:
            for ip, jail in self.kept_bans().items():
                if jail not in jails or (jail, ip) in held:
                    continue
                try:
                    done += bool(self.socket.ban(ip, jail))
                    log.info("Banned %s in %s again: it is banned permanently", ip, jail)
                except F2BError as exc:
                    log.warning("Could not renew the permanent ban on %s in %s: %s", ip, jail, exc)
        return done

    def _refresh_active(self) -> None:
        if self.snapshot is not None:
            bans = [dict(b, source="socket") for b in self.snapshot["bans"]]
            # fill in start times fail2ban didn't report from our own log history
            missing = [b for b in bans if b["since"] is None]
            for b in missing:
                row = self.db.one(
                    "SELECT MAX(ts) AS ts FROM events WHERE jail = ? AND ip = ? AND action IN ('Ban', 'Restore Ban')",
                    (b["jail"], b["ip"]))
                b["since"] = row["ts"] if row else None
        else:
            bans = self.active_from_log()
        kept = self.kept_bans()
        by_ip: dict[str, list[dict]] = {}
        for b in bans:
            if kept.get(b["ip"]) == b["jail"]:
                b.update(until=None, permanent=True)
            by_ip.setdefault(b["ip"], []).append(b)
        with self._active_lock:
            self._active = bans
            self._active_by_ip = by_ip
            self._active_read = self._bans_read
        keys = frozenset(by_ip)
        if keys != self._active_keys:
            self._active_keys = keys
            self.edge.wake()
            self.cf_rules.wake()
        held = frozenset((b["ip"], b["jail"], b["until"]) for b in bans)
        if held != self._active_bans:
            self._active_bans = held
            self.crowdsec.wake()

    def active_from_log(self) -> list[dict]:
        """Bans in force according to the log: the last line about (jail, IP) is a ban."""
        now = time.time()
        rows = self.db.query(
            """SELECT jail, ip, MAX(id) AS last_id,
                      MAX(CASE WHEN action IN ('Ban', 'Restore Ban') THEN ts END) AS ban_ts,
                      MAX(CASE WHEN action = 'Increase Ban' THEN id END) AS inc_id
               FROM events GROUP BY jail, ip""")
        ids = [r["last_id"] for r in rows] + [r["inc_id"] for r in rows if r["inc_id"]]
        by_id = {}
        for i in range(0, len(ids), 800):
            chunk = ids[i:i + 800]
            for e in self.db.query(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(chunk))})", chunk):
                by_id[e["id"]] = e
        out = []
        for r in rows:
            last = by_id.get(r["last_id"])
            if last is None or last["action"] not in BAN_ACTIONS:
                continue
            since = r["ban_ts"] or last["ts"]
            until, permanent = None, False
            inc = by_id.get(r["inc_id"]) if r["inc_id"] else None
            if inc is not None and inc["ts"] >= since - 5:
                until, permanent = inc["ban_end"], bool(inc["permanent"])
            if until is not None and until < now - 60:
                continue  # expired; the Unban line must have been missed
            out.append({"jail": r["jail"], "ip": r["ip"], "since": since, "until": None if permanent else until,
                        "permanent": permanent, "source": "log"})
        return out

    def active_by_ip(self) -> dict[str, list[dict]]:
        with self._active_lock:
            return self._active_by_ip

    def current_bans(self) -> tuple[float, dict[str, list[dict]]] | None:
        """fail2ban's bans per IP and when they were read, or None while it can't be asked itself."""
        with self._active_lock:
            return (self._active_read, self._active_by_ip) if self._active_read is not None else None

    # ── enrichment ───────────────────────────────────────────
    def enrich(self) -> None:
        """Look up location for IPs that have none (or were looked up in an older database)."""
        version = self.geoip.version
        if version is None:
            return
        rows = self.db.query(
            "SELECT ip FROM ips WHERE geo_db IS NULL OR geo_db != ? ORDER BY last_seen DESC LIMIT ?",
            (version, GEO_BATCH))
        if not rows:
            return
        updates = []
        for r in rows:
            g = self.geoip.lookup(r["ip"]) or {}
            updates.append((g.get("cc"), g.get("country"), g.get("region"), g.get("city"), g.get("continent"),
                            g.get("lat"), g.get("lon"), g.get("asn"), g.get("as_org"), version, r["ip"]))
        with self.db.write() as w:
            w.executemany(
                """UPDATE ips SET cc = ?, country = ?, region = ?, city = ?, continent = ?, lat = ?, lon = ?,
                   asn = ?, as_org = ?, geo_db = ? WHERE ip = ?""", updates)
        self.rdns.request(r["ip"] for r in rows)

    # ── health for the header lights ─────────────────────────
    def sources(self) -> dict:
        s = self.settings
        out = {
            "log": {"enabled": True, **self.tailer.status},
            "socket": {"enabled": self.socket.exists() or self.snapshot is not None, **self.socket.status},
            "geoip": {"enabled": self.geoip.enabled, **self.geoip.status},
            "npm": {"enabled": self.npm.enabled, **self.npm.status},
            "cloudflare": {"enabled": self.cloudflare.enabled, **self.cloudflare.status},
            "rdns": {"enabled": self.rdns.enabled, **self.rdns.status},
            "crowdsec": {"enabled": self.crowdsec.enabled, **self.crowdsec.status,
                         "sends_bans": self.crowdsec.enabled and self.crowdsec.sender.enabled},
            "edge": {"enabled": self.edge.enabled, **self.edge.status},
        }
        if not out["socket"]["enabled"]:
            out["socket"]["detail"] = f"Not connected (no socket at {s.socket_file})"
        for v in out.values():
            v.setdefault("detail", "")
            v["ok"] = bool(v.get("ok")) and v["enabled"]
        return out


def _ban_keys(snapshot: dict) -> set:
    return {(b["jail"], b["ip"], b.get("until")) for b in snapshot.get("bans", [])}
