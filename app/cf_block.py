"""Blocks banned visitors at Cloudflare's edge with IP Access Rules.

Behind Cloudflare's proxy, fail2ban's ban in the server's firewall never matches a visitor:
their requests reach the server from Cloudflare's addresses, not their own. An IP Access Rule
makes Cloudflare refuse the visitor itself, before anything is forwarded. This uses the same
API as fail2ban's own cloudflare-token action, per zone or (with CF_ACCOUNT_ID) per account:

    GET    /client/v4/{zones|accounts}/{id}/firewall/access_rules/rules?page=&per_page=
    POST   /client/v4/{zones|accounts}/{id}/firewall/access_rules/rules
           {"mode": "block", "configuration": {"target": "ip", "value": "203.0.113.7"}, "notes": "..."}
    DELETE /client/v4/{zones|accounts}/{id}/firewall/access_rules/rules/{rule id}

CF_BLOCK=auto keeps a rule for every IP fail2ban has banned (in CF_BLOCK_JAILS, if set) and
removes it once the last ban ends; CF_BLOCK=manual keeps only the IPs blocked from the IP card.
Rules are marked with NOTE_PREFIX in their note: only marked rules are ever removed, so rules
made by hand or by fail2ban's own action are left alone.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from .cf_ranges import is_cloudflare
from .db import Database

log = logging.getLogger("f2bd.cfblock")

API_BASE = "https://api.cloudflare.com/client/v4"
NOTE_PREFIX = "fail2ban-dashboard"
PER_PAGE = 100
MAX_PAGES = 200
WRITES_PER_PASS = 40  # rule changes per pass; the rest follow a moment later
MIN_INTERVAL = 0.25  # seconds between API calls (Cloudflare allows 1200 requests per 5 minutes)
REMOVE_GRACE = 90  # seconds an automatic block outlives its ban: restarting fail2ban unbans and restores everything
RETRY_AFTER = 300  # seconds before trying an IP again after Cloudflare refused it
PAUSE_AFTER_AUTH_ERROR = 600
ALLOW_MODE = "whitelist"  # Cloudflare's name for an "allow" rule
MODE_LABELS = {"block": "Block", "managed_challenge": "Managed challenge", "js_challenge": "JS challenge",
               "challenge": "Challenge", ALLOW_MODE: "Allow"}


class CloudflareAPIError(Exception):
    def __init__(self, message: str, status: int | None = None, codes: tuple = ()):
        super().__init__(message)
        self.status = status
        self.codes = tuple(codes)

    @property
    def auth(self) -> bool:
        msg = str(self).lower()
        return self.status in (401, 403) or any(w in msg for w in (
            "authentication", "unauthorized", "permission", "not entitled", "invalid api token", "invalid token"))

    @property
    def duplicate(self) -> bool:
        return 10009 in self.codes or "duplicate" in str(self).lower() or "already exists" in str(self).lower()

    @property
    def not_found(self) -> bool:
        return self.status == 404 or "not found" in str(self).lower() or "not_found" in str(self).lower()


def target_for(ip: str) -> str:
    return "ip6" if ipaddress.ip_address(ip).version == 6 else "ip"


def rule_ip(rule: dict) -> str | None:
    """The single address a rule is about, or None for ranges, ASNs and countries."""
    conf = rule.get("configuration") or {}
    if conf.get("target") not in ("ip", "ip6"):
        return None
    try:
        return str(ipaddress.ip_address(str(conf.get("value", "")).strip()))
    except ValueError:
        return None


def scope_key(scope: tuple[str, str]) -> str:
    kind, ident = scope
    return f"{'account' if kind == 'accounts' else 'zone'}:{ident}"


def scope_from_key(key: str) -> tuple[str, str]:
    kind, _, ident = key.partition(":")
    return ("accounts" if kind == "account" else "zones", ident)


def make_note(reason: str, jail: str | None) -> str:
    return f"{NOTE_PREFIX}: {'manual' if reason == 'manual' else (jail or 'fail2ban')}"


def parse_note(note: str) -> tuple[str, str | None]:
    """(reason, jail) from a note this dashboard wrote."""
    rest = note[len(NOTE_PREFIX):].lstrip(": ").strip()
    if rest == "manual":
        return "manual", None
    return "auto", rest or None


def foreign_note(notes: str) -> str:
    """How the IP card describes a rule this dashboard didn't make."""
    if notes.lower().startswith("fail2ban "):
        jail = notes[len("fail2ban "):].strip()
        return f"Made by fail2ban's own Cloudflare action{f' (jail {jail})' if jail else ''}"
    return "A rule you made in Cloudflare"


class AccessRulesAPI:
    """Cloudflare's IP Access Rules endpoints."""

    def __init__(self, token: str, base: str = API_BASE, timeout: float = 20.0):
        self.token = token
        self.base = base.rstrip("/")
        self.timeout = timeout
        self._last_call = 0.0
        self._lock = threading.Lock()

    def _call(self, method: str, path: str, query: dict | None = None, body: dict | None = None) -> dict:
        url = f"{self.base}/{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        req = urllib.request.Request(
            url, data=json.dumps(body).encode() if body is not None else None, method=method,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                     "Accept": "application/json", "User-Agent": "fail2ban-dashboard"})
        with self._lock:
            wait = MIN_INTERVAL - (time.time() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.time()
        status = None
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = resp.status
                payload = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                payload = json.loads(exc.read().decode() or "{}")
            except ValueError:
                payload = {}
            if not payload.get("errors"):
                raise CloudflareAPIError(f"HTTP {exc.code} from Cloudflare", status) from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise CloudflareAPIError(f"Cannot reach Cloudflare: {exc}") from None
        errors = payload.get("errors") or []
        if errors or payload.get("success") is False:
            codes = tuple(e.get("code") for e in errors if isinstance(e, dict))
            message = "; ".join(str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in errors)
            raise CloudflareAPIError(message or f"Cloudflare refused the request (HTTP {status})", status, codes)
        return payload

    @staticmethod
    def _path(scope: tuple[str, str]) -> str:
        kind, ident = scope
        return f"{kind}/{urllib.parse.quote(ident, safe='')}/firewall/access_rules/rules"

    def list_rules(self, scope: tuple[str, str], query: dict | None = None) -> list[dict]:
        out: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            payload = self._call("GET", self._path(scope), {**(query or {}), "page": page, "per_page": PER_PAGE})
            result = payload.get("result") or []
            out.extend(r for r in result if isinstance(r, dict))
            total_pages = (payload.get("result_info") or {}).get("total_pages")
            if (total_pages is not None and page >= int(total_pages)) or (total_pages is None and len(result) < PER_PAGE):
                break
        return out

    def find(self, scope: tuple[str, str], ip: str) -> dict | None:
        # filter by value only: Cloudflare's list filter takes no "ip6" target
        rules = self.list_rules(scope, {"configuration.value": ip})
        return next((r for r in rules if rule_ip(r) == ip), None)

    def create(self, scope: tuple[str, str], ip: str, mode: str, note: str) -> dict:
        payload = self._call("POST", self._path(scope), body={
            "mode": mode, "configuration": {"target": target_for(ip), "value": ip}, "notes": note})
        return payload.get("result") or {}

    def delete(self, scope: tuple[str, str], rule_id: str) -> None:
        self._call("DELETE", f"{self._path(scope)}/{urllib.parse.quote(str(rule_id), safe='')}")

    def zone_name(self, zone: str) -> str | None:
        return (self._call("GET", f"zones/{urllib.parse.quote(zone, safe='')}").get("result") or {}).get("name")

    def custom_rules(self, zone: str) -> list[dict]:
        """The zone's custom (WAF) rules. A zone that never had one answers 404."""
        try:
            payload = self._call("GET", f"zones/{urllib.parse.quote(zone, safe='')}"
                                        "/rulesets/phases/http_request_firewall_custom/entrypoint")
        except CloudflareAPIError as exc:
            if exc.not_found:
                return []
            raise
        return [r for r in (payload.get("result") or {}).get("rules") or [] if isinstance(r, dict)]


class MemoryAccessRules:
    """An in-memory stand-in for Cloudflare, used by demo mode."""

    def __init__(self):
        self.rules: dict[tuple, dict] = {}
        self._n = 0
        self._lock = threading.Lock()

    def list_rules(self, scope, query=None):
        with self._lock:
            return [dict(r) for (s, _), r in self.rules.items() if s == scope]

    def find(self, scope, ip):
        with self._lock:
            return next((dict(r) for (s, _), r in self.rules.items() if s == scope and rule_ip(r) == ip), None)

    def create(self, scope, ip, mode, note):
        with self._lock:
            if any(s == scope and rule_ip(r) == ip for (s, _), r in self.rules.items()):
                raise CloudflareAPIError("firewallaccessrules.api.duplicate_of_existing", 400, (10009,))
            self._n += 1
            rule = {"id": f"demo{self._n:06d}", "mode": mode, "notes": note,
                    "configuration": {"target": target_for(ip), "value": ip},
                    "created_on": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            self.rules[(scope, rule["id"])] = rule
            return dict(rule)

    def delete(self, scope, rule_id):
        with self._lock:
            if self.rules.pop((scope, rule_id), None) is None:
                raise CloudflareAPIError("Rule not found", 404)

    def zone_name(self, zone):
        return {"demo-zone-1": "example.com", "demo-zone-2": "example.net"}.get(zone)

    def custom_rules(self, zone):
        if zone != "demo-zone-1":
            return []
        return [{"id": "demo-custom", "action": "managed_challenge", "description": "Challenge logins from abroad",
                 "expression": '(http.request.uri.path contains "/login" and ip.geoip.country ne "GB")', "enabled": True}]


class EdgeBlocker:
    """Keeps Cloudflare's IP Access Rules in step with fail2ban's bans and the manual block list."""

    def __init__(self, db: Database, api, scopes: list[tuple[str, str]], policy: str = "off", mode: str = "block",
                 jails: list[str] | None = None, active_fn: Callable[[], dict] | None = None,
                 is_public: Callable[[str], bool] | None = None, ignore_networks=None, sync_minutes: int = 10,
                 notify: Callable[[dict], None] | None = None):
        self.db = db
        self.api = api
        self.scopes = list(scopes)
        self.policy = policy if policy in ("manual", "auto") else "off"
        self.enabled = self.policy != "off" and api is not None and bool(self.scopes)
        self.mode = mode
        self.jails = {j.lower() for j in (jails or [])}
        self.active_fn = active_fn or (lambda: {})
        self.is_public = is_public or (lambda ip: True)
        self.ignore_networks = list(ignore_networks or [])
        self.sync_seconds = max(60, sync_minutes * 60)
        self.notify = notify
        self.ready_fn: Callable[[], bool] = lambda: True
        self.status = {"ok": False, "detail": "Waiting for the first check" if self.enabled else "Off"}
        self.errors: dict[str, str] = {}  # ip -> Cloudflare's last refusal
        self.auth_error: str | None = None
        self._retry: dict[tuple[str, str], float] = {}
        self._gone: dict[str, float] = {}
        self._expedite: dict[str, float] = {}
        self._next_sync = 0.0
        self._pause_until = 0.0
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ── lifecycle ────────────────────────────────────────────
    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="cf-block", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def wake(self) -> None:
        self._wake.set()

    def expedite(self, ip: str) -> None:
        """Lift an automatic block without the usual grace period (after an unban from the dashboard)."""
        self._expedite[ip] = time.time() + 300
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            if not self.ready_fn():
                self._stop.wait(1)
                continue
            more = False
            now = time.time()
            if now >= self._pause_until:
                full = now >= self._next_sync
                try:
                    more = self.reconcile(full=full)
                except CloudflareAPIError as exc:
                    self._failed(exc)
                    if full:
                        self._next_sync = time.time() + 300
                except Exception:
                    log.exception("Cloudflare block sync failed")
            self._wake.wait(2 if more else 30)
            self._wake.clear()

    def _failed(self, exc: CloudflareAPIError) -> None:
        msg = str(exc)
        if exc.auth:
            self.auth_error = msg
            self._pause_until = time.time() + PAUSE_AFTER_AUTH_ERROR
            log.warning("Cloudflare refused to manage IP Access Rules: %s", msg)
        else:
            log.warning("Cloudflare block sync failed: %s", msg)
        self.status = {"ok": False, "detail": msg[:200]}

    # ── what should be blocked ───────────────────────────────
    def ineligible(self, ip: str) -> str | None:
        """Why an address must never be blocked at Cloudflare, or None."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "not an IP address"
        if is_cloudflare(ip):
            return "one of Cloudflare's own proxy addresses"
        if not self.is_public(ip):
            return "a private or reserved address"
        if any(addr.version == net.version and addr in net for net in self.ignore_networks):
            return "listed in IGNORE_IPS"
        return None

    def manual_ips(self) -> set[str]:
        return {r["ip"] for r in self.db.query("SELECT ip FROM cf_manual")}

    def _auto_jail(self, bans: list[dict]) -> str | None:
        for b in bans:
            if not self.jails or str(b.get("jail", "")).lower() in self.jails:
                return b.get("jail")
        return None

    def wanted(self) -> dict[str, dict]:
        """IP -> {"reason": "manual"|"auto", "jail": ...} for every IP that should be blocked."""
        out: dict[str, dict] = {}
        for ip in self.manual_ips():
            if self.ineligible(ip) is None:
                out[ip] = {"reason": "manual", "jail": None}
        if self.policy == "auto":
            for ip, bans in self.active_fn().items():
                if ip in out:
                    continue
                jail = self._auto_jail(bans)
                if jail is not None and self.ineligible(ip) is None:
                    out[ip] = {"reason": "auto", "jail": jail}
        return out

    def _live(self, ip: str | None = None) -> dict[tuple[str, str], dict]:
        sql, params = "SELECT * FROM cf_blocks WHERE removed IS NULL", ()
        if ip is not None:
            sql, params = sql + " AND ip = ?", (ip,)
        return {(r["ip"], r["scope"]): dict(r) for r in self.db.query(sql, params)}

    # ── changes ──────────────────────────────────────────────
    def _record(self, ip: str, key: str, rule_id, mode, reason, jail, owned: bool, note: str | None = None) -> None:
        with self.db.write() as w:
            w.execute("UPDATE cf_blocks SET removed = ? WHERE ip = ? AND scope = ? AND removed IS NULL",
                      (time.time(), ip, key))
            w.execute(
                """INSERT INTO cf_blocks (ip, scope, rule_id, mode, reason, jail, owned, created, note)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ip, key, rule_id, mode, reason, jail, int(owned), time.time(), note))
            w.execute("INSERT OR IGNORE INTO ips (ip, first_seen, last_seen) VALUES (?, NULL, NULL)", (ip,))

    def _create(self, ip: str, scope: tuple[str, str], want: dict) -> bool:
        """Add a rule. Returns True when the IP now has a rule in this scope. Raises on auth errors."""
        key = scope_key(scope)
        try:
            rule = self.api.create(scope, ip, self.mode, make_note(want["reason"], want.get("jail")))
            self._record(ip, key, rule.get("id"), rule.get("mode") or self.mode, want["reason"], want.get("jail"), True)
            log.info("Blocked %s at Cloudflare (%s, %s)", ip, key, want["reason"])
        except CloudflareAPIError as exc:
            if exc.auth:
                raise
            if not exc.duplicate:
                self.errors[ip] = str(exc)[:300]
                self._retry[(ip, key)] = time.time() + RETRY_AFTER
                log.warning("Cloudflare would not block %s (%s): %s", ip, key, exc)
                return False
            existing = self.api.find(scope, ip)
            if existing is None:
                self.errors[ip] = str(exc)[:300]
                self._retry[(ip, key)] = time.time() + RETRY_AFTER
                return False
            notes = str(existing.get("notes") or "")
            owned = notes.startswith(NOTE_PREFIX)
            self._record(ip, key, existing.get("id"), existing.get("mode"), want["reason"], want.get("jail"), owned,
                         None if owned else foreign_note(notes))
        self.errors.pop(ip, None)
        self._retry.pop((ip, key), None)
        return True

    def _remove(self, row: dict) -> bool:
        """Delete a rule (only one this dashboard made) and mark it removed. Raises on auth errors."""
        if row["owned"] and row["rule_id"]:
            try:
                self.api.delete(scope_from_key(row["scope"]), row["rule_id"])
            except CloudflareAPIError as exc:
                if exc.auth:
                    raise
                if not exc.not_found:
                    self.errors[row["ip"]] = str(exc)[:300]
                    log.warning("Cloudflare would not remove the block on %s: %s", row["ip"], exc)
                    return False
            log.info("Removed the Cloudflare block on %s (%s)", row["ip"], row["scope"])
        with self.db.write() as w:
            w.execute("UPDATE cf_blocks SET removed = ? WHERE id = ?", (time.time(), row["id"]))
        self.errors.pop(row["ip"], None)
        return True

    def reconcile(self, full: bool = False) -> bool:
        """One pass. Returns True when more changes are waiting (the pass hit its limit)."""
        with self._lock:
            changed = False
            if full:
                changed |= self._sync_remote()
                self._next_sync = time.time() + self.sync_seconds
            wanted = self.wanted()
            live = self._live()
            now = time.time()
            writes, more = 0, False

            for ip, want in wanted.items():
                self._gone.pop(ip, None)
                for scope in self.scopes:
                    key = scope_key(scope)
                    row = live.get((ip, key))
                    if row is not None and (row["mode"] == self.mode or not row["owned"]):
                        continue
                    if self._retry.get((ip, key), 0) > now:
                        continue
                    if writes >= WRITES_PER_PASS:
                        more = True
                        break
                    if row is not None:  # CF_BLOCK_MODE changed: replace the rule
                        writes += 1
                        if not self._remove(row):
                            continue
                    writes += 1
                    changed |= self._create(ip, scope, want)

            current = {scope_key(scope) for scope in self.scopes}
            for (ip, key), row in live.items():
                if ip in wanted and key in current:
                    continue
                # a zone dropped from CF_ZONE_IDS (or a move to CF_ACCOUNT_ID) is cleaned up at once
                if key in current and row["reason"] != "manual" and self._expedite.get(ip, 0) < now:
                    first = self._gone.setdefault(ip, now)
                    if now - first < REMOVE_GRACE:
                        continue
                if writes >= WRITES_PER_PASS:
                    more = True
                    break
                writes += 1 if row["owned"] else 0
                changed |= self._remove(row)

            still_live = {ip for ip, _ in self._live()}
            for ip in list(self._gone):
                if ip not in still_live:
                    self._gone.pop(ip, None)
            for ip, until in list(self._expedite.items()):
                if until < now:
                    self._expedite.pop(ip, None)
            self._set_ok()
        if changed and self.notify:
            try:
                self.notify({"edge": 1})
            except Exception:
                log.exception("Notifying about Cloudflare blocks failed")
        return more

    def _sync_remote(self) -> bool:
        """Compare our records with Cloudflare's: forget rules deleted there, adopt ours we lost track of."""
        changed = False
        manual = self.manual_ips()
        for scope in self.scopes:
            key = scope_key(scope)
            rules = self.api.list_rules(scope)
            by_ip: dict[str, dict] = {}
            ours: dict[str, dict] = {}
            for r in rules:
                ip = rule_ip(r)
                if ip is None:
                    continue
                by_ip.setdefault(ip, r)
                if str(r.get("notes") or "").startswith(NOTE_PREFIX):
                    ours[ip] = r
            live = {ip: row for (ip, k), row in self._live().items() if k == key}
            for ip, row in live.items():
                remote = ours.get(ip) if row["owned"] else by_ip.get(ip)
                if remote is None:
                    with self.db.write() as w:
                        w.execute("UPDATE cf_blocks SET removed = ?, note = ? WHERE id = ?",
                                  (time.time(), "Deleted in Cloudflare", row["id"]))
                    changed = True
                elif remote.get("id") != row["rule_id"] or remote.get("mode") != row["mode"]:
                    with self.db.write() as w:
                        w.execute("UPDATE cf_blocks SET rule_id = ?, mode = ? WHERE id = ?",
                                  (remote.get("id"), remote.get("mode"), row["id"]))
            for ip, r in ours.items():
                if ip in live:
                    continue
                reason, jail = parse_note(str(r.get("notes") or ""))
                if ip in manual:
                    reason = "manual"
                self._record(ip, key, r.get("id"), r.get("mode"), reason, jail, True)
                changed = True
        return changed

    def _set_ok(self) -> None:
        """After calls Cloudflare accepted."""
        self.auth_error = None
        n = self.blocked_count()
        where = "the account" if self.scopes and self.scopes[0][0] == "accounts" else \
            f"{len(self.scopes)} zone{'s' if len(self.scopes) != 1 else ''}"
        detail = f"{self.policy} · {n} IP{'s' if n != 1 else ''} blocked in {where} · {self.mode}"
        if self.errors:
            detail += f" · {len(self.errors)} refused"
        self.status = {"ok": True, "detail": detail}

    # ── manual control ───────────────────────────────────────
    def block(self, ip: str, user: str | None = None) -> dict:
        """Block an IP by hand until it is unblocked by hand. Raises ValueError or CloudflareAPIError."""
        why = self.ineligible(ip)
        if why:
            raise ValueError(f"{ip} is {why}, so it isn't blocked at Cloudflare")
        with self.db.write() as w:
            w.execute("INSERT OR IGNORE INTO cf_manual (ip, added, by_user) VALUES (?, ?, ?)", (ip, time.time(), user))
        self._pause_until = 0.0
        done = 0
        with self._lock:
            live = self._live(ip)
            for scope in self.scopes:
                key = scope_key(scope)
                row = live.get((ip, key))
                if row is not None:
                    if row["reason"] != "manual":
                        with self.db.write() as w:
                            w.execute("UPDATE cf_blocks SET reason = 'manual' WHERE id = ?", (row["id"],))
                    done += 1
                    continue
                self._retry.pop((ip, key), None)
                try:
                    done += self._create(ip, scope, {"reason": "manual", "jail": None})
                except CloudflareAPIError as exc:
                    self._failed(exc)
                    raise
            self._gone.pop(ip, None)
            self._set_ok()
        if self.notify:
            self.notify({"edge": 1})
        return {"blocked": done, "scopes": len(self.scopes), "error": self.errors.get(ip)}

    def unblock(self, ip: str) -> dict:
        """Remove a manual block. An IP fail2ban still bans stays blocked (CF_BLOCK=auto) until the ban ends."""
        with self.db.write() as w:
            w.execute("DELETE FROM cf_manual WHERE ip = ?", (ip,))
        want = self.wanted().get(ip)
        if want is not None:
            with self.db.write() as w:
                w.execute("UPDATE cf_blocks SET reason = 'auto', jail = ? WHERE ip = ? AND removed IS NULL",
                          (want.get("jail"), ip))
            return {"removed": 0, "kept": True, "jail": want.get("jail")}
        removed = 0
        with self._lock:
            for row in self._live(ip).values():
                try:
                    removed += self._remove(row)
                except CloudflareAPIError as exc:
                    self._failed(exc)
                    raise
            self._set_ok()
        if self.notify:
            self.notify({"edge": 1})
        return {"removed": removed, "kept": False, "error": self.errors.get(ip)}

    def forget_manual(self, ip: str) -> None:
        """Stop keeping a hand-made block, after its rule was removed from the rule list."""
        with self.db.write() as w:
            w.execute("DELETE FROM cf_manual WHERE ip = ?", (ip,))

    def resync(self) -> None:
        """Compare with Cloudflare on the next pass instead of waiting for the usual interval."""
        self._next_sync = 0.0
        self._wake.set()

    # ── read side ────────────────────────────────────────────
    def blocked_ips(self) -> set[str]:
        return {r["ip"] for r in self.db.query(
            "SELECT DISTINCT ip FROM cf_blocks WHERE removed IS NULL AND COALESCE(mode, '') != ?", (ALLOW_MODE,))}

    def blocked_count(self) -> int:
        row = self.db.one(
            "SELECT COUNT(DISTINCT ip) FROM cf_blocks WHERE removed IS NULL AND COALESCE(mode, '') != ?", (ALLOW_MODE,))
        return int(row[0] or 0) if row else 0

    def detail(self, ip: str) -> dict:
        rows = list(self._live(ip).values())
        blocking = [r for r in rows if (r["mode"] or "") != ALLOW_MODE]
        manual = ip in self.manual_ips()
        want = self.wanted().get(ip) if self.enabled else None
        auto_jail = None
        if self.policy == "auto":
            auto_jail = self._auto_jail(self.active_fn().get(ip) or [])
        return {
            "enabled": self.enabled,
            "policy": self.policy,
            "mode": self.mode,
            "scope": "account" if self.scopes and self.scopes[0][0] == "accounts" else "zone",
            "scopes_total": len(self.scopes),
            "blocked": bool(blocking),
            "scopes": len(blocking),
            "since": min((r["created"] for r in blocking), default=None),
            "rule_mode": blocking[0]["mode"] if blocking else None,
            "manual": manual,
            "auto_jail": auto_jail,
            "wanted": want is not None,
            "pending": want is not None and len(rows) < len(self.scopes) and ip not in self.errors,
            "removing": bool(rows) and want is None,
            "allowed_by_rule": any((r["mode"] or "") == ALLOW_MODE for r in rows),
            "foreign": any(not r["owned"] for r in rows),
            "foreign_note": next((r["note"] for r in rows if not r["owned"] and r["note"]), None),
            "ineligible": self.ineligible(ip),
            "error": self.errors.get(ip),
        }

    def timeline(self, ip: str) -> list[dict]:
        """Block and unblock moments for an IP's timeline (one entry per moment, not per zone)."""
        moments: dict[tuple, dict] = {}
        for r in self.db.query("SELECT * FROM cf_blocks WHERE ip = ? ORDER BY created DESC LIMIT 200", (ip,)):
            for kind, ts in (("edge-block", r["created"]), ("edge-unblock", r["removed"])):
                if ts is None:
                    continue
                m = moments.setdefault((kind, int(ts // 60)), {"ts": ts, "type": kind, "jail": r["jail"],
                                                               "zones": 0, "reason": r["reason"], "mode": r["mode"],
                                                               "note": r["note"] if kind == "edge-unblock" else None})
                m["zones"] += 1
        out = []
        for m in moments.values():
            account = self.scopes and self.scopes[0][0] == "accounts"
            where = "the account" if account else f"{m['zones']} zone{'s' if m['zones'] != 1 else ''}"
            if m["type"] == "edge-block":
                mode = MODE_LABELS.get(m["mode"] or "block", m["mode"])
                why = "blocked by hand" if m["reason"] == "manual" else "copied from the fail2ban ban"
                detail = f"{mode} in {where} · {why}"
            else:
                detail = f"Lifted in {where}" + (f" · {m['note']}" if m["note"] else "")
            out.append({"ts": m["ts"], "type": m["type"], "jail": m["jail"] if m["type"] == "edge-block" else None,
                        "detail": detail})
        return out
