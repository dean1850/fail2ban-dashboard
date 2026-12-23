"""What is set up in Cloudflare: IP Access Rules (whoever made them) and custom rules.

CF_BLOCK (cf_block.py) manages the dashboard's own rules; this lists every rule, points out ones
left behind by a ban that has ended, and removes one when asked to.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from .cf_block import ALLOW_MODE, NOTE_PREFIX, CloudflareAPIError, parse_note, rule_ip
from .cloudflare import parse_iso

log = logging.getLogger("f2bd.cfrules")

REFRESH_SECONDS = 300
SETTLE_SECONDS = 6  # after a ban or unban, give fail2ban's own Cloudflare action time to finish
LEFTOVER_AFTER = 300  # a rule this old whose ban isn't in force was left behind
CUSTOM_PERMISSION = "Zone › Zone WAF › Read"
RULES_PERMISSION = {"zones": "Zone › Firewall Services › Edit",
                    "accounts": "Account › Account Firewall Access Rules › Edit"}


def explain(exc: CloudflareAPIError, permission: str) -> str:
    """Cloudflare's answer, and what to change when the token is short of a permission."""
    said = str(exc)[:150]
    if not exc.auth:
        return said
    return (f"the token in CF_API_TOKEN isn't allowed to read them ({said}). In Cloudflare, go to your "
            f"profile icon › Settings › API credentials › API tokens, edit that token and add {permission}")


class CloudflareRules:
    def __init__(self, api, scopes: list[tuple[str, str]], active_fn: Callable[[], dict],
                 bans_known: Callable[[], bool], notify: Callable[[dict], None] | None = None):
        self.api = api
        self.scopes = list(scopes)
        self.enabled = api is not None and bool(self.scopes)
        self.active_fn = active_fn
        self.bans_known = bans_known
        self.notify = notify
        self.rules: list[dict] = []
        self.custom: list[dict] = []
        self.checked: float | None = None
        self.error: str | None = None
        self.refused = False  # the token lacks the permission
        self.custom_checked: float | None = None
        self.custom_error: str | None = None
        self._names: dict[str, str] = {}
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.enabled and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="cf-rules", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def wake(self) -> None:
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh()
            except Exception:
                log.exception("Listing Cloudflare's rules failed")
            if self.refused:  # only a change to the token helps, so don't ask again after every ban
                self._stop.wait(REFRESH_SECONDS)
                self._wake.clear()
            elif self._wake.wait(REFRESH_SECONDS):
                self._wake.clear()
                self._stop.wait(SETTLE_SECONDS)

    # ── reading ──────────────────────────────────────────────
    def _zone_name(self, ident: str) -> str:
        if ident not in self._names:
            try:
                self._names[ident] = self.api.zone_name(ident) or ident[:8]
            except CloudflareAPIError:
                self._names[ident] = ident[:8]  # the token may not be allowed to read zone details
        return self._names[ident]

    def refresh(self) -> None:
        before = self._shown()
        self._read()
        if self.notify and self._shown() != before:
            self.notify({"cf_rules": 1})

    def _shown(self) -> tuple:
        return ({r["id"] for r in self.rules}, {r["id"] for r in self.custom}, self.error, self.custom_error,
                self.checked is None, self.custom_checked is None)

    def _read(self) -> None:
        """Each list has a permission of its own, so being refused one doesn't stop the other."""
        with self._lock:
            self._read_rules()
            if not self.error or self.refused:  # otherwise Cloudflare can't be reached at all
                self._read_custom()

    def _read_rules(self) -> None:
        rules: dict[str, dict] = {}
        try:
            for scope in self.scopes:
                for raw in self.api.list_rules(scope):
                    # account-wide rules are listed under every zone
                    rules.setdefault(str(raw.get("id")), self._shape(raw, scope))
        except CloudflareAPIError as exc:
            error = explain(exc, RULES_PERMISSION[scope[0]])
            if error != self.error:
                log.warning("Cannot list Cloudflare's IP access rules: %s", error)
            self.error, self.refused = error, exc.auth
            return
        if self.error or self.checked is None:
            log.info("Cloudflare's IP access rules: %d listed", len(rules))
        self.error, self.refused = None, False
        self.rules = sorted(rules.values(), key=lambda r: r["created"] or 0, reverse=True)
        self.checked = time.time()

    def _read_custom(self) -> None:
        zones = [ident for kind, ident in self.scopes if kind == "zones"]
        if not zones:
            return
        custom, error = [], None
        for zone in zones:
            try:
                for r in self.api.custom_rules(zone):
                    custom.append({"id": r.get("id"), "zone": self._zone_name(zone), "action": r.get("action"),
                                   "name": r.get("description") or "Unnamed rule", "expression": r.get("expression"),
                                   "enabled": r.get("enabled", True) is not False})
            except CloudflareAPIError as exc:
                said = str(exc)[:150]
                error = f"the token in CF_API_TOKEN also needs {CUSTOM_PERMISSION} ({said})" if exc.auth else said
        if error and error != self.custom_error:
            log.warning("Cannot list Cloudflare's custom rules: %s", error)
        elif not error and (self.custom_error or self.custom_checked is None):
            log.info("Cloudflare's custom rules: %d listed", len(custom))
        self.custom, self.custom_error, self.custom_checked = custom, error, time.time()

    def _shape(self, raw: dict, scope: tuple[str, str]) -> dict:
        conf = raw.get("configuration") or {}
        note = str(raw.get("notes") or "")
        made_by, jail, manual = "you", None, False
        if note.startswith(NOTE_PREFIX):
            reason, jail = parse_note(note)
            made_by, manual = "dashboard", reason == "manual"
        elif note.lower().startswith("fail2ban"):
            made_by, jail = "fail2ban", note[len("fail2ban"):].strip() or None
        where = raw.get("scope") or {}
        kind = {"zone": "zones", "account": "accounts", "organization": "accounts"}.get(where.get("type", "zone"))
        ident = where.get("id") if kind == "accounts" else scope[1]
        if kind is None or (scope[0] == "accounts" and kind == "zones"):
            kind = scope[0] if kind else None
        return {"id": str(raw.get("id")), "scope": (kind, ident or scope[1]) if kind else None,
                "zone": self._zone_name(scope[1]) if kind == "zones" else "all domains",
                "target": conf.get("target"), "value": conf.get("value"), "ip": rule_ip(raw),
                "mode": raw.get("mode"), "note": note, "made_by": made_by, "jail": jail, "manual": manual,
                "created": parse_iso(str(raw.get("created_on") or ""))}

    def items(self) -> list[dict]:
        """Every rule with how it relates to fail2ban's bans right now."""
        active, now = self.active_fn(), time.time()
        out = []
        for r in self.rules:
            banned = r["ip"] in active if r["ip"] else False
            leftover = (r["made_by"] != "you" and not r["manual"] and r["ip"] is not None and not banned
                        and self.bans_known() and now - (r["created"] or now) > LEFTOVER_AFTER)
            out.append({**{k: v for k, v in r.items() if k != "scope"}, "banned": banned, "leftover": leftover,
                        "removable": r["scope"] is not None})
        out.sort(key=lambda r: not r["leftover"])  # the ones to clean up come first
        return out

    def for_ip(self, ip: str) -> dict | None:
        return next((r for r in self.items() if r["ip"] == ip), None)

    def zone_names(self) -> list[str]:
        """Domain names learned from Cloudflare (reports mask them)."""
        return [n for n in self._names.values() if "." in n]

    def blocked_ips(self) -> set[str]:
        return {r["ip"] for r in self.rules if r["ip"] and r["mode"] != ALLOW_MODE}

    # ── removing ─────────────────────────────────────────────
    def remove(self, rule_id: str) -> dict:
        """Delete a rule by id. Only rules this has listed can be removed. Raises KeyError or CloudflareAPIError."""
        with self._lock:
            rule = next((r for r in self.rules if r["id"] == rule_id), None)
            if rule is None or rule["scope"] is None:
                raise KeyError(rule_id)
            try:
                self.api.delete(rule["scope"], rule_id)
            except CloudflareAPIError as exc:
                if not exc.not_found:
                    raise
            self.rules = [r for r in self.rules if r["id"] != rule_id]
        if self.notify:
            self.notify({"cf_rules": 1})
        return rule
