"""Passes fail2ban's bans on to CrowdSec, so whatever blocks for CrowdSec refuses those visitors too.

Uses the Local API and machine login of crowdsec.py:

    POST   /v1/alerts                                    one alert with one ban decision per fail2ban ban
    DELETE /v1/decisions?value=&scenario=&origin=cscli   once fail2ban has lifted it

The alerts look like the ones `cscli decisions add` makes, except for "remediation", and both matter:

- "origin": "cscli" marks a ban made by hand. By default CrowdSec doesn't share those with its
  community, as it does with bans of any other origin.
- "remediation": false keeps a ban away from the profile that tells fail2ban about CrowdSec's catches,
  or it would come straight back as a second ban, in fail2ban's crowdsec jail.

The cs_sent table lists what was sent. Only those are ever lifted: CrowdSec's own bans, and the ones
people make with cscli, are left alone.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Callable

from .classify import is_crowdsec_jail

log = logging.getLogger("f2bd.crowdsec")

ORIGIN = "cscli"
REASON = "fail2ban/"  # followed by the jail: what CrowdSec shows as the reason
MARK = "(sent by fail2ban-dashboard)"  # ends the message of every alert made here
FOREVER = 10 * 365 * 86400  # CrowdSec has no permanent bans
MIN_LEFT = 60  # a ban that ends sooner than this isn't worth sending or lifting
BATCH = 100  # bans per request
LIFTS_PER_PASS = 200  # one request each; the rest follow right after
REMOVE_GRACE = 90  # seconds a sent ban outlives fail2ban's: restarting fail2ban unbans and restores everything
RESTART_GRACE = 900  # the same when more than FEW go at once: fail2ban may still be restoring them
FEW = 5
RETRY_AFTER = 300  # seconds before sending a ban again that CrowdSec lost
ALLOWLIST_RECHECK = 600


def sent_ban(alert: dict) -> tuple[str, str] | None:
    """(IP, jail) of an alert made here, or None for anyone else's."""
    scenario, value = str(alert.get("scenario") or ""), (alert.get("source") or {}).get("value")
    if value and scenario.startswith(REASON) and str(alert.get("message") or "").endswith(MARK):
        return str(value), scenario[len(REASON):]
    return None


def ban_alert(ip: str, jail: str, until: float | None, now: float) -> dict:
    at = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    left = FOREVER if until is None else int(until - now)
    return {
        "kind": "cscli", "scenario": REASON + jail, "scenario_hash": "", "scenario_version": "",
        "message": f"Banned by fail2ban in {jail} {MARK}", "events": [], "events_count": 1, "start_at": at, "stop_at": at,
        "capacity": 0, "leakspeed": "0", "simulated": False, "remediation": False,
        "source": {"scope": "Ip", "value": ip, "ip": ip},
        "decisions": [{"type": "ban", "scope": "Ip", "value": ip, "origin": ORIGIN, "scenario": REASON + jail,
                       "duration": f"{left}s"}],
    }


def same_end(a: float | None, b: float | None) -> bool:
    return a is b if a is None or b is None else abs(a - b) < MIN_LEFT


class BanSender:
    """Keeps CrowdSec in step with fail2ban's bans. Runs in CrowdSec's thread, under its lock."""

    def __init__(self, crowdsec, bans: Callable[[], tuple[float, dict] | None] | None = None,
                 skip: Callable[[str], str | None] | None = None):
        """bans: fail2ban's bans per IP and when they were read, or None while it can't be reached.
        Without it nothing is sent, and what was sent before is taken back. skip: why an IP is never sent."""
        self.cs = crowdsec
        self.db = crowdsec.db
        self.enabled = bans is not None
        self.bans = bans
        self.skip = skip or (lambda ip: None)
        self.more = False  # the pass hit its limit
        self.listed: dict[tuple[str, str], float] | None = None  # when the bans made here end, as CrowdSec just said
        self._gone: dict[tuple, float] = {}  # sent bans fail2ban no longer has -> since when
        self._retry: dict[tuple, float] = {}
        self._cleared: dict[str, float] = {}
        self._expedite: dict[str, float] = {}

    def _rows(self) -> dict[tuple[str, str], dict]:
        return {(r["ip"], r["jail"]): dict(r) for r in self.db.query("SELECT * FROM cs_sent")}

    def _wanted(self, read_at: float, by_ip: dict[str, list[dict]], now: float) -> dict[tuple[str, str], float | None]:
        """(IP, jail) -> when the ban ends (None: once fail2ban lifts it), for every ban CrowdSec should have."""
        out = {}
        self._cleared = {ip: at for ip, at in self._cleared.items() if at > read_at}
        for ip, bans in by_ip.items():
            if ip in self._cleared or self.skip(ip):
                continue
            # fail2ban's crowdsec jail holds what CrowdSec caught, and what someone banned by hand in it
            held = [b for b in bans if not is_crowdsec_jail(b["jail"])] or \
                [b for b in bans if not self.cs.caught(ip, b.get("since"))]
            for b in held:
                until = None if b.get("permanent") else b.get("until")
                if until is None or until > now + MIN_LEFT:
                    out[(ip, b["jail"])] = until
        return out

    # ── one pass ─────────────────────────────────────────────
    def sync(self) -> bool:
        """Send what's missing and lift what ended early. Returns True when something changed."""
        now = time.time()
        self.more = False
        wanted: dict = {}
        if self.enabled:
            known = self.bans()
            if known is None:
                return False  # no telling which bans have ended
            wanted = self._wanted(*known, now)
        listed, self.listed = self.listed, None  # good for one comparison: this pass may change it
        changed = listed is not None and self._compare(listed, wanted, now)
        sent = self._rows()
        changed |= self._send(wanted, sent, now)
        changed |= self._lift(wanted, sent, now)
        return changed

    def _compare(self, listed: dict, wanted: dict, now: float) -> bool:
        """Settle the sends whose answer got lost, and notice bans deleted in CrowdSec."""
        rows = self._rows()
        arrived = [key for key, row in rows.items() if row["sent"] is None and key in listed]
        lost = [key for key, row in rows.items() if key not in listed and not self._over(row, now)]
        ours = [(*key, None if listed[key] > now + FOREVER / 2 else listed[key], now)
                for key in wanted if key in listed and key not in rows]  # sent before the database was replaced
        if not (arrived or lost or ours):
            return False
        for key in lost:
            self._retry[key] = (rows[key]["sent"] or 0) + RETRY_AFTER
        with self.db.write() as w:
            w.executemany("UPDATE cs_sent SET sent = ? WHERE ip = ? AND jail = ?", [(now, *key) for key in arrived])
            w.executemany("DELETE FROM cs_sent WHERE ip = ? AND jail = ?", lost)
            w.executemany("INSERT INTO cs_sent (ip, jail, until, sent) VALUES (?, ?, ?, ?)", ours)
        return True

    def _send(self, wanted: dict, sent: dict, now: float) -> bool:
        self._retry = {key: at for key, at in self._retry.items() if at > now}
        due = [key for key, until in wanted.items()
               if key not in self._retry and not (key in sent and same_end(sent[key]["until"], until))]
        if not due:
            return False
        self.cs.refresh_allowlists()  # CrowdSec leaves this check to whoever adds a ban
        allowed = {key for key in due if self.cs.allowlisted(key[0])}
        self._retry.update(dict.fromkeys(allowed, now + ALLOWLIST_RECHECK))
        due = [key for key in due if key not in allowed]
        for ip, jail in due:
            if (ip, jail) in sent:  # the ban got a new end
                self.cs.client.delete_decisions(ip, scenario=REASON + jail, origin=ORIGIN)
        for i in range(0, len(due), BATCH):
            part = due[i:i + BATCH]
            # noted first: if the answer gets lost, CrowdSec's own list tells whether they arrived
            with self.db.write() as w:
                w.executemany("INSERT OR REPLACE INTO cs_sent (ip, jail, until, sent) VALUES (?, ?, ?, NULL)",
                              [(*key, wanted[key]) for key in part])
            self.cs.client.add_alerts([ban_alert(*key, wanted[key], now) for key in part])
            with self.db.write() as w:
                w.executemany("UPDATE cs_sent SET sent = ? WHERE ip = ? AND jail = ?", [(now, *key) for key in part])
        self._say("passed on", due)
        return bool(due)

    def _lift(self, wanted: dict, sent: dict, now: float) -> bool:
        gone = [key for key in sent if key not in wanted]
        over = [key for key in gone if self._over(sent[key], now)]  # these end in CrowdSec by themselves
        early = [key for key in gone if not self._over(sent[key], now)]
        self._gone = {key: self._gone.get(key, now) for key in early}
        for ip, until in list(self._expedite.items()):
            if until < now:
                self._expedite.pop(ip, None)
        grace = 0 if not self.enabled else REMOVE_GRACE if len(early) <= FEW else RESTART_GRACE
        due = [key for key in early if key[0] in self._expedite or now - self._gone[key] >= grace]
        self.more = len(due) > LIFTS_PER_PASS
        self._forget(over)
        for ip, jail in due[:LIFTS_PER_PASS]:
            self.cs.client.delete_decisions(ip, scenario=REASON + jail, origin=ORIGIN)
            self._forget([(ip, jail)])
        self._say("lifted", due[:LIFTS_PER_PASS])
        return bool(over or due)

    @staticmethod
    def _say(what: str, keys: list[tuple[str, str]]) -> None:
        if keys:
            names = ": " + ", ".join(f"{ip} ({jail})" for ip, jail in keys) if len(keys) <= FEW else ""
            log.info("CrowdSec: %s %d ban%s from fail2ban%s", what, len(keys), "" if len(keys) == 1 else "s", names)

    @staticmethod
    def _over(row: dict, now: float) -> bool:
        return row["until"] is not None and row["until"] <= now + MIN_LEFT

    def _forget(self, keys: list[tuple[str, str]]) -> None:
        if keys:
            with self.db.write() as w:
                w.executemany("DELETE FROM cs_sent WHERE ip = ? AND jail = ?", keys)

    # ── after an unban in the dashboard ──────────────────────
    def expedite(self, ip: str) -> None:
        """Skip the grace period for an address: this was no restart."""
        self._expedite[ip] = time.time() + 300

    def cleared(self, ip: str) -> None:
        """Every decision on an address was lifted. Send it again only if fail2ban still has it after this."""
        self._cleared[ip] = time.time()
        for key in [key for key in self.listed or () if key[0] == ip]:
            del self.listed[key]
        with self.db.write() as w:
            w.execute("DELETE FROM cs_sent WHERE ip = ?", (ip,))

    # ── read side ────────────────────────────────────────────
    def count(self) -> int:
        return self.db.one("SELECT COUNT(*) FROM cs_sent WHERE sent IS NOT NULL")[0]

    def bans_on(self, ip: str) -> list[dict]:
        """The bans on an address that CrowdSec got from here."""
        return [{"jail": r["jail"], "since": r["sent"], "until": r["until"]} for r in self.db.query(
            "SELECT * FROM cs_sent WHERE ip = ? AND sent IS NOT NULL AND COALESCE(until, ?) > ? ORDER BY jail",
            (ip, time.time() + 1, time.time()))]
