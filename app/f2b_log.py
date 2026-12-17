"""Reads fail2ban's log file: bans, unbans, ban escalations and failed attempts.

The file is followed like `tail -F`: the read position is stored in the database, so a
restart carries on where it stopped, and rotation (rename or copytruncate) is detected by
inode and size. On the very first run the rotated files (fail2ban.log.1, .2.gz, …) are
imported too, oldest first, so history starts as far back as the logs go.
"""

from __future__ import annotations

import gzip
import ipaddress
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from zoneinfo import ZoneInfo

from .db import Database

log = logging.getLogger("f2bd.log")

_DT = r"(?P<date>\d{4}-\d{2}-\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2})(?:[,.](?P<ms>\d{1,6}))?"

# fail2ban NOTICE lines for bans and unbans, in its default and -vv formats:
#   2026-06-13 09:33:24,846 fail2ban.actions        [1]: NOTICE  [sshd] Ban 203.0.113.7
#   2026-06-13 09:33:24,846 7461289E3B38 NOTIC [sshd] Ban 203.0.113.7
#   2026-06-13 09:33:24,901 fail2ban.observer       [1]: NOTICE  [sshd] Increase Ban 203.0.113.7 (3 # 4h -> 2026-06-13 13:33:24)
EVENT_RE = re.compile(
    _DT + r"\s.*?\bNOTICE?\s+\[(?P<jail>[^\]]+)\]\s+"
    r"(?P<action>Ban|Unban|Increase Ban|Restore Ban|Repeal Ban)\s+(?P<ip>[^\s(]+)"
    r"(?:\s+\((?P<count>\d+)\s+#\s+(?P<dur>.+?)\s+->\s+(?P<end>[^)]+?)\s*\))?"
)

# A failed attempt the jail's filter matched (INFO, fail2ban's default log level):
#   2026-06-13 09:33:20,112 fail2ban.filter         [1]: INFO    [sshd] Found 203.0.113.7 - 2026-06-13 09:33:20
FOUND_RE = re.compile(
    _DT + r"\s.*?\bINFO\s+\[(?P<jail>[^\]]+)\]\s+Found\s+(?P<ip>[^\s,]+)\s+-\s+"
    r"(?P<fdate>\d{4}-\d{2}-\d{2})[ T](?P<ftime>\d{2}:\d{2}:\d{2})"
)

BAN_ACTIONS = ("Ban", "Increase Ban", "Restore Ban")
UNBAN_ACTIONS = ("Unban", "Repeal Ban")

CHUNK = 4 * 1024 * 1024
STATE_KEY = "f2b_log"


@lru_cache(maxsize=4096)
def _hour_epoch(date: str, hour: int, tz: ZoneInfo) -> float:
    y, mo, d = int(date[0:4]), int(date[5:7]), int(date[8:10])
    return datetime(y, mo, d, hour, 0, 0, tzinfo=tz).timestamp()


def local_to_epoch(date: str, clock: str, tz: ZoneInfo, ms: str | None = None) -> float:
    """'2026-12-17', '13:05:10' in the log's time zone → Unix time."""
    base = _hour_epoch(date, int(clock[0:2]), tz) + int(clock[3:5]) * 60 + int(clock[6:8])
    if ms:
        base += int(ms) / (10 ** len(ms))
    return round(base, 6)


def normalize_ip(raw: str) -> str | None:
    """Canonical form of an IP address, or None for anything else (a hostname or a subnet ban:
    the dashboard tracks single addresses only)."""
    try:
        return str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        return None


@dataclass
class IngestResult:
    events: int = 0
    failures: int = 0
    bans: int = 0
    unbans: int = 0
    new_events: list = field(default_factory=list)  # newly inserted events, oldest first
    touched_ips: set = field(default_factory=set)

    def merge(self, other: "IngestResult") -> None:
        self.events += other.events
        self.failures += other.failures
        self.bans += other.bans
        self.unbans += other.unbans
        self.new_events.extend(other.new_events)
        self.touched_ips |= other.touched_ips


class LineParser:
    """Turns log lines into rows. Keeps a short memory of failure keys so that bursts
    split across two reads aren't mistaken for duplicates."""

    def __init__(self, tz: ZoneInfo):
        self.tz = tz
        self._recent: dict[tuple, int] = {}
        self._recent_max_ts = 0.0

    def parse(self, line: str):
        if "] Found " in line:
            m = FOUND_RE.search(line)
            if m:
                ip = normalize_ip(m["ip"])
                if ip is None:
                    return None
                ts = local_to_epoch(m["fdate"], m["ftime"], self.tz)
                return ("failure", ts, m["jail"], ip)
            return None
        if "Ban " not in line and "Unban" not in line:
            return None
        m = EVENT_RE.search(line)
        if not m:
            return None
        ip = normalize_ip(m["ip"])
        if ip is None:
            return None
        ts = local_to_epoch(m["date"], m["time"], self.tz, m["ms"])
        count = int(m["count"]) if m["count"] else None
        dur = m["dur"]
        end = m["end"]
        ban_end = None
        permanent = 0
        if dur is not None:
            if dur.strip() == "permanent" or (end or "").strip() == "infinite":
                permanent = 1
            else:
                em = re.match(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", end.strip())
                if em:
                    ban_end = local_to_epoch(em.group(1), em.group(2), self.tz)
        return ("event", ts, m["jail"], m["action"], ip, count, dur, ban_end, permanent)

    def failure_index(self, key: tuple, batch_counts: dict) -> int:
        """Occurrence number of an identical failure (same second, jail and IP)."""
        n = batch_counts.get(key)
        if n is None:
            n = self._recent.get(key, 0)
        batch_counts[key] = n + 1
        return n

    def remember(self, batch_counts: dict) -> None:
        for key, n in batch_counts.items():
            self._recent[key] = max(n, self._recent.get(key, 0))
            self._recent_max_ts = max(self._recent_max_ts, key[0])
        horizon = self._recent_max_ts - 15
        if len(self._recent) > 2000 or horizon > 0:
            self._recent = {k: v for k, v in self._recent.items() if k[0] >= horizon}


class LogTailer:
    def __init__(self, db: Database, path: Path, tz: ZoneInfo):
        self.db = db
        self.path = Path(path)
        self.parser = LineParser(tz)
        self.status = {"ok": False, "detail": "Waiting for first read", "last": None, "lines": 0}

    # ── file discovery ───────────────────────────────────────
    def rotated_files(self) -> list[Path]:
        """Rotated copies of the log, oldest first (name.N[.gz] and name-YYYYMMDD[.gz])."""
        folder, base = self.path.parent, self.path.name
        found: list[tuple[tuple, Path]] = []
        if not folder.is_dir():
            return []
        pattern = re.compile(re.escape(base) + r"[.-](\d+)(\.gz)?$")
        for entry in folder.iterdir():
            m = pattern.match(entry.name)
            if not m or not entry.is_file():
                continue
            num = m.group(1)
            # numbered: higher is older; dated (8 digits): lower is older
            key = (0, -int(num)) if len(num) < 8 else (1, int(num))
            found.append((key, entry))
        found.sort(key=lambda kv: kv[0])
        return [p for _, p in found]

    # ── reading ──────────────────────────────────────────────
    def _ingest_lines(self, lines, live: bool) -> IngestResult:
        result = IngestResult()
        batch_counts: dict = {}
        ip_seen: dict[str, list[float]] = {}
        now = time.time()
        with self.db.write() as w:
            for line in lines:
                row = self.parser.parse(line)
                if row is None:
                    continue
                if row[0] == "failure":
                    _, ts, jail, ip = row
                    n = self.parser.failure_index((ts, jail, ip), batch_counts)
                    cur = w.execute(
                        "INSERT OR IGNORE INTO failures (ts, jail, ip, n) VALUES (?, ?, ?, ?)", (ts, jail, ip, n)
                    )
                    if cur.rowcount:
                        result.failures += 1
                    else:
                        continue
                else:
                    _, ts, jail, action, ip, count, dur, ban_end, permanent = row
                    cur = w.execute(
                        """INSERT OR IGNORE INTO events (ts, jail, action, ip, count, duration, ban_end, permanent)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                        (ts, jail, action, ip, count, dur, ban_end, permanent),
                    )
                    if not cur.rowcount:
                        continue
                    result.events += 1
                    if action == "Ban":
                        result.bans += 1
                    elif action in UNBAN_ACTIONS:
                        result.unbans += 1
                    if live and ts > now - 900:
                        result.new_events.append(
                            {"id": cur.lastrowid, "ts": ts, "jail": jail, "action": action, "ip": ip,
                             "count": count, "duration": dur, "ban_end": ban_end, "permanent": permanent}
                        )
                seen = ip_seen.setdefault(ip, [ts, ts])
                seen[0] = min(seen[0], ts)
                seen[1] = max(seen[1], ts)
            for ip, (first, last) in ip_seen.items():
                w.execute(
                    """INSERT INTO ips (ip, first_seen, last_seen) VALUES (?, ?, ?)
                       ON CONFLICT(ip) DO UPDATE SET
                         first_seen = MIN(COALESCE(ips.first_seen, excluded.first_seen), excluded.first_seen),
                         last_seen  = MAX(COALESCE(ips.last_seen, excluded.last_seen), excluded.last_seen)""",
                    (ip, first, last),
                )
        self.parser.remember(batch_counts)
        result.touched_ips = set(ip_seen)
        return result

    def _read_from(self, path: Path, offset: int, live: bool) -> tuple[IngestResult, int]:
        """Read complete lines from offset to EOF. Returns the new offset."""
        total = IngestResult()
        with open(path, "rb") as fh:
            fh.seek(offset)
            pending = b""
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                data = pending + chunk
                cut = data.rfind(b"\n")
                if cut < 0:
                    pending = data
                    continue
                complete, pending = data[: cut + 1], data[cut + 1:]
                offset += len(complete)
                lines = complete.decode("utf-8", errors="replace").splitlines()
                self.status["lines"] += len(lines)
                total.merge(self._ingest_lines(lines, live))
        return total, offset

    def _read_whole(self, path: Path) -> IngestResult:
        total = IngestResult()
        opener = gzip.open if path.suffix == ".gz" else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
                batch: list[str] = []
                for line in fh:
                    batch.append(line)
                    if len(batch) >= 20000:
                        total.merge(self._ingest_lines(batch, live=False))
                        batch = []
                if batch:
                    total.merge(self._ingest_lines(batch, live=False))
        except (OSError, EOFError) as exc:
            log.warning("Could not read rotated log %s: %s", path, exc)
        return total

    def poll(self) -> IngestResult:
        result = IngestResult()
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            self.status.update(ok=False, detail=f"{self.path} not found")
            return result
        except OSError as exc:
            self.status.update(ok=False, detail=f"{self.path}: {exc.strerror}")
            return result

        state = self.db.get_state(STATE_KEY) or {}
        try:
            if not state.get("initial_done"):
                for rotated in self.rotated_files():
                    log.info("Importing rotated log %s", rotated.name)
                    result.merge(self._read_whole(rotated))
                part, offset = self._read_from(self.path, 0, live=False)
                result.merge(part)
                result.new_events = []
                state = {"inode": st.st_ino, "dev": st.st_dev, "offset": offset, "initial_done": True}
            else:
                offset = int(state.get("offset", 0))
                if st.st_ino != state.get("inode"):
                    # Renamed away (logrotate's default): finish the old file first
                    old = self._find_by_inode(state.get("inode"))
                    if old is not None:
                        part, _ = self._read_from(old, offset, live=True)
                        result.merge(part)
                    offset = 0
                elif st.st_size < offset:
                    # Truncated in place (copytruncate): the tail we missed is in .1
                    copy = self.path.with_name(self.path.name + ".1")
                    if copy.is_file() and copy.stat().st_size >= offset:
                        part, _ = self._read_from(copy, offset, live=True)
                        result.merge(part)
                    offset = 0
                part, offset = self._read_from(self.path, offset, live=True)
                result.merge(part)
                state = {"inode": st.st_ino, "dev": st.st_dev, "offset": offset, "initial_done": True}
            self.db.set_state(STATE_KEY, state)
        except PermissionError:
            self.status.update(ok=False, detail=f"No permission to read {self.path}")
            return result

        size_mb = st.st_size / 1048576
        self.status.update(
            ok=True,
            detail=f"{self.path.name} · {size_mb:.1f} MB",
            last=time.time(),
        )
        return result

    def _find_by_inode(self, inode) -> Path | None:
        if inode is None:
            return None
        for candidate in self.rotated_files():
            if candidate.suffix == ".gz":
                continue
            try:
                if candidate.stat().st_ino == inode:
                    return candidate
            except OSError:
                continue
        return None
