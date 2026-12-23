"""Reads Nginx Proxy Manager access logs (data/logs/*_access.log).

NPM writes two formats (docker/rootfs/etc/nginx/conf.d/include/log-proxy.conf):
  proxy:    [$time_local] $upstream_cache_status $upstream_status $status - $request_method $scheme $host
            "$request_uri" [Client $remote_addr] [Length $body_bytes_sent] [Gzip $gzip_ratio]
            [Sent-to $server] "$http_user_agent" "$http_referer"
  standard: [$time_local] $status - $request_method $scheme $host "$request_uri" [Client $remote_addr]
            [Length $body_bytes_sent] [Gzip $gzip_ratio] "$http_user_agent" "$http_referer"
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .cf_ranges import is_cloudflare
from .db import Database
from .geoip import is_public

log = logging.getLogger("f2bd.npm")

MIN_SAMPLE = 50  # requests from the internet before judging whether NPM sees real visitor IPs

LINE_RE = re.compile(
    r'^\[(?P<time>[^\]]+)\]\s+(?:\S+\s+\S+\s+)?(?P<status>\d{3})\s+-\s+(?P<method>\S+)\s+(?P<scheme>\S+)\s+'
    r'(?P<host>\S+)\s+"(?P<uri>[^"]*)"\s+\[Client\s+(?P<ip>[^\]]+)\]\s+\[Length\s+[^\]]*\]\s+\[Gzip\s+[^\]]*\]'
    r'(?:\s+\[Sent-to\s+[^\]]*\])?\s+"(?P<ua>[^"]*)"\s+"(?P<ref>[^"]*)"'
)

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


def parse_time_local(value: str) -> float | None:
    """nginx $time_local, e.g. '17/Dec/2026:13:05:10 +1100' → Unix time."""
    try:
        day, mon, rest = value.split("/", 2)
        year, hh, mm, ss_tz = rest.split(":", 3)
        ss, tzpart = ss_tz.split(" ", 1)
        sign = 1 if tzpart[0] == "+" else -1
        offset = sign * (int(tzpart[1:3]) * 3600 + int(tzpart[3:5]) * 60)
        dt = datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss),
                      tzinfo=timezone(timedelta(seconds=offset)))
        return dt.timestamp()
    except (ValueError, KeyError, IndexError):
        return None


def parse_line(line: str) -> dict | None:
    m = LINE_RE.match(line)
    if not m:
        return None
    ts = parse_time_local(m["time"])
    if ts is None:
        return None
    raw_ip = m["ip"].strip()
    try:
        ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return None
    uri = m["uri"]
    path = uri.split("?", 1)[0]
    return {
        "ts": ts,
        "ip": ip,
        "status": int(m["status"]),
        "method": m["method"][:16],
        "host": m["host"][:253],
        "path": path[:512],
        "uri": uri[:1024],
        "ua": m["ua"][:400],
        "referer": m["ref"][:400] if m["ref"] != "-" else None,
    }


class NPMLogs:
    def __init__(self, db: Database, folder: Path, glob: str = "*access.log", initial_mb: int = 25,
                 ignore_private: bool = True, ignore_networks=None):
        self.db = db
        self.folder = Path(folder)
        self.glob = glob
        self.initial_bytes = initial_mb * 1024 * 1024
        self.ignore_private = ignore_private
        self.ignore_networks = list(ignore_networks or [])
        self.status = {"ok": False, "detail": "Not configured"}
        self.enabled = False
        self.on_rows = None  # called with each batch of new requests
        self.cloudflare_share = 0.0  # share of recent requests from the internet whose client IP is Cloudflare's
        self._cf_seen = 0
        self._total_seen = 0

    def files(self) -> list[Path]:
        if not self.folder.is_dir():
            return []
        return sorted(p for p in self.folder.glob(self.glob) if p.is_file())

    def _skip(self, ip: str) -> bool:
        if self.ignore_private and not is_public(ip):
            return True
        if self.ignore_networks:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self.ignore_networks)
        return False

    def poll(self) -> int:
        files = self.files()
        self.enabled = bool(files)
        if not files:
            self.status = {"ok": False, "detail": f"No access logs in {self.folder}"}
            return 0
        state: dict = self.db.get_state("npm_logs") or {}
        inserted = 0
        for path in files:
            try:
                inserted += self._poll_file(path, state)
            except PermissionError:
                log.warning("No permission to read %s", path)
            except OSError as exc:
                log.warning("Reading %s failed: %s", path, exc)
        live = {str(p) for p in files}
        state = {k: v for k, v in state.items() if k in live}
        self.db.set_state("npm_logs", state)
        detail = f"{len(files)} access logs"
        if self._total_seen >= MIN_SAMPLE:
            self.cloudflare_share = self._cf_seen / self._total_seen
            if self.cloudflare_share > 0.05:
                detail += f" · {self.cloudflare_share:.0%} of clients are Cloudflare addresses, not visitors"
            else:
                detail += " · visitor IPs look right"
        self.status = {"ok": True, "detail": detail}
        return inserted

    def _poll_file(self, path: Path, state: dict) -> int:
        st = os.stat(path)
        key = str(path)
        entry = state.get(key)
        if entry is None or entry.get("inode") != st.st_ino or st.st_size < entry.get("offset", 0):
            # New, rotated or truncated: start from the beginning (or the last few MB of a big file)
            offset = max(0, st.st_size - self.initial_bytes) if entry is None else 0
            skip_partial = offset > 0
        else:
            offset = entry["offset"]
            skip_partial = False
        if offset >= st.st_size:
            state[key] = {"inode": st.st_ino, "offset": offset}
            return 0
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(64 * 1024 * 1024)
        cut = data.rfind(b"\n")
        if cut < 0:
            state[key] = {"inode": st.st_ino, "offset": offset}
            return 0
        complete = data[: cut + 1]
        new_offset = offset + len(complete)
        text = complete.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if skip_partial and lines:
            lines = lines[1:]
        rows = []
        for line in lines:
            rec = parse_line(line)
            if rec is None:
                continue
            # LAN clients say nothing about Cloudflare, and would hide a missing real-IP setup
            if is_cloudflare(rec["ip"]):
                self._cf_seen += 1
                self._total_seen += 1
            elif is_public(rec["ip"]):
                self._total_seen += 1
            if self._skip(rec["ip"]):
                continue
            rows.append(rec)
        if self._total_seen > 5000:  # keep the ratio about recent traffic
            self._total_seen //= 2
            self._cf_seen //= 2
        if rows:
            with self.db.write() as w:
                w.executemany(
                    """INSERT INTO http_requests (ts, ip, host, method, path, uri, status, ua, referer)
                       VALUES (:ts, :ip, :host, :method, :path, :uri, :status, :ua, :referer)""",
                    rows,
                )
            if self.on_rows:
                self.on_rows(rows)
        state[key] = {"inode": st.st_ino, "offset": new_offset}
        return len(rows)
