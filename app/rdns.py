"""Reverse-DNS lookups in the background, cached in the ips table for a week."""

from __future__ import annotations

import logging
import queue
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

from .db import Database
from .geoip import is_public

log = logging.getLogger("f2bd.rdns")

CACHE_SECONDS = 7 * 86400
RETRY_FAILED_SECONDS = 86400
LOOKUP_TIMEOUT = 4.0


def _ptr(ip: str) -> str | None:
    try:
        host = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError, UnicodeError):
        return None
    return host.rstrip(".")[:253] if host and host != ip else None


class ReverseDNS:
    def __init__(self, db: Database, enabled: bool = True):
        self.db = db
        self.enabled = enabled
        self._queue: queue.Queue[str] = queue.Queue(maxsize=5000)
        self._queued: set[str] = set()
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rdns")
        self._thread: threading.Thread | None = None
        self.resolved = 0
        self.status = {"ok": enabled, "detail": "Enabled" if enabled else "Disabled"}

    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="rdns", daemon=True)
        self._thread.start()

    def request(self, ips) -> None:
        if not self.enabled:
            return
        with self._lock:
            for ip in ips:
                if ip in self._queued or not is_public(ip):
                    continue
                try:
                    self._queue.put_nowait(ip)
                    self._queued.add(ip)
                except queue.Full:
                    break

    def queue_stale(self, limit: int = 200) -> None:
        """Queue flagged IPs that have never been looked up or whose answer is old."""
        if not self.enabled:
            return
        now = time.time()
        rows = self.db.query(
            """SELECT ip FROM ips
               WHERE rdns_ts IS NULL
                  OR (rdns_status = 'ok'   AND rdns_ts < ?)
                  OR (rdns_status != 'ok'  AND rdns_ts < ?)
               ORDER BY last_seen DESC LIMIT ?""",
            (now - CACHE_SECONDS, now - RETRY_FAILED_SECONDS, limit),
        )
        self.request(r["ip"] for r in rows)

    def _run(self) -> None:
        while True:
            ip = self._queue.get()
            try:
                future = self._pool.submit(_ptr, ip)
                try:
                    host = future.result(timeout=LOOKUP_TIMEOUT)
                except FutureTimeout:
                    host = None
                with self.db.write() as w:
                    w.execute(
                        "UPDATE ips SET rdns = ?, rdns_status = ?, rdns_ts = ? WHERE ip = ?",
                        (host, "ok" if host else "none", time.time(), ip),
                    )
                self.resolved += 1
            except Exception as exc:  # never let the worker die
                log.debug("rDNS for %s failed: %s", ip, exc)
            finally:
                with self._lock:
                    self._queued.discard(ip)
                self._queue.task_done()
            self.status = {"ok": True, "detail": f"{self.resolved} looked up · {self._queue.qsize()} queued"}

    def pending(self, ip: str) -> bool:
        with self._lock:
            return ip in self._queued
