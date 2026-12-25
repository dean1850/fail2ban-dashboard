"""SQLite storage. One writer (guarded by a lock), many readers (one connection per thread)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY,
    ts        REAL    NOT NULL,
    jail      TEXT    NOT NULL,
    action    TEXT    NOT NULL,
    ip        TEXT    NOT NULL,
    count     INTEGER,
    duration  TEXT,
    ban_end   REAL,
    permanent INTEGER NOT NULL DEFAULT 0,
    UNIQUE (ts, jail, action, ip)
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events (ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_jail_ip ON events (jail, ip, id);

CREATE TABLE IF NOT EXISTS failures (
    id   INTEGER PRIMARY KEY,
    ts   REAL    NOT NULL,
    jail TEXT    NOT NULL,
    ip   TEXT    NOT NULL,
    n    INTEGER NOT NULL DEFAULT 0,
    UNIQUE (ts, jail, ip, n)
);
CREATE INDEX IF NOT EXISTS idx_failures_ts ON failures (ts);
CREATE INDEX IF NOT EXISTS idx_failures_ip ON failures (ip, ts);

CREATE TABLE IF NOT EXISTS ips (
    ip          TEXT PRIMARY KEY,
    cc          TEXT,
    country     TEXT,
    region      TEXT,
    city        TEXT,
    continent   TEXT,
    lat         REAL,
    lon         REAL,
    asn         INTEGER,
    as_org      TEXT,
    geo_db      TEXT,
    rdns        TEXT,
    rdns_status TEXT,
    rdns_ts     REAL,
    first_seen  REAL,
    last_seen   REAL
);
CREATE INDEX IF NOT EXISTS idx_ips_cc ON ips (cc);

CREATE TABLE IF NOT EXISTS http_requests (
    id       INTEGER PRIMARY KEY,
    ts       REAL    NOT NULL,
    ip       TEXT    NOT NULL,
    host     TEXT,
    method   TEXT,
    path     TEXT,
    uri      TEXT,
    status   INTEGER,
    ua       TEXT,
    referer  TEXT
);
CREATE INDEX IF NOT EXISTS idx_http_ts ON http_requests (ts);
CREATE INDEX IF NOT EXISTS idx_http_ip ON http_requests (ip, ts);

CREATE TABLE IF NOT EXISTS cf_events (
    id      INTEGER PRIMARY KEY,
    uid     TEXT    NOT NULL UNIQUE,
    ts      REAL    NOT NULL,
    ip      TEXT    NOT NULL,
    zone    TEXT,
    action  TEXT,
    source  TEXT,
    rule_id TEXT,
    ray     TEXT,
    host    TEXT,
    method  TEXT,
    path    TEXT,
    query   TEXT,
    ua      TEXT,
    country TEXT,
    asn     INTEGER,
    as_org  TEXT
);
CREATE INDEX IF NOT EXISTS idx_cf_ts ON cf_events (ts);
CREATE INDEX IF NOT EXISTS idx_cf_ip ON cf_events (ip, ts);

-- IP Access Rules at Cloudflare: one row per rule (IP and zone/account), kept after removal for history
CREATE TABLE IF NOT EXISTS cf_blocks (
    id      INTEGER PRIMARY KEY,
    ip      TEXT    NOT NULL,
    scope   TEXT    NOT NULL,
    rule_id TEXT,
    mode    TEXT,
    reason  TEXT,
    jail    TEXT,
    owned   INTEGER NOT NULL DEFAULT 1,
    created REAL    NOT NULL,
    removed REAL,
    note    TEXT
);
CREATE INDEX IF NOT EXISTS idx_cf_blocks_ip ON cf_blocks (ip, created);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_blocks_live ON cf_blocks (ip, scope) WHERE removed IS NULL;

-- IPs blocked at Cloudflare by hand from the dashboard (kept until removed by hand)
CREATE TABLE IF NOT EXISTS cf_manual (
    ip      TEXT PRIMARY KEY,
    added   REAL NOT NULL,
    by_user TEXT
);

-- CrowdSec alerts about this server. until: when its decision ends (NULL: recorded only)
CREATE TABLE IF NOT EXISTS cs_alerts (
    id          INTEGER PRIMARY KEY,
    uid         TEXT    NOT NULL UNIQUE,
    ts          REAL    NOT NULL,
    ip          TEXT,
    scope       TEXT,
    value       TEXT,
    scenario    TEXT    NOT NULL,
    attack_type TEXT    NOT NULL,
    message     TEXT,
    events      INTEGER NOT NULL DEFAULT 0,
    target      TEXT,
    origin      TEXT,
    until       REAL,
    simulated   INTEGER NOT NULL DEFAULT 0,
    requests    TEXT
);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_ts ON cs_alerts (ts);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_ip ON cs_alerts (ip, ts);

-- CrowdSec's community blocklist as last downloaded
CREATE TABLE IF NOT EXISTS cs_blocklist (
    value  TEXT PRIMARY KEY,
    reason TEXT,
    origin TEXT,
    until  REAL NOT NULL
);

-- Requests refused because the visitor is on that list, per hour and IP
CREATE TABLE IF NOT EXISTS cs_stopped (
    ts REAL    NOT NULL,
    ip TEXT    NOT NULL,
    n  INTEGER NOT NULL,
    PRIMARY KEY (ts, ip)
);

-- fail2ban's bans that were passed on to CrowdSec. until NULL: never ends, sent NULL: not confirmed yet
CREATE TABLE IF NOT EXISTS cs_sent (
    ip    TEXT NOT NULL,
    jail  TEXT NOT NULL,
    until REAL,
    sent  REAL,
    PRIMARY KEY (ip, jail)
);

-- IPs banned permanently from the dashboard in a jail whose own bans end: banned again when they do
CREATE TABLE IF NOT EXISTS kept_bans (
    ip      TEXT PRIMARY KEY,
    jail    TEXT NOT NULL,
    added   REAL NOT NULL,
    by_user TEXT
);

CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._writer = self._connect()
        self._writer.executescript(SCHEMA)
        self._writer.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    # ── reading ──────────────────────────────────────────────
    def reader(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            conn.execute("PRAGMA query_only=ON")
            self._local.conn = conn
        return conn

    def query(self, sql: str, params=()) -> list[sqlite3.Row]:
        return self.reader().execute(sql, params).fetchall()

    def one(self, sql: str, params=()):
        return self.reader().execute(sql, params).fetchone()

    # ── writing ──────────────────────────────────────────────
    @contextmanager
    def write(self):
        with self._write_lock:
            try:
                yield self._writer
                self._writer.commit()
            except BaseException:
                self._writer.rollback()
                raise

    # ── key/value state ──────────────────────────────────────
    def get_state(self, key: str, default=None):
        row = self.one("SELECT value FROM state WHERE key = ?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, ValueError):
            return default

    def set_state(self, key: str, value, conn: sqlite3.Connection | None = None) -> None:
        sql = "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        payload = json.dumps(value)
        if conn is not None:
            conn.execute(sql, (key, payload))
            return
        with self.write() as w:
            w.execute(sql, (key, payload))

    # ── housekeeping ─────────────────────────────────────────
    def prune(self, retention_days: int, http_days: int, http_noise_hours: int) -> dict:
        now = time.time()
        cutoff = now - retention_days * 86400
        http_cutoff = now - http_days * 86400
        noise_cutoff = now - http_noise_hours * 3600
        removed = {}
        with self.write() as w:
            removed["events"] = w.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            removed["failures"] = w.execute("DELETE FROM failures WHERE ts < ?", (cutoff,)).rowcount
            removed["cf_events"] = w.execute("DELETE FROM cf_events WHERE ts < ?", (cutoff,)).rowcount
            removed["cs_alerts"] = w.execute("DELETE FROM cs_alerts WHERE ts < ?", (cutoff,)).rowcount
            removed["cs_stopped"] = w.execute("DELETE FROM cs_stopped WHERE ts < ?", (cutoff,)).rowcount
            removed["http"] = w.execute("DELETE FROM http_requests WHERE ts < ?", (http_cutoff,)).rowcount
            removed["cf_blocks"] = w.execute(
                "DELETE FROM cf_blocks WHERE removed IS NOT NULL AND removed < ?", (cutoff,)).rowcount
            # Requests from addresses fail2ban never flagged are noise after a short while
            removed["http_noise"] = w.execute(
                """DELETE FROM http_requests WHERE ts < ? AND ip NOT IN (
                       SELECT ip FROM events UNION SELECT ip FROM failures UNION SELECT ip FROM cf_events
                       UNION SELECT ip FROM cs_alerts WHERE ip IS NOT NULL)""",
                (noise_cutoff,),
            ).rowcount
            removed["ips"] = w.execute(
                """DELETE FROM ips WHERE ip NOT IN (
                       SELECT ip FROM events UNION SELECT ip FROM failures UNION SELECT ip FROM cf_events
                       UNION SELECT ip FROM cf_blocks UNION SELECT ip FROM cf_manual UNION SELECT ip FROM cs_stopped
                       UNION SELECT ip FROM cs_sent UNION SELECT ip FROM kept_bans
                       UNION SELECT ip FROM cs_alerts WHERE ip IS NOT NULL)"""
            ).rowcount
        return removed
