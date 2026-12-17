import gzip
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from app.db import Database
from app.f2b_log import LineParser, LogTailer, local_to_epoch

TZ = ZoneInfo("Australia/Sydney")

DEFAULT = [
    "2026-12-17 13:05:01,100 fail2ban.filter         [1]: INFO    [sshd] Found 203.0.113.24 - 2026-12-17 13:05:01",
    "2026-12-17 13:05:02,100 fail2ban.filter         [1]: INFO    [sshd] Found 203.0.113.24 - 2026-12-17 13:05:02",
    "2026-12-17 13:05:10,846 fail2ban.actions        [1]: NOTICE  [sshd] Ban 203.0.113.24",
    "2026-12-17 13:05:10,901 fail2ban.observer       [1]: NOTICE  [sshd] Increase Ban 203.0.113.24 (3 # 4h -> 2026-12-17 17:05:10)",
    "2026-12-17 13:06:00,000 fail2ban.actions        [1]: NOTICE  [sshd] 203.0.113.24 already banned",
    "2026-12-17 13:06:01,000 fail2ban.observer       [1]: INFO    [sshd] Found 203.0.113.24, bad - 2026-12-17 13:06:01, 3 # -> 3, Ban",
]
# fail2ban -vv (LinuxServer.io VERBOSITY=-vv): leading space, thread id, 5-char level
VERBOSE = [
    " 2026-12-17 14:00:00,001 7F3A2B1C0D00 INFO  [npm-jellyfin] Found 2001:db8::1 - 2026-12-17 14:00:00",
    " 2026-12-17 14:00:01,002 7F3A2B1C0D00 NOTIC [npm-jellyfin] Ban 2001:db8:0:0::1",
    " 2026-12-17 14:00:01,003 7F3A2B1C0D00 DEBUG [npm-jellyfin] Ban 198.51.100.9",
    " 2026-12-17 15:00:01,002 7F3A2B1C0D00 NOTIC [npm-jellyfin] Unban 2001:db8::1",
    " 2026-12-17 15:00:02,000 7F3A2B1C0D00 NOTIC [recidive] Restore Ban 192.0.2.5",
    " 2026-12-17 15:00:03,000 7F3A2B1C0D00 NOTIC [recidive] Increase Ban 192.0.2.5 (5 # permanent -> infinite)",
    " 2026-12-17 15:30:00,000 7F3A2B1C0D00 NOTIC [sshd] Repeal Ban 192.0.2.9",
]


def test_local_to_epoch_respects_timezone():
    assert local_to_epoch("2026-12-17", "13:05:10", TZ) == datetime(2026, 12, 17, 13, 5, 10, tzinfo=TZ).timestamp()
    assert local_to_epoch("2026-12-17", "13:05:10", TZ, "846") == pytest.approx(
        datetime(2026, 12, 17, 13, 5, 10, 846000, tzinfo=TZ).timestamp())


def test_parser_default_format():
    p = LineParser(TZ)
    rows = [p.parse(line) for line in DEFAULT]
    assert rows[0][0] == "failure" and rows[0][2] == "sshd" and rows[0][3] == "203.0.113.24"
    assert rows[2][0] == "event" and rows[2][3] == "Ban"
    inc = rows[3]
    assert inc[3] == "Increase Ban" and inc[5] == 3 and inc[6] == "4h"
    assert inc[7] == local_to_epoch("2026-12-17", "17:05:10", TZ) and inc[8] == 0
    assert rows[4] is None  # "already banned" is not a ban
    assert rows[5] is None  # observer "Found …, bad" re-count is not a new failure


def test_parser_verbose_format():
    p = LineParser(TZ)
    rows = [p.parse(line) for line in VERBOSE]
    assert rows[0][:1] == ("failure",) and rows[0][3] == "2001:db8::1"
    assert rows[1][3] == "Ban" and rows[1][4] == "2001:db8::1"  # IPv6 normalised
    assert rows[2] is None  # DEBUG lines are ignored
    assert rows[3][3] == "Unban"
    assert rows[4][3] == "Restore Ban"
    assert rows[5][3] == "Increase Ban" and rows[5][8] == 1 and rows[5][7] is None
    assert rows[6][3] == "Repeal Ban"


def write(path, lines, mode="a"):
    with open(path, mode) as fh:
        fh.write("".join(line + "\n" for line in lines))


def test_tailer_incremental_partial_lines_and_dedupe(tmp_path):
    db = Database(tmp_path / "d.db")
    log = tmp_path / "fail2ban.log"
    write(log, DEFAULT[:3], "w")
    with open(log, "a") as fh:
        fh.write(DEFAULT[3][:40])  # half-written line
    t = LogTailer(db, log, TZ)
    r = t.poll()
    assert (r.failures, r.events, r.bans) == (2, 1, 1)
    assert r.new_events == []  # the first import never fires live notifications
    with open(log, "a") as fh:
        fh.write(DEFAULT[3][40:] + "\n")
    r = t.poll()
    assert r.events == 1
    assert db.one("SELECT COUNT(*) FROM events")[0] == 2
    # a restart re-reading everything adds nothing
    db.set_state("f2b_log", None)
    t2 = LogTailer(db, log, TZ)
    r = t2.poll()
    assert r.events == 0 and r.failures == 0
    row = db.one("SELECT first_seen, last_seen FROM ips WHERE ip = '203.0.113.24'")
    assert row["first_seen"] < row["last_seen"]


def test_tailer_burst_split_across_reads_keeps_duplicates(tmp_path):
    db = Database(tmp_path / "d.db")
    log = tmp_path / "fail2ban.log"
    same = "2026-12-17 13:05:01,100 fail2ban.filter [1]: INFO    [sshd] Found 203.0.113.1 - 2026-12-17 13:05:01"
    write(log, [same, same], "w")
    t = LogTailer(db, log, TZ)
    t.poll()
    write(log, [same])
    t.poll()
    assert db.one("SELECT COUNT(*) FROM failures")[0] == 3


def test_tailer_rotation_rename_and_history_import(tmp_path):
    db = Database(tmp_path / "d.db")
    log = tmp_path / "fail2ban.log"
    with gzip.open(tmp_path / "fail2ban.log.2.gz", "wt") as fh:
        fh.write("2026-12-10 10:00:00,000 fail2ban.actions [1]: NOTICE  [sshd] Ban 192.0.2.1\n")
    write(tmp_path / "fail2ban.log.1", ["2026-12-11 10:00:00,000 fail2ban.actions [1]: NOTICE  [sshd] Unban 192.0.2.1"], "w")
    write(log, [DEFAULT[2]], "w")
    t = LogTailer(db, log, TZ)
    t.poll()
    actions = [r["action"] for r in db.query("SELECT action FROM events ORDER BY id")]
    assert actions == ["Ban", "Unban", "Ban"]  # oldest file first

    # logrotate renames the live file; lines written just before rotation must not be lost
    write(log, [DEFAULT[3]])
    os.rename(tmp_path / "fail2ban.log.1", tmp_path / "fail2ban.log.2")
    os.rename(log, tmp_path / "fail2ban.log.1")
    write(log, [VERBOSE[1]], "w")
    r = t.poll()
    assert r.events == 2
    assert r.new_events == []  # hours-old lines are history, not live news
    assert db.one("SELECT COUNT(*) FROM events WHERE action = 'Increase Ban'")[0] == 1


def test_tailer_copytruncate(tmp_path):
    db = Database(tmp_path / "d.db")
    log = tmp_path / "fail2ban.log"
    write(log, [DEFAULT[2]], "w")
    t = LogTailer(db, log, TZ)
    t.poll()
    write(log, [DEFAULT[3]])
    # copytruncate: copy to .1, truncate the original in place
    (tmp_path / "fail2ban.log.1").write_bytes(log.read_bytes())
    with open(log, "w"):
        pass
    write(log, [VERBOSE[1]])
    r = t.poll()
    assert r.events == 2


def test_missing_log_reports_status(tmp_path):
    db = Database(tmp_path / "d.db")
    t = LogTailer(db, tmp_path / "nope.log", TZ)
    t.poll()
    assert t.status["ok"] is False and "not found" in t.status["detail"]


def test_live_events_are_reported(tmp_path):
    db = Database(tmp_path / "d.db")
    log = tmp_path / "fail2ban.log"
    write(log, [DEFAULT[0]], "w")
    t = LogTailer(db, log, TZ)
    t.poll()
    stamp = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")
    write(log, [f"{stamp},123 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.51.100.7"])
    r = t.poll()
    assert [(e["action"], e["ip"]) for e in r.new_events] == [("Ban", "198.51.100.7")]
