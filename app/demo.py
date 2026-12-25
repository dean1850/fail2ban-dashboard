"""DEMO_MODE=true: a self-contained demo with made-up attacks.

It writes a realistic fail2ban log (in the -vv format) and NPM access logs into
DATA_DIR/demo, so the normal readers process them exactly like real logs, adds Cloudflare
events, places IPs with a built-in city table, and fakes the fail2ban socket so Ban/Unban
can be tried. Addresses come from the documentation ranges (RFC 5737 / RFC 3849), so the demo
never shows a real network.
"""

from __future__ import annotations

import hashlib
import random
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .cf_block import EdgeBlocker, MemoryAccessRules
from .collector import Collector
from .cf_rules import CloudflareRules
from .config import Settings
from .crowdsec import CrowdSec
from .db import Database

CITIES = [
    # city, region, cc, country, continent, lat, lon, asn, org
    ("Beijing", "Beijing", "CN", "China", "Asia", 39.90, 116.40, 4134, "Chinanet"),
    ("Shanghai", "Shanghai", "CN", "China", "Asia", 31.23, 121.47, 4812, "China Telecom Group"),
    ("Shenzhen", "Guangdong", "CN", "China", "Asia", 22.54, 114.06, 4134, "Chinanet"),
    ("Moscow", "Moscow", "RU", "Russia", "Europe", 55.75, 37.62, 12389, "Rostelecom"),
    ("Saint Petersburg", "Saint Petersburg", "RU", "Russia", "Europe", 59.93, 30.36, 49505, "Selectel"),
    ("Ashburn", "Virginia", "US", "United States", "North America", 39.04, -77.49, 14618, "Amazon.com, Inc."),
    ("Santa Clara", "California", "US", "United States", "North America", 37.35, -121.95, 15169, "Google LLC"),
    ("Dallas", "Texas", "US", "United States", "North America", 32.78, -96.80, 63949, "Akamai Connected Cloud"),
    ("New York", "New York", "US", "United States", "North America", 40.71, -74.01, 14061, "DigitalOcean, LLC"),
    ("Amsterdam", "North Holland", "NL", "Netherlands", "Europe", 52.37, 4.90, 14061, "DigitalOcean, LLC"),
    ("Frankfurt", "Hesse", "DE", "Germany", "Europe", 50.11, 8.68, 24940, "Hetzner Online GmbH"),
    ("Nuremberg", "Bavaria", "DE", "Germany", "Europe", 49.45, 11.08, 24940, "Hetzner Online GmbH"),
    ("Paris", "Ile-de-France", "FR", "France", "Europe", 48.86, 2.35, 16276, "OVH SAS"),
    ("London", "England", "GB", "United Kingdom", "Europe", 51.51, -0.13, 20473, "The Constant Company"),
    ("Mumbai", "Maharashtra", "IN", "India", "Asia", 19.08, 72.88, 9829, "BSNL"),
    ("Bengaluru", "Karnataka", "IN", "India", "Asia", 12.97, 77.59, 14061, "DigitalOcean, LLC"),
    ("Singapore", "Singapore", "SG", "Singapore", "Asia", 1.35, 103.82, 16509, "Amazon.com, Inc."),
    ("Hong Kong", "Hong Kong", "HK", "Hong Kong", "Asia", 22.32, 114.17, 9304, "HGC Global Communications"),
    ("Seoul", "Seoul", "KR", "South Korea", "Asia", 37.57, 126.98, 4766, "Korea Telecom"),
    ("Tokyo", "Tokyo", "JP", "Japan", "Asia", 35.68, 139.69, 2516, "KDDI Corporation"),
    ("Hanoi", "Hanoi", "VN", "Vietnam", "Asia", 21.03, 105.85, 45899, "VNPT Corp"),
    ("Jakarta", "Jakarta", "ID", "Indonesia", "Asia", -6.21, 106.85, 7713, "Telkom Indonesia"),
    ("Sao Paulo", "Sao Paulo", "BR", "Brazil", "South America", -23.55, -46.63, 28573, "Claro NXT"),
    ("Buenos Aires", "Buenos Aires", "AR", "Argentina", "South America", -34.60, -58.38, 7303, "Telecom Argentina"),
    ("Tehran", "Tehran", "IR", "Iran", "Asia", 35.69, 51.39, 58224, "Iran Telecommunication"),
    ("Istanbul", "Istanbul", "TR", "Turkey", "Asia", 41.01, 28.98, 9121, "Turk Telekom"),
    ("Kyiv", "Kyiv City", "UA", "Ukraine", "Europe", 50.45, 30.52, 15895, "Kyivstar"),
    ("Bucharest", "Bucharest", "RO", "Romania", "Europe", 44.43, 26.10, 8708, "RCS & RDS"),
    ("Lagos", "Lagos", "NG", "Nigeria", "Africa", 6.52, 3.38, 37148, "Globacom"),
    ("Johannesburg", "Gauteng", "ZA", "South Africa", "Africa", -26.20, 28.05, 3741, "Internet Solutions"),
    ("Cairo", "Cairo", "EG", "Egypt", "Africa", 30.04, 31.24, 8452, "Telecom Egypt"),
    ("Toronto", "Ontario", "CA", "Canada", "North America", 43.65, -79.38, 16276, "OVH SAS"),
    ("Mexico City", "Mexico City", "MX", "Mexico", "North America", 19.43, -99.13, 8151, "Uninet"),
    ("Sydney", "New South Wales", "AU", "Australia", "Oceania", -33.87, 151.21, 16509, "Amazon.com, Inc."),
    ("Auckland", "Auckland", "NZ", "New Zealand", "Oceania", -36.85, 174.76, 9790, "One NZ"),
    ("Taipei", "Taipei", "TW", "Taiwan", "Asia", 25.03, 121.57, 3462, "Chunghwa Telecom"),
    ("Bangkok", "Bangkok", "TH", "Thailand", "Asia", 13.76, 100.50, 23969, "TOT Public Company"),
    ("Warsaw", "Mazovia", "PL", "Poland", "Europe", 52.23, 21.01, 5617, "Orange Polska"),
    ("Stockholm", "Stockholm", "SE", "Sweden", "Europe", 59.33, 18.07, 1257, "Tele2"),
    ("Karachi", "Sindh", "PK", "Pakistan", "Asia", 24.86, 67.01, 17557, "PTCL"),
]
# Rough weights: most noise comes from a handful of hosting-heavy countries
WEIGHTS = [9, 6, 5, 7, 4, 8, 5, 4, 4, 6, 5, 3, 4, 3, 4, 2, 4, 4, 3, 2, 4, 2, 4, 1, 2, 2, 2, 2, 1, 1, 1, 2, 1, 1, 1, 2, 1,
           1, 1, 1]

JAILS = {
    # jail: (weight, failures needed, bantime seconds, npm host, request (method, path, status))
    "sshd": (10, 5, 3600, None, None),
    "npm-jellyfin": (7, 5, 3600, "jellyfin.example.com", ("POST", "/Users/AuthenticateByName", 401)),
    "npm-homeassistant": (6, 5, 3600, "ha.example.com", ("POST", "/auth/login_flow/8f2c1e", 400)),
    "npm-navidrome": (4, 5, 3600, "music.example.com", ("POST", "/auth/login", 401)),
    "npm-docker": (8, 6, 1800, "ha.example.com", ("GET", None, 404)),
    "nginx-botsearch": (5, 3, 7200, "jellyfin.example.com", ("GET", None, 404)),
    "tradetally": (2, 5, 3600, "trade.example.com", ("POST", "/api/auth/login", 401)),
    "adguard": (2, 5, 3600, "dns.example.com", ("POST", "/control/login", 403)),
    "crowdsec": (6, 1, 14400, "trade.example.com", ("GET", None, 403)),
}
# scenario: (weight, leads to a ban)
SCENARIOS = {
    "crowdsecurity/http-probing": (9, True), "crowdsecurity/http-sensitive-files": (6, True),
    "crowdsecurity/http-admin-interface-probing": (3, True), "crowdsecurity/http-bad-user-agent": (3, True),
    "crowdsecurity/http-cve-2021-41773": (2, True), "crowdsecurity/http-crawl-non_statics": (4, False),
    "LePresidente/http-generic-401-bf": (2, False),
}
LIST_REASONS = {"http:scan": 48, "http:bruteforce": 22, "ssh:bruteforce": 16, "http:exploit": 9, "http:crawl": 5}
PROBE_PATHS = ["/wp-login.php", "/.env", "/.git/config", "/xmlrpc.php", "/phpmyadmin/index.php", "/admin/config.php",
               "/cgi-bin/luci", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/env",
               "/boaform/admin/formLogin", "/server-status", "/owa/auth/logon.aspx", "/.aws/credentials",
               "/HNAP1/", "/api/v1/pods", "/solr/admin/info/system", "/remote/fgt_lang"]
USER_AGENTS = ["python-requests/2.31.0", "Mozilla/5.0 zgrab/0.x", "curl/8.4.0", "Go-http-client/1.1",
               "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
               "masscan/1.3", "Hello, World", "Mozilla/5.0 (compatible; CensysInspect/1.1)", "Nuclei - Open-source project",
               "Jellyfin-Python/1.0", "okhttp/4.9.3"]
CF_SOURCES = [("firewallCustom", "block"), ("botFight", "managed_challenge"), ("securityLevel", "managed_challenge"),
              ("firewallManaged", "block"), ("rateLimit", "block"), ("bic", "block")]


def demo_ips() -> list[str]:
    ips = [f"203.0.113.{i}" for i in range(2, 255)] + [f"198.51.100.{i}" for i in range(2, 255)]
    ips += [f"192.0.2.{i}" for i in range(2, 255)]
    ips += [f"2001:db8:{i:x}::{(i * 7) % 255:x}" for i in range(1, 60)]
    return ips


def _place(ip: str) -> tuple:
    h = int(hashlib.sha1(ip.encode()).hexdigest(), 16)
    rnd = random.Random(h)
    city = rnd.choices(CITIES, weights=WEIGHTS)[0]
    jitter = (rnd.random() - 0.5) * 0.6, (rnd.random() - 0.5) * 0.6
    return city, jitter


class DemoGeo:
    enabled = True
    version = "demo-1"
    status = {"ok": True, "detail": "Demo city table"}

    def ensure(self, force_check: bool = False) -> None:
        return

    def lookup(self, ip: str) -> dict | None:
        if ip.startswith(("10.", "192.168.", "127.")):
            return None
        city, (dlat, dlon) = _place(ip)
        name, region, cc, country, continent, lat, lon, asn, org = city
        return {"cc": cc, "country": country, "region": region, "city": name, "continent": continent,
                "lat": round(lat + dlat, 4), "lon": round(lon + dlon, 4), "asn": asn, "as_org": org}


class DemoWorld:
    """Generates the logs and plays the part of fail2ban."""

    def __init__(self, settings: Settings, db: Database):
        self.settings = settings
        self.db = db
        self.dir = settings.data_dir / "demo"
        self.log = self.dir / "fail2ban.log"
        self.npm_dir = self.dir / "npm"
        self.rng = random.Random()
        self.ips = demo_ips()
        self.lock = threading.Lock()
        self.next_attack = 0.0
        self.next_unban_check = 0.0
        self.bans: dict[tuple[str, str], dict] = {}  # (jail, ip) -> {since, until}
        self.offenders: dict[str, int] = {}

    # ── log writing ──────────────────────────────────────────
    def _stamp(self, ts: float) -> str:
        dt = datetime.fromtimestamp(ts, self.settings.tz)
        return dt.strftime("%Y-%m-%d %H:%M:%S") + f",{int((ts % 1) * 1000):03d}"

    def _f2b(self, ts: float, level: str, msg: str) -> str:
        return f" {self._stamp(ts)} 7F3A2B1C0D00 {level:<5.5} {msg}\n"

    def _npm_line(self, ts: float, ip: str, host: str, method: str, path: str, status: int, ua: str) -> str:
        dt = datetime.fromtimestamp(ts, self.settings.tz)
        stamp = dt.strftime("%d/%b/%Y:%H:%M:%S %z")
        return (f'[{stamp}] - {status} {status} - {method} https {host} "{path}" [Client {ip}] [Length 153] '
                f'[Gzip -] [Sent-to 192.168.10.20] "{ua}" "-"\n')

    def _attack(self, start: float, jail: str, ip: str, f2b_lines: list, npm_lines: dict, cf_rows: list,
                now: float) -> float:
        """One attacker hitting one jail until banned. Returns when the ban happened."""
        _, needed, bantime, host, req = JAILS[jail]
        ua = self.rng.choice(USER_AGENTS)
        t = start
        tries = needed + self.rng.randint(0, 3)
        for _ in range(tries):
            t += self.rng.uniform(0.5, 12)
            if t > now:
                return t
            if host:
                method, path, status = req
                path = path or self.rng.choice(PROBE_PATHS)
                npm_lines.setdefault(host, []).append((t, self._npm_line(t - 0.2, ip, host, method, path, status, ua)))
            fdate = datetime.fromtimestamp(int(t), self.settings.tz).strftime("%Y-%m-%d %H:%M:%S")
            f2b_lines.append((t, self._f2b(t, "INFO", f"[{jail}] Found {ip} - {fdate}")))
        t += 0.3
        count = self.offenders.get(ip, 0) + 1
        self.offenders[ip] = count
        f2b_lines.append((t, self._f2b(t, "NOTICE", f"[{jail}] Ban {ip}")))
        duration = bantime
        if count > 1:
            duration = bantime * (2 ** min(count - 1, 6))
            end = datetime.fromtimestamp(t + duration, self.settings.tz).strftime("%Y-%m-%d %H:%M:%S")
            label = f"{duration // 3600}h" if duration >= 3600 else f"{duration // 60}m"
            f2b_lines.append((t + 0.05, self._f2b(t + 0.05, "NOTICE",
                                                  f"[{jail}] Increase Ban {ip} ({count} # {label} -> {end})")))
        if t + duration < now:
            f2b_lines.append((t + duration, self._f2b(t + duration, "NOTICE", f"[{jail}] Unban {ip}")))
        else:
            self.bans[(jail, ip)] = {"since": t, "until": t + duration}
        if self.rng.random() < 0.35 and self.settings.demo_mode:
            src, action = self.rng.choice(CF_SOURCES)
            for _ in range(self.rng.randint(1, 4)):
                ct = start - self.rng.uniform(10, 600)
                cf_rows.append((ct, ip, action, src, host or "ha.example.com", self.rng.choice(PROBE_PATHS), ua))
        return t

    def _flush(self, f2b_lines, npm_lines, cf_rows) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self.npm_dir.mkdir(parents=True, exist_ok=True)
        f2b_lines.sort(key=lambda x: x[0])
        with open(self.log, "a", encoding="utf-8") as fh:
            fh.writelines(line for _, line in f2b_lines)
        for i, (host, lines) in enumerate(sorted(npm_lines.items()), start=1):
            lines.sort(key=lambda x: x[0])
            with open(self.npm_dir / f"proxy-host-{i}_access.log", "a", encoding="utf-8") as fh:
                fh.writelines(line for _, line in lines)
        if cf_rows:
            with self.db.write() as w:
                for ct, ip, action, src, host, path, ua in cf_rows:
                    uid = hashlib.sha1(f"demo|{ct}|{ip}|{path}".encode()).hexdigest()[:32]
                    w.execute(
                        """INSERT OR IGNORE INTO cf_events (uid, ts, ip, zone, action, source, rule_id, ray, host,
                           method, path, query, ua, country) VALUES (?, ?, ?, 'demo', ?, ?, ?, ?, ?, 'GET', ?, '', ?, ?)""",
                        (uid, ct, ip, action, src, uid[:12], uid[12:28], host, path, ua, DemoGeo().lookup(ip)["cc"]))
                    w.execute(
                        """INSERT INTO ips (ip, first_seen, last_seen) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET
                           first_seen = MIN(COALESCE(ips.first_seen, excluded.first_seen), excluded.first_seen),
                           last_seen = MAX(COALESCE(ips.last_seen, excluded.last_seen), excluded.last_seen)""",
                        (ip, ct, ct))

    def _pick(self) -> tuple[str, str]:
        jail = self.rng.choices(list(JAILS), weights=[v[0] for v in JAILS.values()])[0]
        # a few addresses come back again and again
        ip = self.rng.choice(self.ips[:25]) if self.rng.random() < 0.25 else self.rng.choice(self.ips)
        return jail, ip

    def backfill(self, days: int = 30) -> None:
        if self.log.exists():
            return
        now = time.time()
        f2b_lines, npm_lines, cf_rows = [], {}, []
        t = now - days * 86400
        while t < now:
            hour = datetime.fromtimestamp(t, self.settings.tz).hour
            busy = 1.8 if hour in range(1, 7) else (1.3 if hour in range(13, 18) else 1.0)
            t += self.rng.expovariate(busy / 1100)
            jail, ip = self._pick()
            self._attack(t, jail, ip, f2b_lines, npm_lines, cf_rows, now)
            # background attempts that never reach a ban
            if self.rng.random() < 0.6:
                j2, ip2 = self._pick()
                ft = t + self.rng.uniform(0, 600)
                if ft < now:
                    fdate = datetime.fromtimestamp(int(ft), self.settings.tz).strftime("%Y-%m-%d %H:%M:%S")
                    for k in range(self.rng.randint(1, 3)):
                        f2b_lines.append((ft + k, self._f2b(ft + k, "INFO", f"[{j2}] Found {ip2} - {fdate}")))
        # legitimate visitors, so the NPM data isn't all attacks
        for _ in range(400):
            vt = now - self.rng.uniform(0, 2 * 86400)
            npm_lines.setdefault("jellyfin.example.com", []).append(
                (vt, self._npm_line(vt, "198.51.100.200", "jellyfin.example.com", "GET", "/Items/Latest", 200,
                                    "Jellyfin-Android/2.6")))
        self._flush(f2b_lines, npm_lines, cf_rows)

    def tick(self) -> None:
        now = time.time()
        with self.lock:
            if now >= self.next_attack:
                self.next_attack = now + self.rng.uniform(12, 35)
                f2b_lines, npm_lines, cf_rows = [], {}, []
                jail, ip = self._pick()
                self._attack(now - 40, jail, ip, f2b_lines, npm_lines, cf_rows, now + 60)
                self._flush(f2b_lines, npm_lines, cf_rows)
            if now >= self.next_unban_check:
                self.next_unban_check = now + 5
                lines = []
                for key, ban in list(self.bans.items()):
                    if ban["until"] <= now:
                        lines.append((ban["until"], self._f2b(ban["until"], "NOTICE", f"[{key[0]}] Unban {key[1]}")))
                        del self.bans[key]
                if lines:
                    self._flush(lines, {}, [])
        # reverse DNS names for the demo addresses
        with self.db.write() as w:
            for r in w.execute("SELECT ip FROM ips WHERE rdns_status IS NULL LIMIT 200").fetchall():
                n = int(hashlib.md5(r["ip"].encode()).hexdigest()[:4], 16)
                name = None if n % 5 == 0 else f"scan-{n % 997}.{self.rng.choice(['example.net', 'example.org', 'example.com'])}"
                w.execute("UPDATE ips SET rdns = ?, rdns_status = ?, rdns_ts = ? WHERE ip = ?",
                          (name, "ok" if name else "none", now, r["ip"]))


class DemoSocket:
    """Stands in for fail2ban's control socket in demo mode."""

    def __init__(self, world: DemoWorld):
        self.world = world
        self.status = {"ok": True, "detail": f"{len(JAILS)} jails · demo"}
        self.version = "demo"

    def exists(self) -> bool:
        return True

    def snapshot(self) -> dict:
        now = time.time()
        with self.world.lock:
            bans = [{"jail": j, "ip": ip, "since": b["since"], "until": b["until"], "permanent": False}
                    for (j, ip), b in self.world.bans.items() if b["until"] > now]
        jails = []
        for name, (_, _, bantime, _, _) in JAILS.items():
            current = sum(1 for b in bans if b["jail"] == name)
            jails.append({"name": name, "bantime": bantime, "currently_banned": current, "total_banned": None,
                          "currently_failed": 0, "total_failed": None})
        return {"time": now, "jails": jails, "bans": bans}

    def unban(self, ip: str, jail: str | None = None) -> int:
        now = time.time()
        with self.world.lock:
            keys = [k for k in self.world.bans if k[1] == ip and (jail is None or k[0] == jail)]
            lines = [(now, self.world._f2b(now, "NOTICE", f"[{j}] Unban {ip}")) for j, _ in keys]
            for k in keys:
                del self.world.bans[k]
            if lines:
                self.world._flush(lines, {}, [])
        return len(keys)

    def ban(self, ip: str, jail: str) -> int:
        now = time.time()
        with self.world.lock:
            if (jail, ip) in self.world.bans:
                return 0
            bantime = JAILS.get(jail, (0, 0, 3600))[2]
            self.world.bans[(jail, ip)] = {"since": now, "until": now + bantime}
            self.world._flush([(now, self.world._f2b(now, "NOTICE", f"[{jail}] Ban {ip}"))], {}, [])
        return 1


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DemoCrowdSec:
    """Stands in for CrowdSec's API: one alert per ban of the demo's crowdsec jail, plus some that never ban."""

    def __init__(self, world: DemoWorld, db: Database):
        self.world = world
        self.db = db
        self.cleared: dict[str, float] = {}
        self.sent: dict[tuple, dict] = {}  # fail2ban's bans that were passed on
        self.listed = [ip for ip in world.ips if ip.startswith("192.0.2.")]

    def alerts(self, **query) -> list[dict]:
        if query.get("origin") == "lists":
            return []
        if query.get("origin") == "CAPI":
            rnd = random.Random(7)
            reasons = rnd.choices(list(LIST_REASONS), weights=list(LIST_REASONS.values()), k=len(self.listed))
            return [{"decisions": [{"value": ip, "type": "ban", "origin": "CAPI", "scenario": why, "duration": "96h"}
                                   for ip, why in zip(self.listed, reasons) if ip not in self.cleared]}]
        now = time.time()
        rows = [(r["ts"], r["ip"], True) for r in self.db.query(
            "SELECT ts, ip FROM events WHERE jail = 'crowdsec' AND action = 'Ban'")]
        day = int(now // 21600)
        rows += [((day - i) * 21600 + 900, self.world.ips[(day - i) * 37 % 480], False) for i in range(1, 60)]
        return [self._alert(ts, ip, bans, now) for ts, ip, bans in rows] + list(self.sent.values())

    def add_alerts(self, alerts: list[dict]) -> None:
        self.sent.update({(a["source"]["value"], a["scenario"]): a for a in alerts})

    def _alert(self, ts: float, ip: str, bans: bool, now: float) -> dict:
        rnd = random.Random(f"{ts:.0f}|{ip}")
        names = {k: v[0] for k, v in SCENARIOS.items() if v[1] is bans}
        scenario = rnd.choices(list(names), weights=list(names.values()))[0]
        host = rnd.choice(["trade.example.com", "jellyfin.example.com", "ha.example.com"])
        ua, n = rnd.choice(USER_AGENTS), rnd.randint(4, 12)
        events = [{"timestamp": _iso(ts - 8 + i * 0.6), "meta": [{"key": k, "value": v} for k, v in {
            "http_verb": "GET", "http_path": path, "http_status": "403", "http_user_agent": ua,
            "target_fqdn": host}.items()]} for i, path in enumerate(rnd.sample(PROBE_PATHS, n))]
        left = ts + 14400 - now
        if (("crowdsec", ip) not in self.world.bans or self.cleared.get(ip, 0) > ts) and left > 0:
            left = -1
        return {"uuid": hashlib.sha1(f"{ts:.0f}|{ip}".encode()).hexdigest(), "created_at": _iso(ts), "scenario": scenario,
                "message": f"Ip {ip} performed '{scenario}' ({n} events)", "events_count": n, "events": events,
                "source": {"scope": "Ip", "value": ip},
                "decisions": [{"duration": f"{left:.0f}s", "origin": "crowdsec", "type": "ban", "value": ip}] if bans else []}

    def allowlists(self) -> list[dict]:
        return [{"name": "home", "items": [{"value": "198.51.100.200", "description": "Home connection"}]}]

    def delete_decisions(self, ip: str, scenario: str | None = None, **only) -> int:
        for key in [k for k in self.sent if k[0] == ip and scenario in (None, k[1])]:
            del self.sent[key]
        if scenario is None:
            self.cleared[ip] = time.time()
        return 1

    def metrics(self) -> str:
        n = int(time.time() // 60 % 100000)
        lines = ['cs_info{version="v1.8.3-demo"} 1', f"cs_capi_last_pull_timestamp {time.time() - 2400}",
                 f'cs_lapi_bouncer_requests_total{{bouncer="npm-blocker",method="GET",route="/v1/decisions/stream"}} {n}',
                 f'cs_node_wl_hits_ok_total{{name="home",reason="Home connection",source="proxy-host-1_access.log"}} {n // 3}']
        for i, share in enumerate((9, 5, 3, 1), start=1):
            source = f'source="/logs/proxy-host-{i}_access.log"'
            lines += [f"cs_filesource_hits_total{{{source}}} {n * share}", f"cs_parser_hits_ok_total{{{source}}} {n * share}"]
        return "\n".join(lines)


def _seed_stopped(db: Database, client: DemoCrowdSec) -> None:
    rnd, hour = random.Random(11), int(time.time() // 3600) * 3600
    if db.one("SELECT 1 FROM cs_stopped LIMIT 1"):
        return
    rows = {(hour - 3600 * rnd.randrange(720), rnd.choice(client.listed[:60])): rnd.randint(1, 14) for _ in range(500)}
    with db.write() as w:
        w.executemany("INSERT INTO cs_stopped (ts, ip, n) VALUES (?, ?, ?)", [(ts, ip, n) for (ts, ip), n in rows.items()])
        w.executemany("INSERT INTO ips (ip, first_seen, last_seen) VALUES (?, ?, ?) ON CONFLICT(ip) DO NOTHING",
                      [(ip, ts, ts) for ts, ip in rows])


def make_demo_collector(settings: Settings, db: Database) -> Collector:
    world = DemoWorld(settings, db)
    world.backfill()
    collector = Collector(settings, db, geoip=DemoGeo())
    collector.socket = DemoSocket(world)
    if not world.bans:
        # restarted on existing demo data: carry on with the bans still in force in its history
        now = time.time()
        for b in collector.active_from_log():
            until = b["until"] or b["since"] + JAILS.get(b["jail"], (0, 0, 3600))[2]
            if until > now:
                world.bans[(b["jail"], b["ip"])] = {"since": b["since"], "until": until}
    collector.on_cycle = world.tick
    collector.is_public = lambda ip: not ip.startswith(("10.", "192.168.", "127."))
    collector.npm.ignore_private = False  # documentation addresses count as "public" here
    collector.cloudflare.enabled = True
    collector.cloudflare.poll = lambda: (0, set())
    collector.cloudflare.status = {"ok": True, "detail": "Demo events"}
    collector.rdns.status = {"ok": True, "detail": "Demo names"}
    # Blocking at Cloudflare against an in-memory stand-in (web jails only, like a typical setup).
    # The stand-in starts empty, so forget blocks from an earlier run.
    with db.write() as w:
        w.execute("DELETE FROM cf_blocks")
        w.execute("DELETE FROM cf_manual")
    api, zones = MemoryAccessRules(), [("zones", "demo-zone-1"), ("zones", "demo-zone-2")]
    api.create(zones[0], "198.51.100.200", "whitelist", "Home connection")
    api.create(zones[0], "198.51.100.77", "block", "Fail2Ban npm-jellyfin")
    for rule in api.rules.values():
        rule["created_on"] = _iso(time.time() - 9 * 86400)
    edge = EdgeBlocker(db, api, zones, "auto",
                       settings.cf_block_mode, [j for j in JAILS if j != "sshd"], active_fn=collector.active_by_ip,
                       is_public=collector.is_public, notify=collector.notify)
    edge.ready_fn = collector.ready.is_set
    collector.edge = edge
    collector.cf_rules = CloudflareRules(api, zones, active_fn=collector.active_by_ip, bans_known=lambda: True,
                                         notify=collector.notify)
    client = DemoCrowdSec(world, db)
    with db.write() as w:
        w.execute("DELETE FROM cs_sent")  # the stand-in starts empty
    collector.crowdsec = CrowdSec(db, client, 10, settings.retention_days, notify=collector.notify,
                                  bans=collector.current_bans, skip=lambda ip: collector.edge.ineligible(ip))
    _seed_stopped(db, client)
    return collector
