"""IP geolocation from local MaxMind-format databases.

By default the free DB-IP "Lite" City and ASN databases (CC BY 4.0, https://db-ip.com) are
downloaded into DATA_DIR/geoip and refreshed monthly, so lookups never leave the server.
GEOIP_CITY_FILE / GEOIP_ASN_FILE can point at other .mmdb files instead (e.g. MaxMind GeoLite2).
"""

from __future__ import annotations

import gzip
import ipaddress
import logging
import shutil
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("f2bd.geoip")

try:
    import maxminddb
except ImportError:  # pragma: no cover - listed in requirements
    maxminddb = None

DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
USER_AGENT = "fail2ban-dashboard (+https://github.com/dean1850/fail2ban-dashboard)"


def is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def _months_to_try(now: datetime | None = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    this = now.strftime("%Y-%m")
    year, month = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
    return [this, f"{year:04d}-{month:02d}"]


class GeoIP:
    def __init__(self, data_dir: Path, enabled: bool = True, city_file: str = "", asn_file: str = "",
                 update_days: int = 30):
        self.dir = Path(data_dir) / "geoip"
        self.enabled = enabled and maxminddb is not None
        self.city_file = Path(city_file) if city_file else None
        self.asn_file = Path(asn_file) if asn_file else None
        self.update_days = update_days
        self._lock = threading.Lock()
        self._city = None
        self._asn = None
        self.version = None  # changes whenever a different database is opened
        self.status = {"ok": False, "detail": "Not loaded yet" if self.enabled else "Disabled"}
        self._last_check = 0.0

    # ── database files ───────────────────────────────────────
    def _managed_path(self, kind: str) -> Path:
        return self.dir / f"dbip-{kind}-lite.mmdb"

    def _download(self, kind: str) -> bool:
        self.dir.mkdir(parents=True, exist_ok=True)
        target = self._managed_path(kind)
        for month in _months_to_try():
            url = DBIP_URL.format(kind=kind, month=month)
            tmp_gz = target.with_suffix(".mmdb.gz.part")
            tmp = target.with_suffix(".mmdb.part")
            try:
                log.info("Downloading %s", url)
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=120) as resp, open(tmp_gz, "wb") as out:
                    shutil.copyfileobj(resp, out, 1024 * 1024)
                with gzip.open(tmp_gz, "rb") as src, open(tmp, "wb") as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)
                maxminddb.open_database(str(tmp)).close()  # validate before swapping in
                tmp.replace(target)
                (self.dir / f"{kind}.month").write_text(month)
                log.info("GeoIP %s database updated to %s", kind, month)
                return True
            except urllib.error.HTTPError as exc:
                log.info("DB-IP %s %s not available (%s)", kind, month, exc.code)
            except Exception as exc:  # network, gzip or format errors
                log.warning("GeoIP download of %s failed: %s", url, exc)
            finally:
                for leftover in (tmp_gz, tmp):
                    leftover.unlink(missing_ok=True)
        return False

    def _needs_update(self, path: Path) -> bool:
        if not path.exists():
            return True
        age_days = (time.time() - path.stat().st_mtime) / 86400
        return age_days > self.update_days

    def ensure(self, force_check: bool = False) -> None:
        """Download/refresh databases if needed and (re)open them. Safe to call often."""
        if not self.enabled:
            return
        if not force_check and time.time() - self._last_check < 6 * 3600 and self._city is not None:
            return
        self._last_check = time.time()
        city_path = self.city_file or self._managed_path("city")
        asn_path = self.asn_file or self._managed_path("asn")
        if self.city_file is None and self._needs_update(city_path):
            self._download("city")
        if self.asn_file is None and self._needs_update(asn_path):
            self._download("asn")
        self._open(city_path, asn_path)

    def _open(self, city_path: Path, asn_path: Path) -> None:
        city = asn = None
        try:
            if city_path.exists():
                city = maxminddb.open_database(str(city_path))
        except Exception as exc:
            log.warning("Cannot open %s: %s", city_path, exc)
        try:
            if asn_path.exists():
                asn = maxminddb.open_database(str(asn_path))
        except Exception as exc:
            log.warning("Cannot open %s: %s", asn_path, exc)

        version = None
        if city is not None:
            meta = city.metadata()
            version = f"{meta.database_type}:{meta.build_epoch}"
        with self._lock:
            old = (self._city, self._asn)
            self._city, self._asn = city, asn
            self.version = version
        for reader in old:
            if reader is not None and reader not in (city, asn):
                try:
                    reader.close()
                except Exception:
                    pass

        if city is None:
            self.status = {"ok": False, "detail": "No GeoIP database yet (download failed or pending)"}
        else:
            name = city.metadata().database_type
            month_file = self.dir / "city.month"
            label = "DB-IP City Lite " + month_file.read_text().strip() if (
                self.city_file is None and month_file.exists()) else name
            if asn is None:
                label += " · no ASN data"
            self.status = {"ok": True, "detail": label}

    # ── lookups ──────────────────────────────────────────────
    def lookup(self, ip: str) -> dict | None:
        """Location and network owner for a public IP, or None."""
        if not self.enabled or not is_public(ip):
            return None
        with self._lock:
            city, asn = self._city, self._asn
        if city is None and asn is None:
            return None
        out: dict = {}
        try:
            rec = city.get(ip) if city is not None else None
        except (ValueError, Exception):
            rec = None
        if rec:
            country = rec.get("country") or rec.get("registered_country") or {}
            subdivisions = rec.get("subdivisions") or []
            location = rec.get("location") or {}
            out.update(
                cc=country.get("iso_code"),
                country=_name(country),
                region=_name(subdivisions[0]) if subdivisions else None,
                city=_name(rec.get("city")),
                continent=_name(rec.get("continent")),
                lat=location.get("latitude"),
                lon=location.get("longitude"),
            )
        try:
            arec = asn.get(ip) if asn is not None else None
        except (ValueError, Exception):
            arec = None
        if arec:
            out.update(asn=arec.get("autonomous_system_number"), as_org=arec.get("autonomous_system_organization"))
        return out or None


def _name(node) -> str | None:
    if not node:
        return None
    names = node.get("names") or {}
    return names.get("en") or next(iter(names.values()), None)
