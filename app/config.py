"""Settings, all read from environment variables (set them in .env)."""

from __future__ import annotations

import ipaddress
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

VERSION = "2.3.0"

log = logging.getLogger("f2bd")


def _str(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().strip('"').strip("'")


def _bool(name: str, default: bool) -> bool:
    value = _str(name)
    if not value:
        return default
    return value.lower() in ("1", "true", "yes", "on", "y")


def _int(name: str, default: int, minimum: int | None = None) -> int:
    value = _str(name)
    try:
        result = int(value) if value else default
    except ValueError:
        log.warning("%s=%r is not a whole number, using %s", name, value, default)
        result = default
    if minimum is not None and result < minimum:
        result = minimum
    return result


def _float_or_none(name: str) -> float | None:
    value = _str(name)
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        log.warning("%s=%r is not a number, ignoring it", name, value)
        return None


def _list(name: str) -> list[str]:
    return [item.strip() for item in _str(name).replace(";", ",").split(",") if item.strip()]


def _networks(name: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for item in _list(name):
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            log.warning("%s: %r is not an IP address or network, ignoring it", name, item)
    return nets


def _timezone() -> ZoneInfo:
    name = _str("TZ", "UTC").lstrip(":") or "UTC"
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        log.warning("Unknown time zone TZ=%r, using UTC", name)
        return ZoneInfo("UTC")


CROWDSEC_DEFAULT_URL = "http://crowdsec:8080"  # its container's name, on its own Docker network
CF_BLOCK_POLICIES = ("off", "manual", "auto")
CF_BLOCK_MODES = ("block", "managed_challenge", "js_challenge", "challenge")


def _choice(name: str, default: str, allowed: tuple[str, ...]) -> str:
    value = _str(name).lower()
    if not value:
        return default
    if value in ("true", "yes", "on", "1"):
        value = "auto" if "auto" in allowed else default
    elif value in ("false", "no", "0", "none"):
        value = "off" if "off" in allowed else default
    if value not in allowed:
        log.warning("%s=%r is not one of %s, using %s", name, value, ", ".join(allowed), default)
        return default
    return value


def parse_jail_labels(raw: str) -> dict[str, tuple[str | None, str | None]]:
    """Parse JAIL_LABELS: "jail=Service:Attack type, other-jail=Service".

    Either part may be left empty ("jail=:Web scanning" keeps the detected service).
    """
    labels: dict[str, tuple[str | None, str | None]] = {}
    for item in raw.replace(";", ",").split(","):
        if "=" not in item:
            continue
        jail, _, rest = item.partition("=")
        jail = jail.strip()
        if not jail:
            continue
        for sep in (":", "|"):
            if sep in rest:
                service, _, attack = rest.partition(sep)
                break
        else:
            service, attack = rest, ""
        labels[jail.lower()] = (service.strip() or None, attack.strip() or None)
    return labels


@dataclass(frozen=True)
class Settings:
    # fail2ban
    log_file: Path
    socket_file: Path
    # Nginx Proxy Manager
    npm_log_dir: Path
    npm_log_glob: str
    npm_initial_mb: int
    ignore_ips: list = field(default_factory=list)
    # storage
    data_dir: Path = Path("/data")
    retention_days: int = 365
    http_retention_days: int = 14
    http_noise_retention_hours: int = 48
    # time
    tz: ZoneInfo = field(default_factory=lambda: ZoneInfo("UTC"))
    # login
    username: str = "admin"
    password: str = field(default="", repr=False)
    secret_key: str = field(default="", repr=False)
    session_hours: int = 12
    trust_proxy: bool = False
    # map
    home_lat: float | None = None
    home_lon: float | None = None
    home_label: str = "HOME"
    # enrichment
    geoip_enabled: bool = True
    geoip_city_file: str = ""
    geoip_asn_file: str = ""
    geoip_update_days: int = 30
    rdns_enabled: bool = True
    # Cloudflare
    cf_api_token: str = field(default="", repr=False)
    cf_zone_ids: list = field(default_factory=list)
    cf_poll_seconds: int = 120
    cf_backfill_hours: int = 24
    # Cloudflare blocking (IP Access Rules)
    cf_block: str = "off"  # off | manual | auto
    cf_block_mode: str = "block"
    cf_block_jails: list = field(default_factory=list)
    cf_account_id: str = ""
    cf_block_sync_minutes: int = 10
    # CrowdSec
    crowdsec_url: str = ""
    crowdsec_user: str = ""
    crowdsec_password: str = field(default="", repr=False)
    crowdsec_metrics_url: str = ""
    crowdsec_poll_seconds: int = 30
    crowdsec_send_bans: bool = False
    # behaviour
    jail_labels: dict = field(default_factory=dict)
    refresh_seconds: int = 10
    ingest_interval: float = 3.0
    socket_poll_seconds: int = 10
    demo_mode: bool = False

    @property
    def auth_enabled(self) -> bool:
        return bool(self.password)

    @property
    def cloudflare_enabled(self) -> bool:
        return bool(self.cf_api_token and self.cf_zone_ids)

    @property
    def cf_block_scopes(self) -> list[tuple[str, str]]:
        """Where IP Access Rules go: one account, or each zone in CF_ZONE_IDS."""
        if self.cf_account_id:
            return [("accounts", self.cf_account_id)]
        return [("zones", z) for z in self.cf_zone_ids]

    @property
    def cf_block_enabled(self) -> bool:
        return self.cf_block in ("manual", "auto") and bool(self.cf_api_token) and bool(self.cf_block_scopes)

    @property
    def crowdsec_enabled(self) -> bool:
        return bool(self.crowdsec_url and self.crowdsec_user and self.crowdsec_password)

    @property
    def home(self) -> dict | None:
        if self.home_lat is None or self.home_lon is None:
            return None
        if not (-90 <= self.home_lat <= 90 and -180 <= self.home_lon <= 180):
            return None
        return {"lat": self.home_lat, "lon": self.home_lon, "label": self.home_label}


def _metrics_url(api_url: str) -> str:
    """CrowdSec serves its metrics on port 6060 of the same host unless told otherwise."""
    value = _str("CROWDSEC_METRICS_URL")
    if value or not api_url:
        return "" if value.lower() == "off" else value
    host = urlsplit(api_url).hostname or ""
    return f"http://{f'[{host}]' if ':' in host else host}:6060/metrics" if host else ""


def _url(name: str) -> str:
    value = _str(name).rstrip("/")
    return value if not value or "://" in value else f"http://{value}"


def load_settings() -> Settings:
    data_dir = Path(_str("DATA_DIR", "/data"))
    crowdsec_password = os.environ.get("CROWDSEC_PASSWORD", "").strip()
    crowdsec_url = _url("CROWDSEC_URL") or (CROWDSEC_DEFAULT_URL if crowdsec_password else "")
    demo = _bool("DEMO_MODE", False)
    log_file = Path(_str("F2B_LOG_FILE", "/logs/fail2ban.log"))
    npm_dir = Path(_str("NPM_LOG_PATH", "/npm-logs"))
    if demo:
        log_file = data_dir / "demo" / "fail2ban.log"
        npm_dir = data_dir / "demo" / "npm"
    return Settings(
        log_file=log_file,
        socket_file=Path(_str("F2B_SOCKET_FILE", "/var/run/fail2ban/fail2ban.sock")),
        npm_log_dir=npm_dir,
        npm_log_glob=_str("NPM_LOG_GLOB", "*access.log"),
        npm_initial_mb=_int("NPM_INITIAL_MB", 25, minimum=1),
        ignore_ips=_networks("IGNORE_IPS"),
        data_dir=data_dir,
        retention_days=_int("RETENTION_DAYS", 365, minimum=1),
        http_retention_days=_int("HTTP_RETENTION_DAYS", 14, minimum=1),
        http_noise_retention_hours=_int("HTTP_NOISE_RETENTION_HOURS", 48, minimum=1),
        tz=_timezone(),
        username=_str("DASHBOARD_USER", "admin") or "admin",
        password=os.environ.get("DASHBOARD_PASSWORD", "").strip(),
        secret_key=_str("SECRET_KEY"),
        session_hours=_int("SESSION_HOURS", 12, minimum=1),
        trust_proxy=_bool("TRUST_PROXY", False),
        home_lat=_float_or_none("HOME_LAT"),
        home_lon=_float_or_none("HOME_LON"),
        home_label=(_str("HOME_LABEL", "HOME") or "HOME")[:24],
        geoip_enabled=_bool("GEOIP_ENABLED", True),
        geoip_city_file=_str("GEOIP_CITY_FILE"),
        geoip_asn_file=_str("GEOIP_ASN_FILE"),
        geoip_update_days=_int("GEOIP_UPDATE_DAYS", 30, minimum=1),
        rdns_enabled=_bool("RDNS_ENABLED", True),
        cf_api_token=_str("CF_API_TOKEN"),
        cf_zone_ids=_list("CF_ZONE_IDS"),
        cf_poll_seconds=_int("CF_POLL_SECONDS", 120, minimum=30),
        cf_backfill_hours=_int("CF_BACKFILL_HOURS", 24, minimum=1),
        cf_block=_choice("CF_BLOCK", "off", CF_BLOCK_POLICIES),
        cf_block_mode=_choice("CF_BLOCK_MODE", "block", CF_BLOCK_MODES),
        cf_block_jails=[j.lower() for j in _list("CF_BLOCK_JAILS")],
        cf_account_id=_str("CF_ACCOUNT_ID"),
        cf_block_sync_minutes=_int("CF_BLOCK_SYNC_MINUTES", 10, minimum=2),
        crowdsec_url=crowdsec_url,
        crowdsec_user=_str("CROWDSEC_USER", "crowdsec-web-ui") or "crowdsec-web-ui",
        crowdsec_password=crowdsec_password,
        crowdsec_metrics_url=_metrics_url(crowdsec_url),
        crowdsec_poll_seconds=_int("CROWDSEC_POLL_SECONDS", 30, minimum=5),
        crowdsec_send_bans=_bool("CROWDSEC_SEND_BANS", False),
        jail_labels=parse_jail_labels(_str("JAIL_LABELS")),
        refresh_seconds=_int("REFRESH_SECONDS", 10, minimum=2),
        ingest_interval=max(1.0, float(_int("INGEST_SECONDS", 3, minimum=1))),
        socket_poll_seconds=_int("SOCKET_POLL_SECONDS", 10, minimum=2),
        demo_mode=demo,
    )
