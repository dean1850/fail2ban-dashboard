"""Works out the targeted service and the kind of attack from a jail's name.

fail2ban only tells us which jail matched, so the jail name is the best signal there is.
Common homelab services and the stock fail2ban jails are recognised; anything else keeps its
jail name as the service. JAIL_LABELS in .env overrides any of it.
"""

from __future__ import annotations

import re
from functools import lru_cache

BRUTE = "Brute force"
SCAN = "Web scanning"
BOTS = "Bad bots"
EXPLOIT = "Exploit attempt"
FLOOD = "Flood / DoS"
REPEAT = "Repeat offender"
OTHER = "Other"

ATTACK_TYPES = (BRUTE, SCAN, BOTS, EXPLOIT, FLOOD, REPEAT, OTHER)

# (pattern on the lower-cased jail name, service, attack type). First match wins, so the
# specific applications come before the generic web-server rules: "npm-jellyfin" is Jellyfin.
_RULES: list[tuple[str, str | None, str]] = [
    (r"recidive", "Repeat offenders", REPEAT),
    (r"crowdsec", "CrowdSec", OTHER),  # the attack type comes from the scenario (see scenario_attack_type)
    (r"home-?assistant|\bhass\b|hass-", "Home Assistant", BRUTE),
    (r"jellyfin", "Jellyfin", BRUTE),
    (r"\bemby", "Emby", BRUTE),
    (r"\bplex", "Plex", BRUTE),
    (r"navidrome", "Navidrome", BRUTE),
    (r"audiobookshelf", "Audiobookshelf", BRUTE),
    (r"trade-?tally", "TradeTally", BRUTE),
    (r"adguard", "AdGuard Home", BRUTE),
    (r"pi-?hole", "Pi-hole", BRUTE),
    (r"vaultwarden|bitwarden", "Vaultwarden", BRUTE),
    (r"nextcloud|owncloud", "Nextcloud", BRUTE),
    (r"immich", "Immich", BRUTE),
    (r"portainer", "Portainer", BRUTE),
    (r"grafana", "Grafana", BRUTE),
    (r"proxmox|\bpve\b", "Proxmox", BRUTE),
    (r"authelia", "Authelia", BRUTE),
    (r"authentik", "Authentik", BRUTE),
    (r"gitea|forgejo|gitlab", "Git server", BRUTE),
    (r"sonarr|radarr|lidarr|readarr|prowlarr|bazarr|\barr\b", "*arr apps", BRUTE),
    (r"overseerr|jellyseerr|ombi", "Requests app", BRUTE),
    (r"unifi", "UniFi", BRUTE),
    (r"synology|\bdsm\b", "Synology DSM", BRUTE),
    (r"wordpress|\bwp[-_]", "WordPress", BRUTE),
    (r"guacamole", "Guacamole", BRUTE),
    (r"openvpn|wireguard|\bvpn", "VPN", BRUTE),
    (r"sshd?\b|ssh-|dropbear|openssh", "SSH", BRUTE),
    (r"postfix|dovecot|sasl|exim|courier|sendmail|\bmail|smtp|imap", "Mail", BRUTE),
    (r"ftp", "FTP", BRUTE),
    (r"mysql|mariadb|postgres|mongo|mssql|redis", "Database", BRUTE),
    (r"asterisk|freeswitch|\bsip", "VoIP", BRUTE),
    (r"\brdp\b|xrdp|vnc", "Remote desktop", BRUTE),
    # generic web rules
    (r"badbot|bad-bot|botsearch|bot-search|crawler|\bbots?\b|scrapers?", None, BOTS),
    (r"limit-?req|req-?limit|ddos|flood|rate-?limit", None, FLOOD),
    (r"shellshock|sqli|xss|exploit|overflow|php-url-fopen|noscript|bad-?request|log4j|traversal", None, EXPLOIT),
    (r"4xx|40[134]|scan|probe|nohome|noproxy|forbidden|denied|deny", None, SCAN),
    (r"http-?auth|basic-?auth|auth", None, BRUTE),
    (r"\bnpm\b|npm-|nginx-?proxy|proxy-?manager", "Nginx Proxy Manager", SCAN),
]
_COMPILED = [(re.compile(p), s, a) for p, s, a in _RULES]

_WEB_SERVICE = [
    (re.compile(r"\bnpm\b|npm-|nginx-?proxy|proxy-?manager"), "Nginx Proxy Manager"),
    (re.compile(r"nginx"), "Nginx"),
    (re.compile(r"apache|httpd"), "Apache"),
    (re.compile(r"caddy"), "Caddy"),
    (re.compile(r"traefik"), "Traefik"),
    (re.compile(r"haproxy"), "HAProxy"),
    (re.compile(r"cloudflare|\bcf\b"), "Cloudflare"),
]


class Classifier:
    def __init__(self, overrides: dict[str, tuple[str | None, str | None]] | None = None):
        self.overrides = overrides or {}
        self._cache: dict[str, tuple[str, str]] = {}

    def __call__(self, jail: str) -> tuple[str, str]:
        hit = self._cache.get(jail)
        if hit is None:
            hit = self._classify(jail)
            self._cache[jail] = hit
        return hit

    def service(self, jail: str) -> str:
        return self(jail)[0]

    def attack_type(self, jail: str) -> str:
        return self(jail)[1]

    def _classify(self, jail: str) -> tuple[str, str]:
        service, attack = _detect(jail.lower())
        override = self.overrides.get(jail.lower())
        if override:
            service = override[0] or service
            attack = override[1] or attack
        return service, attack

    def jails_matching(self, jails, services=None, attack_types=None) -> set[str]:
        """The subset of `jails` whose service/attack type is in the given sets."""
        out = set()
        for jail in jails:
            svc, atk = self(jail)
            if services and svc not in services:
                continue
            if attack_types and atk not in attack_types:
                continue
            out.add(jail)
        return out


@lru_cache(maxsize=1024)
def _detect(name: str) -> tuple[str, str]:
    for pattern, service, attack in _COMPILED:
        if pattern.search(name):
            if service is None:
                service = _web_service(name)
            return service, attack
    if re.search(r"nginx|apache|httpd|caddy|traefik|haproxy|lighttpd|http|web", name):
        return _web_service(name), SCAN
    return name, OTHER


def _web_service(name: str) -> str:
    for pattern, label in _WEB_SERVICE:
        if pattern.search(name):
            return label
    return "Web"


# CrowdSec scenario name → attack type. First match wins.
_SCENARIOS = [
    (re.compile(r"(?:^|[-_/])(?:bf|bruteforce|brute)\b|[-_]bf[-_]|brute-?force|user-?enum|credential"), BRUTE),
    (re.compile(r"ddos|\bdos\b|flood"), FLOOD),
    (re.compile(r"cve|exploit|sqli|xss|rce|log4|backdoor|traversal|vpatch|appsec|injection|webshell|grafana-|fortinet|f5-"), EXPLOIT),
    (re.compile(r"crawl|user-agent|\bbots?\b|scraper"), BOTS),
    (re.compile(r"prob|scan|sensitive|admin-interface|open-proxy|wordpress|http|nginx"), SCAN),
]


def scenario_attack_type(scenario: str | None) -> str:
    name = (scenario or "").lower()
    return next((attack for pattern, attack in _SCENARIOS if pattern.search(name)), OTHER)


def is_crowdsec_jail(jail: str | None) -> bool:
    return "crowdsec" in (jail or "").lower()


EDGE = "Edge block"

# Cloudflare firewall event `source` → attack type
_CF_SOURCES = {
    "botfight": BOTS, "botmanagement": BOTS, "bic": BOTS, "uablock": BOTS, "hot": BOTS,
    "ratelimit": FLOOD, "l7ddos": FLOOD, "dos": FLOOD, "apishield": FLOOD,
    "waf": EXPLOIT, "firewallmanaged": EXPLOIT, "validation": EXPLOIT,
}


def cf_attack_type(source: str | None) -> str:
    return _CF_SOURCES.get((source or "").lower(), EDGE)
