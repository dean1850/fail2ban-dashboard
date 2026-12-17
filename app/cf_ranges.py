"""Cloudflare's published proxy ranges (https://www.cloudflare.com/ips/).

If fail2ban bans one of these, or NPM logs show them as the client, the real visitor IP is
being lost somewhere between Cloudflare and the app — and the ban blocks Cloudflare, not the
attacker. The dashboard warns about it.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

CLOUDFLARE_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
]
_NETS = [ipaddress.ip_network(n) for n in CLOUDFLARE_RANGES]


@lru_cache(maxsize=65536)
def is_cloudflare(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in _NETS)
