"""A comment for AbuseIPDB's report form, ready to paste.

Reports there are public, so nothing about this server goes in: site names, private and IGNORE_IPS
addresses are masked, and query strings and long identifiers in paths (which can hold API keys or
session tokens) are left out.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import datetime, timezone

from .classify import BOTS, BRUTE, EXPLOIT, FLOOD, SCAN

LIMIT = 1000  # AbuseIPDB takes 1024 characters
MASK = "[my-server]"
CATEGORIES = {5: "FTP Brute-Force", 15: "Hacking", 18: "Brute-Force", 19: "Bad Web Bot",
              21: "Web App Attack", 22: "SSH"}
_BY_TYPE = {BRUTE: [18], SCAN: [19, 21], BOTS: [19], EXPLOIT: [15, 21], FLOOD: [19]}
_ADDRESS = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9a-fA-F:]*:[0-9a-fA-F:]*:)[0-9a-fA-F:]{3,39})(?![\w:])")
_EDGE = {"block": "blocked", "managed_challenge": "challenged", "js_challenge": "challenged", "challenge": "challenged"}
_LONG_ID = re.compile(r"[A-Za-z0-9_\-+=%]{24,}")


def own_names(hosts) -> list[str]:
    """Every site name to mask, each with its parent domain, longest first."""
    names = set()
    for host in hosts:
        host = str(host or "").lower().strip(".")
        if not host or host == "localhost":
            continue
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        names.add(host)
        labels = host.split(".")
        if not labels[-1].isdigit():
            names.update(".".join(labels[i:]) for i in range(1, len(labels) - 1))
    return sorted(names, key=len, reverse=True)


def mask(text: str, names: list[str], attacker: str, ignore_networks=()) -> str:
    for name in names:
        if name != attacker:
            text = re.sub(re.escape(name), MASK, text, flags=re.I)

    def address(m):
        try:
            addr = ipaddress.ip_address(m[0])
        except ValueError:
            return m[0]
        if str(addr) == attacker:
            return m[0]
        ours = not addr.is_global or any(addr.version == n.version and addr in n for n in ignore_networks)
        return MASK if ours else m[0]
    return _ADDRESS.sub(address, text)


def clean_path(path: str) -> str:
    path = re.split(r"[?#;]", path or "/", maxsplit=1)[0]
    path = "".join(c if c.isprintable() else "?" for c in path)
    return "/".join("…" if _LONG_ID.fullmatch(seg) else seg for seg in path.split("/"))[:90]


def _utc(ts: float, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime(fmt)


def build(ip: str, attack_types: list[str], services: list[str], scenarios: list[str], requests: list[dict],
          times: list[float], bans: int, failures: int, names: list[str], ignore_networks=()) -> dict:
    """{"text": ..., "categories": [{"id", "name"}, ...]}"""
    ids: list[int] = []
    for t in attack_types:
        ids += _BY_TYPE.get(t, [])
    if "SSH" in services:
        ids.append(22)
    if "FTP" in services:
        ids.append(5)
    if BRUTE in attack_types and requests:
        ids.append(21)
    ids = sorted(set(ids)) or ([21] if requests else [15])

    lines = [f"{' + '.join(attack_types) or 'Unwanted traffic'} from {ip}"]
    if times:
        first, last = min(times), max(times)
        lines.append(f"{_utc(first)} UTC" if last - first < 1 else f"{_utc(first)} to {_utc(last)} UTC")
    facts = []
    if requests:
        facts.append(f"{len(requests)} web request{'s' if len(requests) != 1 else ''}")
    if failures:
        facts.append(f"{failures} fail2ban match{'es' if failures != 1 else ''}")
    if bans:
        facts.append(f"banned {bans}x")
    if facts:
        lines.append(", ".join(facts))
    if scenarios:
        lines.append("CrowdSec: " + ", ".join(scenarios[:4]))
    agents = Counter(r["ua"] for r in requests if r.get("ua") and r["ua"] != "-")

    head = [mask(line, names, ip, ignore_networks) for line in lines]
    size = sum(len(x) + 1 for x in head)
    body, seen = [], set()
    stamp_format = "%H:%M:%S" if times and _utc(min(times), "%Y%m%d") == _utc(max(times), "%Y%m%d") else "%m-%d %H:%M:%S"
    if agents:
        agent = "".join(c if c.isprintable() else "?" for c in agents.most_common(1)[0][0])[:140]
        body.append("User agent: " + mask(agent, names, ip, ignore_networks))
    for r in sorted(requests, key=lambda r: r["ts"] or 0):
        entry = f"{r.get('method') or 'GET'} {clean_path(r.get('path'))} {_EDGE.get(r.get('status'), r.get('status') or '')}".rstrip()
        if entry in seen:
            continue
        seen.add(entry)
        stamp = _utc(r["ts"], stamp_format) + " " if r["ts"] else ""
        body.append(stamp + mask(entry, names, ip, ignore_networks))
    out = list(head)
    for i, line in enumerate(body):
        more = f"(+{len(body) - i} more)"
        if size + len(line) + 1 + len(more) > LIMIT:
            out.append(more)
            break
        out.append(line)
        size += len(line) + 1
    return {"text": "\n".join(out)[:1024], "categories": [{"id": i, "name": CATEGORIES[i]} for i in ids]}
