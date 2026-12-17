import re
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

app = FastAPI()

LOG_PATH = Path("/logs/fail2ban.log")

# fail2ban NOTICE lines for bans and unbans, in either of its log formats:
#   default: 2026-06-13 09:33:24,846 fail2ban.actions        [1]: NOTICE  [sshd] Ban 203.0.113.7
#   -vv:     2026-06-13 09:33:24,846 7461289E3B38 NOTIC [sshd] Ban 203.0.113.7
EVENT_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\d+\s+.*?\bNOTICE?\s+"
    r"\[([^\]]+)\]\s+(Ban|Unban|Increase Ban|Restore Ban|Repeal Ban)\s+(\S+)"
    r"(?:\s+\((\d+)\s+#\s+([^)]+)\))?"
)

# Actions that leave an IP banned. "Restore Ban" is a ban re-applied when
# fail2ban starts; "Repeal Ban" (logged by newer versions instead of "Unban"
# when fail2ban stops) lifts one.
BAN_ACTIONS = ("Ban", "Increase Ban", "Restore Ban")


def parse_log() -> list[dict]:
    if not LOG_PATH.exists():
        return []
    events = []
    try:
        with open(LOG_PATH, "r", errors="replace") as fh:
            for line in fh:
                m = EVENT_RE.search(line)
                if m:
                    events.append(
                        {
                            "time": m.group(1),
                            "jail": m.group(2),
                            "action": m.group(3),
                            "ip": m.group(4),
                            "count": int(m.group(5)) if m.group(5) else None,
                            "duration": m.group(6),
                        }
                    )
    except OSError:
        return []
    return events


def compute_stats(events: list[dict]) -> dict:
    bans = [e for e in events if e["action"] == "Ban"]
    escalations = [e for e in events if e["action"] == "Increase Ban"]

    # An IP is banned right now if, in any jail, the last line about it is a
    # ban rather than an Unban or Repeal Ban
    last_action: dict[tuple[str, str], str] = {}
    for e in events:
        last_action[(e["jail"], e["ip"])] = e["action"]
    currently_banned = list(
        dict.fromkeys(
            ip for (_jail, ip), action in last_action.items() if action in BAN_ACTIONS
        )
    )

    # Count bans per IP for repeat offender detection
    ip_counts: dict[str, int] = {}
    for e in bans:
        ip_counts[e["ip"]] = ip_counts.get(e["ip"], 0) + 1

    repeat_offenders = sorted(
        [[ip, count] for ip, count in ip_counts.items() if count > 1],
        key=lambda x: x[1],
        reverse=True,
    )

    return {
        "total_bans": len(bans),
        "unique_ips": len(set(e["ip"] for e in bans)) if bans else 0,
        "escalations": len(escalations),
        "currently_banned": currently_banned,
        "repeat_offenders": repeat_offenders,
    }


@app.get("/api/events")
def get_events():
    events = parse_log()
    stats = compute_stats(events)
    return {"events": events, "stats": stats}


# Static file mount MUST be last — explicit API routes above take priority
app.mount("/", StaticFiles(directory="static", html=True), name="static")
