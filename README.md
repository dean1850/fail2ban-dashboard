# fail2ban-dashboard

A small self-hosted web dashboard for [fail2ban](https://github.com/fail2ban/fail2ban). It reads fail2ban's log file and shows ban totals, the IPs that are banned right now, repeat offenders and the full ban history, and it refreshes itself every 15 seconds.

There's no database or agent, and it never touches the fail2ban socket: the log folder is mounted into the container read-only.

![fail2ban-dashboard showing ban totals, currently banned IPs, repeat offenders and the event log](docs/screenshot.png)

## What it shows

- **Totals:** bans, unique IPs, escalations (longer bans from `bantime.increment`) and active bans
- **Currently banned:** every IP that's blocked right now, with a status dot that turns red while anyone is banned
- **Repeat offenders:** IPs banned more than once, most bans first
- **Event log:** bans, unbans, escalations and bans restored after a restart, newest first, with Bans and Unbans filters

It covers every jail in the log, IPv4 and IPv6 alike, and works on a phone.

## Requirements

- Docker with the Compose plugin
- fail2ban writing its log to a file, with `loglevel` at `NOTICE` or more detailed (the default, `INFO`, is fine). The [LinuxServer.io fail2ban image](https://docs.linuxserver.io/images/docker-fail2ban/) logs to a file out of the box, and so does fail2ban installed from Debian or Ubuntu packages (`/var/log/fail2ban.log`).

## Quick start

Clone the repository, then from its folder:

```bash
cp .env.example .env
nano .env                      # set FAIL2BAN_LOG_DIR
docker compose up -d --build
```

Then open `http://<server-ip>:8070`.

## Configuration

Settings go in `.env`, which git ignores.

| Variable | Required | Default | What it does |
| --- | --- | --- | --- |
| `FAIL2BAN_LOG_DIR` | Yes | – | Host folder that contains `fail2ban.log`; mounted read-only at `/logs` |
| `TZ` | No | `UTC` | Container time zone. The dashboard shows times exactly as fail2ban logged them. |

Where to point `FAIL2BAN_LOG_DIR`:

| fail2ban setup | Value |
| --- | --- |
| LinuxServer.io image | `<fail2ban config folder>/log/fail2ban`, for example `/home/you/fail2ban/config/log/fail2ban` |
| Installed on the host | `/var/log` (the container gets read-only access to that whole folder) |

To use a different port, change the left-hand number in `"8070:8070"` in `docker-compose.yml`.

## How it works

`app/main.py` is a small [FastAPI](https://fastapi.tiangolo.com/) app. Each request to `/api/events` reads `fail2ban.log`, picks out the `NOTICE` lines for `Ban`, `Unban`, `Increase Ban`, `Restore Ban` and `Repeal Ban`, and returns them with the totals as JSON. `app/static/index.html` is a single page with no build step that polls that endpoint every 15 seconds.

An IP counts as banned when the last line about it, in any jail, is a ban. When fail2ban stops it lifts its bans, and when it starts again it re-applies the ones that haven't expired (`Restore Ban`), so active bans stay correct across restarts.

`GET /api/events` returns:

```json
{
  "events": [
    {
      "time": "2026-12-17 13:05:10",
      "jail": "sshd",
      "action": "Increase Ban",
      "ip": "203.0.113.24",
      "count": 3,
      "duration": "4h -> 2026-12-17 17:05:10"
    }
  ],
  "stats": {
    "total_bans": 8,
    "unique_ips": 5,
    "escalations": 3,
    "currently_banned": ["203.0.113.24", "198.51.100.77", "192.0.2.211"],
    "repeat_offenders": [["203.0.113.24", 3], ["198.51.100.77", 2]]
  }
}
```

## Good to know

- **There's no login.** Keep the dashboard on your LAN or a VPN, or put it behind a reverse proxy with an access list or authentication. It lists IP addresses, so don't expose it to the internet as it is.
- **Only the current `fail2ban.log` is read.** When logrotate rotates the file, the history starts again from the new one.
- **Log verbosity:** fail2ban's default log format and the verbose `-vv` format (LinuxServer.io's `VERBOSITY=-vv`) both work. From `-vvv` up, fail2ban leaves the date off each line, so the dashboard can't read it.

## Project layout

```
.
├── app/
│   ├── main.py            # FastAPI backend: reads the log, serves /api/events and the page
│   └── static/
│       └── index.html     # the dashboard: HTML, CSS and JavaScript in one file
├── docs/
│   └── screenshot.png
├── .env.example           # copy to .env and set FAIL2BAN_LOG_DIR
├── docker-compose.yml
├── Dockerfile
└── requirements.txt
```
