# fail2ban-dashboard

A live, self-hosted threat map for [fail2ban](https://github.com/fail2ban/fail2ban). Every banned IP shows up as a red dot on a world map. Click one to see where it is, who owns the network, what it tried and which jails caught it, then unban it from the card. A filterable list and an analytics page cover the history.

![World map with banned IPs as red dots, arcs to home, a live feed of bans and totals across the top](docs/map.webp)

It reads fail2ban's log and, optionally, its control socket, Nginx Proxy Manager's access logs and Cloudflare's firewall events. Everything is stored in a small SQLite database, and the page updates the moment fail2ban bans someone. One container, configured from one `.env` file.

## Features

- **Map:** a dot per attacking IP, coloured by what happened (red banned, amber failed attempts only, violet blocked at the Cloudflare edge), with a pulse on active bans and arcs to your home location. Zoom, pan and clustering, plus a live feed and the top countries.
- **Info card:** location, network (ASN and owner), reverse DNS, the jails it hit with live countdowns, its timeline, the URLs and user agents it sent through Nginx Proxy Manager, Cloudflare events, and links to AbuseIPDB, Shodan, VirusTotal and ipinfo.
- **Threats:** every IP or every event in a sortable list, filtered by country, attack type, service, jail, status and source, with search and CSV export. Filters live in the URL, so a filtered view can be bookmarked.
- **Analytics:** bans and attempts over time, new versus returning attackers, a day-and-hour heatmap, top countries, networks, services, jails, attack types, repeat offenders, probed URLs, user agents and Cloudflare actions, for any range from an hour to all time.
- **Live:** new bans arrive over Server-Sent Events within seconds, with toasts; it falls back to polling if a proxy blocks the stream.
- **Ban and unban** from the dashboard (with a login and the socket shared), in one jail or everywhere.
- **Login** with a signed session cookie, a lockout after repeated failures, and an `auth.log` fail2ban itself can watch.
- No external requests from your browser: fonts, map data and scripts are all served by the container.

| Threats | IP card | Analytics |
| --- | --- | --- |
| ![Threat list filtered by country and attack type](docs/threats.webp) | ![Info card for one IP](docs/card.webp) | ![Analytics page](docs/analytics.webp) |

## Quick start

You need Docker with the Compose plugin and fail2ban writing a log file (the [LinuxServer.io image](https://docs.linuxserver.io/images/docker-fail2ban/) and the Debian and Ubuntu packages do).

```bash
mkdir fail2ban-dashboard && cd fail2ban-dashboard
curl -fsSLO https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/.env.example -o .env
nano .env        # set FAIL2BAN_LOG_DIR and TZ at least
docker compose up -d
```

Open `http://<server-ip>:8070`. The first start downloads the free DB-IP location databases and reads fail2ban's whole log, rotated files included, so give it a minute.

Want to look first? `docker run --rm -p 8070:8070 -e DEMO_MODE=true ghcr.io/dean1850/fail2ban-dashboard` runs it with made-up attacks.

## Connecting your setup

Everything except the log is optional, and each source lights up in the header once it works.

### fail2ban's log (required)

Point `FAIL2BAN_LOG_DIR` at the folder holding `fail2ban.log`:

| fail2ban runs | `FAIL2BAN_LOG_DIR` |
| --- | --- |
| LinuxServer.io container | `<its /config folder>/log/fail2ban`, for example `/home/you/fail2ban/config/log/fail2ban` |
| On the host | `/var/log` |

Set `TZ` to the same time zone fail2ban uses: its log has local times without a zone. The default log format and the verbose `-vv` format (LinuxServer.io's `VERBOSITY=-vv`) both work. From `-vvv` up fail2ban leaves the date off its lines, so the dashboard can't read them.

From the log alone you get the full history and the current bans. Rotated logs, including `.gz`, are imported on the first start.

### fail2ban's socket: live bans and the unban button

With fail2ban's control socket the dashboard shows exact ban expiry times and live jail counters, and can ban and unban. For the LinuxServer.io container, share its socket folder with the host by adding one line to **fail2ban's** compose file and recreating it:

```yaml
    volumes:
      - /home/you/fail2ban/config:/config
      - /home/you/fail2ban/run:/var/run/fail2ban    # add this
```

```bash
docker compose up -d
```

Then set `FAIL2BAN_RUN_DIR=/home/you/fail2ban/run` in the dashboard's `.env`. For fail2ban on the host, use `FAIL2BAN_RUN_DIR=/var/run/fail2ban`.

The socket gives full control of fail2ban, and only root can use it, which is why the dashboard container runs as root. Ban and unban also need `DASHBOARD_PASSWORD` set: without a login the dashboard stays read-only.

### Nginx Proxy Manager's access logs

Set `NPM_LOG_DIR` to NPM's log folder (`<NPM data folder>/logs`, the one you mount into fail2ban at `/remotelogs/nginxpm`). The dashboard then shows the URLs, user agents and status codes behind each attack. Requests from IPs fail2ban never flags are dropped after 48 hours.

If your domains go through Cloudflare's proxy, NPM logs Cloudflare's addresses instead of the visitor's unless real-IP is set up. Then fail2ban bans Cloudflare, and the dashboard shows a warning. A common fix is to add `real_ip_header CF-Connecting-IP;` to each proxy host's **Advanced** tab (NPM already trusts Cloudflare's address ranges).

### Cloudflare firewall events

Blocks and challenges at Cloudflare's edge show up as violet dots. The Free plan works.

1. In the Cloudflare dashboard go to **My Profile › API Tokens › Create Token › Create Custom Token**.
2. Give it the permission **Zone › Analytics › Read** and, under Zone Resources, the zones you want.
3. Put the token in `CF_API_TOKEN` and the zone IDs (on each domain's Overview page) in `CF_ZONE_IDS`, comma-separated.

The dashboard fetches up to the last 24 hours on first start (as far back as your plan keeps), then polls every 2 minutes.

### Map, location and names

- **Location and network owner** come from [DB-IP](https://db-ip.com)'s free Lite databases, downloaded into the data folder and refreshed monthly. For a server without internet access, put your own `.mmdb` files in the data folder and set `GEOIP_CITY_FILE` and `GEOIP_ASN_FILE`.
- **Home arcs:** set `HOME_LAT` and `HOME_LON` to draw an arc from each attacker to you. Two decimals are plenty.
- **Reverse DNS** names are looked up in the background and cached for a week.
- **Service and attack type** are worked out from jail names (`sshd`, `npm-jellyfin`, `nginx-botsearch`, ...). Correct any with `JAIL_LABELS=jail=Service:Attack type,...`.

## Login and safety

- Set `DASHBOARD_PASSWORD` to require a login. Sessions last `SESSION_HOURS` (12 by default), or 30 days with "remember me", and end when the password changes.
- After 5 failed logins from one address in 15 minutes, that address waits. Behind a reverse proxy such as NPM, set `TRUST_PROXY=true` so failures are counted per visitor: the dashboard then takes the address from `X-Real-IP` (and from `CF-Connecting-IP` when the request came through Cloudflare).
- To have fail2ban ban addresses that guess the password, mount the dashboard's data folder into the fail2ban container (for example `- /home/you/fail2ban-dashboard/data:/remotelogs/dashboard:ro`) and add a filter and a jail:

  `filter.d/fail2ban-dashboard.local`:

  ```ini
  [Definition]
  failregex = ^\s*fail2ban-dashboard: Failed login for '[^']*' from <HOST>$
  ignoreregex =
  datepattern = ^%%Y-%%m-%%d %%H:%%M:%%S
  ```

  `jail.d/fail2ban-dashboard.local`:

  ```ini
  [fail2ban-dashboard]
  enabled  = true
  logpath  = /remotelogs/dashboard/auth.log
  maxretry = 5
  findtime = 600
  bantime  = 3600
  ```

- Without a password, keep the dashboard on your LAN or a VPN: it lists IP addresses and your services.

**Behind Cloudflare's proxy, a firewall ban on your server doesn't stop a banned visitor:** their requests reach you from Cloudflare's addresses. fail2ban's `cloudflare-token` action also blocks them at Cloudflare's edge.

## Configuration

All settings go in `.env`; [.env.example](.env.example) lists them with explanations.

| Variable | Default | What it does |
| --- | --- | --- |
| `FAIL2BAN_LOG_DIR` | required | Host folder holding `fail2ban.log` |
| `FAIL2BAN_RUN_DIR` | – | Host folder holding `fail2ban.sock` |
| `NPM_LOG_DIR` | – | Nginx Proxy Manager's log folder |
| `DATA_PATH` | `./data` | Where the database, GeoIP files and `auth.log` go |
| `DASHBOARD_PORT` | `8070` | Port on the host |
| `TZ` | `UTC` | Time zone fail2ban logs in |
| `DASHBOARD_USER` / `DASHBOARD_PASSWORD` | `admin` / – | Login; a password also enables ban and unban |
| `SESSION_HOURS` | `12` | How long a login lasts |
| `TRUST_PROXY` | `false` | Take the visitor's address from proxy headers |
| `HOME_LAT` / `HOME_LON` / `HOME_LABEL` | – / – / `HOME` | Your location for the map arcs |
| `GEOIP_ENABLED` | `true` | Download and use DB-IP Lite |
| `GEOIP_CITY_FILE` / `GEOIP_ASN_FILE` | – | Your own `.mmdb` files instead |
| `RDNS_ENABLED` | `true` | Look up reverse DNS names |
| `CF_API_TOKEN` / `CF_ZONE_IDS` | – | Cloudflare firewall events |
| `CF_POLL_SECONDS` / `CF_BACKFILL_HOURS` | `120` / `24` | How often to poll Cloudflare, and how far back to start |
| `JAIL_LABELS` | – | `jail=Service:Attack type`, comma-separated |
| `IGNORE_IPS` | – | Addresses or networks whose NPM requests aren't recorded (your own, uptime monitors) |
| `RETENTION_DAYS` | `365` | Days of bans, attempts and Cloudflare events to keep |
| `HTTP_RETENTION_DAYS` | `14` | Days of NPM requests to keep for flagged IPs |
| `REFRESH_SECONDS` | `10` | Polling interval when live updates are blocked |
| `DEMO_MODE` | `false` | Made-up attacks, no fail2ban needed |

## How it works

A background thread follows `fail2ban.log` (and the NPM logs) the way `tail -F` does, surviving rotation, and stores bans, unbans, escalations and failed attempts in SQLite under `/data`. Every few seconds it asks fail2ban's socket for the current bans, polls Cloudflare every couple of minutes, and looks up location and reverse DNS for new addresses. When something changes it pushes an update to open pages. The page is plain HTML, CSS and JavaScript modules with [d3](https://d3js.org) for the map and charts; there's no build step.

The JSON API the page uses is described in [docs/API.md](docs/API.md).

## Images

Images for `linux/amd64` and `linux/arm64` are published to `ghcr.io/dean1850/fail2ban-dashboard`:

| Tag | Built from |
| --- | --- |
| `latest` | the `main` branch |
| `2.0.0`, `2.0` | release tags such as `v2.0.0` |
| `sha-<commit>` | every commit to `main` |

To build it yourself, uncomment `build: .` in `docker-compose.yml` and run `docker compose up -d --build`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
DEMO_MODE=true DATA_DIR=./data uvicorn app.main:app --reload --port 8070
python -m pytest
```

The end-to-end tests start a real fail2ban server with a dummy action. They run when `F2B_SRC` points at a fail2ban source checkout:

```bash
git clone --depth 1 --branch 1.1.0 https://github.com/fail2ban/fail2ban /tmp/fail2ban
F2B_SRC=/tmp/fail2ban python -m pytest
```

## Upgrading from version 1

Version 2 stores its data in `DATA_PATH`, so replace `docker-compose.yml` with the new one and add the new settings from `.env.example` to your `.env`. `FAIL2BAN_LOG_DIR` and `TZ` keep working as before.

## Project layout

```
app/
├── main.py          web app: API, live stream, login
├── collector.py     background loop that gathers everything
├── f2b_log.py       fail2ban log follower and parser
├── f2b_socket.py    fail2ban control socket client
├── npm_logs.py      Nginx Proxy Manager access logs
├── cloudflare.py    Cloudflare firewall events (GraphQL)
├── geoip.py         DB-IP download and lookups
├── rdns.py          reverse DNS
├── queries.py       what the API returns
├── classify.py      jail → service and attack type
├── auth.py          login, sessions, lockout
├── config.py        settings from the environment
├── db.py            SQLite schema and helpers
├── demo.py          demo mode
└── static/          the page: HTML, CSS, JavaScript, fonts, map data
tests/               pytest suite
docs/                API reference and screenshots
```

## Credits

- IP geolocation by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- Country shapes from [Natural Earth](https://www.naturalearthdata.com) via [world-atlas](https://github.com/topojson/world-atlas)
- [d3](https://d3js.org) and [topojson-client](https://github.com/topojson/topojson-client) (ISC)
- Flag emoji from [Twemoji](https://github.com/jdecked/twemoji) (CC BY 4.0) via [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill)
- Fonts: [Orbitron](https://github.com/theleagueof/orbitron), [Rajdhani](https://github.com/itfoundry/rajdhani) and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (SIL Open Font License)

## License

[MIT](LICENSE)
