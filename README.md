# fail2ban-dashboard

A live, self-hosted threat map for [fail2ban](https://github.com/fail2ban/fail2ban). Every banned IP shows up as a red dot on a world map. Click one to see where it is, who owns the network, what it tried and which jails caught it, then unban it from the card. A filterable list and an analytics page cover the history.

![World map with banned IPs as red dots, arcs to home, a live feed of bans and totals across the top](docs/images/map.webp)

It reads fail2ban's log and, optionally, its control socket, Nginx Proxy Manager's access logs Cloudflare's firewall events and rules, and [CrowdSec](https://www.crowdsec.net), and it can block banned IPs at Cloudflare's edge. Everything is stored in a small SQLite database, and the page updates the moment fail2ban bans someone. One container, configured from one `.env` file.

> **New to self-hosting?** The [complete setup guide](docs/SETUP-GUIDE.md) builds everything from scratch, one step at a time: Docker, a domain on Cloudflare with **Full (strict)** encryption, Nginx Proxy Manager, a router that only lets Cloudflare in (with [Cloudflare's IP ranges](#cloudflare-ip-ranges-for-your-router)), fail2ban and this dashboard.

## Features

- **Map:** a dot per attacking IP, coloured by what happened (red banned, amber failed attempts only, violet blocked at the Cloudflare edge), with a pulse on active bans and arcs to your home location. Zoom, pan and clustering, plus a live feed and the top countries.
- **Info card:** location, network (ASN and owner), reverse DNS, the jails it hit with live countdowns, its timeline, the URLs and user agents it sent through Nginx Proxy Manager, Cloudflare events, and links to AbuseIPDB, Shodan, VirusTotal and ipinfo.
- **Threats:** every IP or every event in a sortable list, filtered by country, attack type, service, jail, status and source, with search and CSV export. Filters live in the URL, so a filtered view can be bookmarked.
- **Analytics:** bans and attempts over time, new versus returning attackers, a day-and-hour heatmap, top countries, networks, services, jails, attack types, repeat offenders, probed URLs, user agents and Cloudflare actions, for any range from an hour to all time, with everything exportable to one CSV file.
- **Live:** new bans arrive over Server-Sent Events within seconds, with toasts; it falls back to polling if a proxy blocks the stream.
- **Ban, ban permanently and unban** from the dashboard, in fail2ban and at Cloudflare together (with a login and the socket shared), in one jail or everywhere.
- **Block at Cloudflare:** behind Cloudflare's proxy a firewall ban never matches the visitor, so the dashboard can copy each ban to Cloudflare as an IP Access Rule and lift it when the ban ends, or block an IP by hand from its card.
- **CrowdSec** without a separate web UI: its alerts and the requests behind them, current decisions, the community blocklist and what it stopped, allowlists and engine health.
- **Cloudflare's rules:** every IP access rule and custom rule, who made it, and which were left behind by a ban that has ended, with a button to remove them.
- **Copy a report** for AbuseIPDB from any IP's card, with your own domains and addresses masked.
- **How it works:** the **?** button shows how the systems fit together and which are connected. The same tour is [in the user guide](docs/USER-GUIDE.md#how-the-systems-work-together).
- **Login** with a signed session cookie, a lockout after repeated failures, and an `auth.log` fail2ban itself can watch.
- No external requests from your browser: fonts, map data and scripts are all served by the container.

## Documentation

- **[Complete setup guide](docs/SETUP-GUIDE.md):** for beginners, from an empty server to everything working and tested: Docker, Cloudflare, Nginx Proxy Manager, router, fail2ban and the dashboard.
- **[Deployment guide](docs/DEPLOYMENT.md):** installing step by step, connecting fail2ban's socket, Nginx Proxy Manager and Cloudflare, running behind a reverse proxy, Portainer, updating, backups and troubleshooting.
- **[User guide](docs/USER-GUIDE.md):** what every screen shows and how to use it, with screenshots.
- **[API reference](docs/API.md):** the JSON API the page uses.

## Screenshots

| Threat list | IP card | Analytics |
| --- | --- | --- |
| [![Threat list filtered to active brute-force bans](docs/images/threats.webp)](docs/USER-GUIDE.md#threats) | [![Info card for one IP](docs/images/card.webp)](docs/USER-GUIDE.md#ip-card) | [![Analytics page](docs/images/analytics.webp)](docs/USER-GUIDE.md#analytics) |
| **Login** | **Requests and Cloudflare events for an IP** | **CrowdSec** |
| [![Login screen](docs/images/login.webp)](docs/USER-GUIDE.md#signing-in) | [![Lower part of the IP card](docs/images/card-requests.webp)](docs/USER-GUIDE.md#ip-card) | [![CrowdSec section of the analytics page](docs/images/analytics-more.webp)](docs/USER-GUIDE.md#analytics) |

![The dashboard on a phone: figures, CrowdSec alerts, and an IP card](docs/images/phone.webp)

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

Not sure where fail2ban's log is, or want the socket, Nginx Proxy Manager, Cloudflare and a login set up too? Follow the [deployment guide](docs/DEPLOYMENT.md). Starting from scratch? Follow the [complete setup guide](docs/SETUP-GUIDE.md).

Want to look first? `docker run --rm -p 8070:8070 -e DEMO_MODE=true ghcr.io/dean1850/fail2ban-dashboard` runs it with made-up attacks.

## Connecting your setup

Only fail2ban's log is required. Everything else is optional, and each source lights up in the header once it works. The [deployment guide](docs/DEPLOYMENT.md) walks through each one:

| Source | What it adds | Set in `.env` |
| --- | --- | --- |
| [fail2ban's log](docs/DEPLOYMENT.md#step-1-find-fail2bans-log) | The full history of bans and failed attempts | `FAIL2BAN_LOG_DIR`, `TZ` |
| [fail2ban's socket](docs/DEPLOYMENT.md#fail2bans-socket-live-bans-and-the-unban-button) | Exact ban expiry, live jail counters, ban and unban | `FAIL2BAN_RUN_DIR` |
| [Nginx Proxy Manager](docs/DEPLOYMENT.md#nginx-proxy-managers-access-logs) | The URLs, user agents and status codes behind each attack | `NPM_LOG_DIR` |
| [Cloudflare](docs/DEPLOYMENT.md#cloudflare-firewall-events) | Blocks and challenges at Cloudflare's edge (Free plan works) | `CF_API_TOKEN`, `CF_ZONE_IDS` |
| [Blocking at Cloudflare](docs/DEPLOYMENT.md#blocking-banned-ips-at-cloudflare) | Banned IPs blocked at Cloudflare's edge too, where a firewall ban can't reach them | `CF_BLOCK` |
| [CrowdSec](docs/DEPLOYMENT.md#crowdsec) | Alerts, decisions, the community blocklist and engine health | `CROWDSEC_PASSWORD`, `CROWDSEC_NETWORK` |
| [Login](docs/DEPLOYMENT.md#login-and-safety) | A password, and the ban and unban buttons | `DASHBOARD_PASSWORD` |
| [Home location](docs/DEPLOYMENT.md#map-location-and-names) | Arcs from each attacker to you | `HOME_LAT`, `HOME_LON` |

Set `TZ` to the same time zone fail2ban uses: its log has local times without a zone. The default log format and the verbose `-vv` format (LinuxServer.io's `VERBOSITY=-vv`) both work.

Without a password, keep the dashboard on your LAN or a VPN: it lists IP addresses and your services. To reach it from outside, put it [behind Nginx Proxy Manager](docs/DEPLOYMENT.md#putting-it-behind-nginx-proxy-manager) with a login.

## Cloudflare IP ranges for your router

Behind Cloudflare, your router should forward port 443 only from Cloudflare's addresses, so nobody can skip Cloudflare by connecting to your home address directly. These are the ranges Cloudflare publishes at [cloudflare.com/ips](https://www.cloudflare.com/ips/). The [setup guide](docs/SETUP-GUIDE.md#6-set-up-your-router-only-cloudflare-may-connect) shows how to use them, with ready-to-paste commands for a Ubiquiti EdgeRouter and pointers for pfSense, OPNsense and MikroTik.

<details>
<summary><b>IPv4</b> (15 ranges: what you need when your DNS record is an <code>A</code> record)</summary>

```text
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22
```

</details>

<details>
<summary><b>IPv6</b> (7 ranges: only needed with an <code>AAAA</code> record)</summary>

```text
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
```

</details>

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
| `CF_API_TOKEN` / `CF_ZONE_IDS` | – | Cloudflare firewall events and rules |
| `CF_POLL_SECONDS` / `CF_BACKFILL_HOURS` | `120` / `24` | How often to poll Cloudflare, and how far back to start |
| `CF_BLOCK` | `off` | `auto`: block banned IPs at Cloudflare too; `manual`: only IPs blocked from the IP card |
| `CF_BLOCK_MODE` | `block` | What Cloudflare does with them: `block` or `managed_challenge` |
| `CF_BLOCK_JAILS` | – | Only copy bans from these jails (comma-separated) |
| `CF_ACCOUNT_ID` | – | One rule per IP on the account instead of one per zone |
| `CROWDSEC_URL` | `http://crowdsec:8080` | The address of CrowdSec itself, not of its web UI |
| `CROWDSEC_USER` / `CROWDSEC_PASSWORD` | `crowdsec-web-ui` / – | A CrowdSec machine login (its `AGENT_USERNAME` and `AGENT_PASSWORD`) |
| `CROWDSEC_NETWORK` | – | The Docker network CrowdSec is on |
| `CROWDSEC_METRICS_URL` | port `6060` on the same host | CrowdSec's metrics, or `off` |
| `CROWDSEC_POLL_SECONDS` | `30` | How often to ask CrowdSec for alerts |
| `JAIL_LABELS` | – | `jail=Service:Attack type`, comma-separated |
| `IGNORE_IPS` | – | Addresses or networks whose NPM requests aren't recorded and that are never blocked at Cloudflare (your own, uptime monitors) |
| `RETENTION_DAYS` | `365` | Days of bans, attempts and Cloudflare events to keep |
| `HTTP_RETENTION_DAYS` | `14` | Days of NPM requests to keep for flagged IPs |
| `REFRESH_SECONDS` | `10` | Polling interval when live updates are blocked |
| `DEMO_MODE` | `false` | Made-up attacks, no fail2ban needed |

## Updating

```bash
docker compose pull && docker compose up -d
```

Coming from version 1, or want backups? See [Updating](docs/DEPLOYMENT.md#updating) and [Backups](docs/DEPLOYMENT.md#backups) in the deployment guide.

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

## Project layout

```
app/
├── main.py          web app: API, live stream, login
├── collector.py     background loop that gathers everything
├── f2b_log.py       fail2ban log follower and parser
├── f2b_socket.py    fail2ban control socket client
├── npm_logs.py      Nginx Proxy Manager access logs
├── cloudflare.py    Cloudflare firewall events (GraphQL)
├── cf_block.py      blocking banned IPs at Cloudflare (IP Access Rules)
├── cf_rules.py      listing and removing Cloudflare's rules
├── crowdsec.py      CrowdSec's API, blocklist and metrics
├── report.py        the AbuseIPDB report text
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
docs/                setup guide, deployment guide, user guide, API reference, screenshots
```

## Credits

- IP geolocation by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- Country shapes from [Natural Earth](https://www.naturalearthdata.com) via [world-atlas](https://github.com/topojson/world-atlas)
- [d3](https://d3js.org) and [topojson-client](https://github.com/topojson/topojson-client) (ISC)
- Flag emoji from [Twemoji](https://github.com/jdecked/twemoji) (CC BY 4.0) via [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill)
- Fonts: [Orbitron](https://github.com/theleagueof/orbitron), [Rajdhani](https://github.com/itfoundry/rajdhani) and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (SIL Open Font License)

## License

[MIT](LICENSE)
