# Deployment guide

For people who already run fail2ban and want the dashboard. It covers installing it, the optional extras, putting it behind a reverse proxy, updating, backups and troubleshooting. For what each screen does once it's running, see the [user guide](USER-GUIDE.md).

Starting from scratch, without fail2ban, Nginx Proxy Manager or Cloudflare yet? The [setup guide](SETUP-GUIDE.md) builds all of it, one step at a time, router included.

- [What you need](#what-you-need)
- [Step 1: find fail2ban's log](#step-1-find-fail2bans-log)
- [Step 2: download the files](#step-2-download-the-files)
- [Step 3: fill in `.env`](#step-3-fill-in-env)
- [Step 4: start it and check it](#step-4-start-it-and-check-it)
- [Step 5: connect the extras](#step-5-connect-the-extras)
  - [fail2ban's socket: live bans and the unban button](#fail2bans-socket-live-bans-and-the-unban-button)
  - [Nginx Proxy Manager's access logs](#nginx-proxy-managers-access-logs)
  - [Cloudflare firewall events](#cloudflare-firewall-events)
  - [CrowdSec](#crowdsec)
  - [Blocking banned IPs at Cloudflare](#blocking-banned-ips-at-cloudflare)
  - [fail2ban's own Cloudflare action](#fail2bans-own-cloudflare-action)
  - [Map, location and names](#map-location-and-names)
- [Login and safety](#login-and-safety)
- [Putting it behind Nginx Proxy Manager](#putting-it-behind-nginx-proxy-manager)
- [Example: fail2ban and the dashboard in one compose file](#example-fail2ban-and-the-dashboard-in-one-compose-file)
- [Dockhand](#dockhand)
- [Portainer](#portainer)
- [Without Docker](#without-docker)
- [Updating](#updating)
- [Backups](#backups)
- [Troubleshooting](#troubleshooting)
- [Uninstalling](#uninstalling)

## What you need

- A Linux machine with **Docker** and the **Compose plugin** (`docker compose version` should print a version). The image is built for `linux/amd64` and `linux/arm64`, so a Raspberry Pi 4 or 5 on a 64-bit OS works.
- **fail2ban writing a log file** at its default log level, `INFO`. The [LinuxServer.io image](https://docs.linuxserver.io/images/docker-fail2ban/) and the Debian and Ubuntu packages all do out of the box. (At `NOTICE` you still get bans, but no failed attempts.)
- Some disk space: the image is a download of about 50 MB, and the data folder holds the location databases plus a history database that grows with your traffic.
- Outbound HTTPS from the dashboard container to `download.db-ip.com` for the free location databases (or your own `.mmdb` files, see [Map, location and names](#map-location-and-names)).

Nothing has to be installed inside the fail2ban container, and the dashboard never changes fail2ban's configuration.

## Step 1: find fail2ban's log

The dashboard needs the **folder** on the Docker host that holds `fail2ban.log`.

| fail2ban runs | The folder is usually |
| --- | --- |
| LinuxServer.io container | `<its /config folder>/log/fail2ban`, for example `/home/you/fail2ban/config/log/fail2ban` |
| Installed on the host (Debian, Ubuntu) | `/var/log` |

Not sure? Ask fail2ban where it logs, then look for the file:

```bash
# fail2ban in a container (the name may differ: see `docker ps`)
docker exec fail2ban fail2ban-client get logtarget
# fail2ban on the host
sudo fail2ban-client get logtarget
```

For a container, the answer is a path inside the container: `/config/log/fail2ban/fail2ban.log` means `<the host folder mounted at /config>/log/fail2ban`. Check the host path with `ls -l /home/you/fail2ban/config/log/fail2ban/fail2ban.log`.

Also note fail2ban's **time zone** (`TZ` in its compose file, or `timedatectl` on the host). Its log has local times without a zone, so the dashboard must use the same one.

## Step 2: download the files

Pick a folder for the dashboard. Its data (history database, location databases, login key) goes in a `data` folder inside it.

```bash
mkdir -p ~/fail2ban-dashboard && cd ~/fail2ban-dashboard
curl -fsSLO https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/.env.example -o .env
```

`docker-compose.yml` runs the published image `ghcr.io/dean1850/fail2ban-dashboard:latest` and takes every setting from `.env`. You only need to edit it to connect [CrowdSec](#crowdsec).

## Step 3: fill in `.env`

Open `.env` (`nano .env`). Every setting is explained in the file. For a first run, two matter:

```ini
FAIL2BAN_LOG_DIR=/home/you/fail2ban/config/log/fail2ban
TZ=Europe/Berlin
```

`TZ` takes a name from the [tz database](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones), the same one fail2ban uses.

A typical home server with fail2ban in the LinuxServer.io container, Nginx Proxy Manager and a login ends up looking like this (the extras are explained in [step 5](#step-5-connect-the-extras)):

```ini
FAIL2BAN_LOG_DIR=/home/you/fail2ban/config/log/fail2ban
FAIL2BAN_RUN_DIR=/home/you/fail2ban/run
NPM_LOG_DIR=/home/you/nginxproxy/data/logs
TZ=Europe/Berlin
DASHBOARD_PASSWORD=a-long-random-password
TRUST_PROXY=true
HOME_LAT=52.52
HOME_LON=13.40
```

`.env` holds your password and tokens, so keep it private: `chmod 600 .env`.

## Step 4: start it and check it

```bash
docker compose up -d
docker compose logs -f
```

The log should show a `fail2ban-dashboard ... started` line, and `Importing rotated log ...` for each older log file. Stop following it with `Ctrl+C`. The first start downloads the location databases and reads the whole log, rotated and `.gz` files included, so give it a minute or two on a big log.

Open `http://<server-ip>:8070`. The lights in the header show which sources work. Hover over one, or tap it, to see the details:

![The header: a light per data source, with a tooltip on SOCKET reading "OK · 8 jails"](images/header.webp)

| Light | Green means | If it isn't green |
| --- | --- | --- |
| **LOG** | `fail2ban.log` is being read | Check `FAIL2BAN_LOG_DIR`, see [Troubleshooting](#troubleshooting) |
| **SOCKET** | Connected to fail2ban's control socket | Off until you share the socket, see [step 5](#fail2bans-socket-live-bans-and-the-unban-button) |
| **GEO** | Location databases loaded | Still downloading, or no internet access |
| **NPM** | Nginx Proxy Manager logs found | Off until you set `NPM_LOG_DIR` |
| **CROWDSEC** | CrowdSec answered | Off until you set its password, see [CrowdSec](#crowdsec) |
| **CF** | Cloudflare answered | Off until you set a token and zones |
| **EDGE** | Banned IPs are being blocked at Cloudflare | Off until you set `CF_BLOCK`, see [blocking at Cloudflare](#blocking-banned-ips-at-cloudflare) |
| **DNS** | Reverse DNS lookups running | Turned off with `RDNS_ENABLED=false` |

`docker compose ps` should list the container as `healthy` within a minute: the image checks `http://127.0.0.1:8070/api/health` every 30 seconds.

## Step 5: connect the extras

Everything except the log is optional, and each source lights up in the header once it works. After changing `.env`, apply it with `docker compose up -d`.

### fail2ban's socket: live bans and the unban button

With fail2ban's control socket the dashboard shows exact ban expiry times and live jail counters, and can ban and unban.

**fail2ban in the LinuxServer.io container.** The socket lives inside the container, so share its folder with the host. Add one line to **fail2ban's** compose file:

```yaml
    volumes:
      - /home/you/fail2ban/config:/config
      - /home/you/fail2ban/run:/var/run/fail2ban    # add this
```

Recreate fail2ban and check that the socket appears on the host:

```bash
docker compose up -d                 # in fail2ban's folder
ls -l /home/you/fail2ban/run         # should list fail2ban.sock
```

Then set `FAIL2BAN_RUN_DIR=/home/you/fail2ban/run` in the dashboard's `.env` and run `docker compose up -d` in the dashboard's folder.

**fail2ban on the host.** Set `FAIL2BAN_RUN_DIR=/var/run/fail2ban`.

The socket gives full control of fail2ban, and only root can use it, which is why the dashboard container runs as root. Ban and unban also need `DASHBOARD_PASSWORD` set: without a login the dashboard stays read-only.

### Nginx Proxy Manager's access logs

Set `NPM_LOG_DIR` to NPM's log folder: `<NPM data folder>/logs`, the one that holds files like `proxy-host-1_access.log` and that you mount into fail2ban at `/remotelogs/nginxpm`. For example, if NPM's compose file has `- /home/you/nginxproxy/data:/data`, use `NPM_LOG_DIR=/home/you/nginxproxy/data/logs`.

The dashboard then shows the URLs, user agents and status codes behind each attack. Requests from IPs fail2ban never flags are dropped after 48 hours.

#### Behind Cloudflare: log the visitor's address, not Cloudflare's

If your domains go through Cloudflare's proxy (the orange cloud), check this before relying on any ban. NPM trusts Cloudflare's address ranges, but it reads the visitor's address from the `X-Real-IP` header, and Cloudflare doesn't send that header. So out of the box, NPM logs requests that came through Cloudflare with a Cloudflare address, and fail2ban bans Cloudflare. Worse, anyone can add their own `X-Real-IP` header to a request sent through Cloudflare, and NPM believes it, so a scanner could get any address banned.

Cloudflare sets its own header, `CF-Connecting-IP`, and visitors can't fake it through Cloudflare. To use it for every proxy host, create the file `<NPM data folder>/nginx/custom/server_proxy.conf` (for example `/home/you/nginxproxy/data/nginx/custom/server_proxy.conf`) with this one line:

```nginx
real_ip_header CF-Connecting-IP;
```

Then restart NPM (`docker restart <NPM container>`). NPM includes that file in every proxy host. If you added the same line to a proxy host's own settings before (its gear icon, once called **Advanced**), remove it there first: nginx refuses to start with it twice. Requests that don't come from Cloudflare keep their own address, because NPM only takes the header from Cloudflare's ranges and your LAN.

To check it worked, hover over the **NPM** light. After 50 or so requests from the internet it reads **visitor IPs look right**, or says what share of clients are Cloudflare addresses. Above 20% the dashboard also shows a warning.

### Cloudflare firewall events

Blocks and challenges at Cloudflare's edge show up as violet dots. The Free plan works.

1. In Cloudflare, select your profile icon (top right) › **Settings**. In the window that opens, under **User settings**, go to **API credentials › API tokens** and select **Create token**.
2. Give it a name. Under **Policies**, select **Start from scratch › Start with a Zone policy**, choose the domains you want, and set these permissions:

   | Permission | For |
   | --- | --- |
   | **Zone › Analytics › Read** | the firewall events |
   | **Zone › Firewall Services › Edit** | listing and removing IP access rules (**Read** only lists them) |
   | **Zone › Zone WAF › Read** | listing your custom rules |

3. Leave **Token expiration** at **No expiration**, select **Continue to summary**, then **Create token**. Copy it now: Cloudflare shows it only once.
4. Put the token in `CF_API_TOKEN` and the zone IDs (in the API section of each domain's Overview page) in `CF_ZONE_IDS`, comma-separated.

The dashboard fetches up to the last 24 hours on first start (as far back as your plan keeps), then polls every 2 minutes. If the CF light stays amber, its tooltip shows Cloudflare's error message.

The same token fills **THREATS › CLOUDFLARE** with every IP access rule and custom rule in those zones. A rule marked **LEFTOVER** was made for a ban that has since ended; **REMOVE** (with a login) deletes it. This works with `CF_BLOCK` off.

If a permission is missing, everything else still works, and that list names the one to add. Edit that token in Cloudflare, in the same place where you made it. Its value stays the same, so nothing changes in `.env`, and the dashboard notices within 5 minutes. When nothing is missing, the token's summary in Cloudflare lists `Analytics: Read`, `Firewall Services: Edit` and `Zone WAF: Read` for your domain.

If fail2ban has a Cloudflare token of its own, that is a different one. The permissions have to be on the token in `CF_API_TOKEN`.

### CrowdSec

The dashboard can show everything the CrowdSec web UI shows, so you don't need to run both. No CrowdSec yet? The setup guide [adds it in about 15 minutes](SETUP-GUIDE.md#11-optional-add-crowdsec).

1. **The login.** The dashboard signs in to CrowdSec as a "machine". If you ran a CrowdSec web UI, you already have one: the `AGENT_USERNAME` and `AGENT_PASSWORD` on the `crowdsec` container. Otherwise make one with a password of your own:

   ```bash
   docker exec crowdsec cscli machines add crowdsec-web-ui --password 'a-long-random-password' -f /dev/null
   ```

2. **The network.** Find the name of the Docker network CrowdSec is on:

   ```bash
   docker inspect crowdsec --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}'
   ```

3. **`.env`:**

   ```ini
   CROWDSEC_USER=crowdsec-web-ui
   CROWDSEC_PASSWORD=a-long-random-password
   CROWDSEC_NETWORK=crowdsec_default
   ```

   The dashboard looks for CrowdSec at `http://crowdsec:8080`. If yours has another name or port, set `CROWDSEC_URL`. It must be CrowdSec itself: the address and login of a CrowdSec web UI don't work here.

4. **`docker-compose.yml`:** remove the `#` from the `networks:` lines (both places), or let `sed -i 's/^#//' docker-compose.yml` do it. Then run `docker compose up -d`.

The **CROWDSEC** light turns green, and the container's log says `CrowdSec: connected`. If it stays amber, its tooltip says what to change (see [Troubleshooting](#troubleshooting)).

**Engine health** comes from CrowdSec's metrics on port 6060. If the CROWDSEC panel in ANALYTICS says there are none, CrowdSec only offers them to itself: set `listen_addr: 0.0.0.0` under `prometheus:` in its `config.yaml`. Don't publish that port to the internet.

**Removing the web UI:** once the light is green, delete the web UI's service from its compose file. Keep `AGENT_USERNAME` and `AGENT_PASSWORD` on the `crowdsec` service, because the dashboard signs in with them.

**Unbanning** in the dashboard also lifts CrowdSec's decision on that IP. **Blocklist hits** counts requests NPM answered with 403 while the visitor was on the community blocklist, so it needs NPM's logs and something that blocks the list there.

#### Passing fail2ban's bans on to CrowdSec

CrowdSec can tell fail2ban what it catches, but it doesn't hear about the addresses that fail2ban bans. One line in `.env` changes that:

```ini
CROWDSEC_SEND_BANS=true
```

Run `docker compose pull && docker compose up -d`, and that's all (it needs version 2.3.0 or later). The dashboard uses the CrowdSec login from above and fail2ban's [socket](#fail2bans-socket-live-bans-and-the-unban-button), and there is nothing to change in CrowdSec or fail2ban. Its log says `CrowdSec: passed on 3 bans from fail2ban`, and the card of a banned IP says **has fail2ban's ban too** next to **CrowdSec**.

It's worth it if something blocks the addresses CrowdSec lists, such as its blocker ("bouncer") for Nginx Proxy Manager. That one sees the visitor's real address, so it also stops visitors who come through Cloudflare, which a ban in your server's firewall can't.

- **What is sent:** the bans in force when it starts, then each new one within seconds. CrowdSec keeps a ban for as long as fail2ban does. Left out are private addresses, Cloudflare's, `IGNORE_IPS`, CrowdSec's allowlists, and what CrowdSec caught itself.
- **Unbanning:** **UNBAN** lifts both at once. After `fail2ban-client unban`, CrowdSec's copy goes about 2 minutes later, or 15 when more than five go at once, because a restart of fail2ban looks the same at first. If you delete only CrowdSec's copy, it comes back while fail2ban still holds the ban.
- **Who sees them:** only your own CrowdSec. It treats them as bans made by hand, and those it doesn't share with its community. Linking CrowdSec to its online console changes that, and it sends them there. To stop it, run `docker exec crowdsec cscli console disable manual` and then `docker restart crowdsec`.
- **With a `profiles.yaml` of your own** that tells fail2ban about CrowdSec's bans, keep `Alert.Remediation == true` in its filter, as in CrowdSec's own example and the [setup guide](SETUP-GUIDE.md#111-start-it). Without it, fail2ban would get each of its bans back a second time.
- **Switching it off:** set it to `false` and run `docker compose up -d`. The dashboard then takes its bans out of CrowdSec again.

### Blocking banned IPs at Cloudflare

Behind Cloudflare's proxy, a fail2ban ban doesn't stop the banned visitor. fail2ban bans in your server's firewall, but requests through Cloudflare reach your server from Cloudflare's addresses, never the visitor's, so the firewall rule never matches. The requests still arrive, and NPM still answers them.

With `CF_BLOCK=auto`, the dashboard copies each ban to Cloudflare as an [IP Access Rule](https://developers.cloudflare.com/waf/tools/ip-access-rules/), so Cloudflare turns the visitor away before anything reaches your server, and it removes the rule when fail2ban lifts the ban. fail2ban's own ban stays as well, for anyone who connects to your server directly. The Free plan works.

1. First make sure NPM logs real visitor addresses (see [above](#behind-cloudflare-log-the-visitors-address-not-cloudflares)). Otherwise you'd be blocking whatever address NPM was told.
2. In Cloudflare, edit the API token you made for the [firewall events](#cloudflare-firewall-events) and add the permission **Zone › Firewall Services › Edit** for the same zones.
3. Put your own public address, and any uptime monitors, in `IGNORE_IPS`. The dashboard never blocks those at Cloudflare.
4. Add to `.env`:

   ```ini
   CF_BLOCK=auto
   ```

   and run `docker compose up -d`.

The **EDGE** light turns green once Cloudflare accepts the token, a banned IP's card shows **⊘ BLOCKED AT CLOUDFLARE**, and the figures gain **Edge blocks**.

| Setting | What it does |
| --- | --- |
| `CF_BLOCK` | `off` (the default), `auto` (copy every fail2ban ban, and allow blocking by hand), or `manual` (only the IPs you block from the IP card) |
| `CF_BLOCK_MODE` | What Cloudflare does with a blocked IP: `block` (the default), or `managed_challenge` for a challenge that people can pass and scripts usually can't |
| `CF_BLOCK_JAILS` | Only copy bans from these jails, comma-separated, for example `npm-401,npm-jellyfin`. Empty copies every jail |
| `CF_ACCOUNT_ID` | Put the rules on your Cloudflare account, where one rule covers every domain, instead of on each zone in `CF_ZONE_IDS`. The token then needs **Account › Account Firewall Access Rules › Edit**. The account ID is on any domain's Overview page |

How it behaves:

- **Never blocked:** Cloudflare's own proxy addresses, private addresses and anything in `IGNORE_IPS`.
- **Only its own rules:** each rule's note reads `fail2ban-dashboard: <jail>` (or `fail2ban-dashboard: manual`). The dashboard only ever changes or removes rules with that note, so rules you made yourself, or that fail2ban's `cloudflare-token` action made, are left alone. The IP card says who made such a rule.
- **When a ban ends,** the block is lifted about a minute and a half later. Restarting fail2ban lifts and restores every ban, and the delay stops that from removing and re-adding every rule. Unbanning from the dashboard lifts it straight away.
- **Every 10 minutes** the dashboard compares its list with Cloudflare's. It puts back its rules that someone deleted while the ban still holds, and removes its rules left over from while the dashboard was down.
- **By hand:** **BLOCK AT CLOUDFLARE** on the IP card blocks an address until you press **REMOVE CLOUDFLARE BLOCK**, whatever fail2ban does. Like ban and unban, it needs a login.
- **Changing `CF_BLOCK_MODE`** replaces the dashboard's existing rules with ones in the new mode.
- **Turning it off:** `CF_BLOCK=off` stops all changes and leaves the rules in Cloudflare. To clear the automatic ones, set `CF_BLOCK=manual` for a few minutes first, or delete the rules whose note starts with `fail2ban-dashboard` from IP Access Rules in Cloudflare's dashboard.

**Already using fail2ban's own `cloudflare-token` action** in a jail? Use one or the other, not both. See [fail2ban's own Cloudflare action](#fail2bans-own-cloudflare-action).

Some addresses are shared. Cloudflare's WARP VPN and Apple's iCloud Private Relay send many people's traffic out of the same addresses, and some of those belong to Cloudflare (network AS13335, often starting with `104.28.`). They aren't Cloudflare's proxy: Cloudflare itself sees them as the visitor, so blocking one does block the attacker, along with anyone else using that address at the time. If that worries you, set `CF_BLOCK_MODE=managed_challenge`. App clients, such as Jellyfin's or Home Assistant's, can't answer a challenge, though.

Attackers who find your server's own address can skip Cloudflare altogether. fail2ban's firewall ban still catches those. To shut that door, accept web traffic (ports 80 and 443) only from [Cloudflare's ranges](SETUP-GUIDE.md#cloudflares-ip-ranges) and your LAN, or use a Cloudflare Tunnel so no port needs to be open. The setup guide shows how [on your router](SETUP-GUIDE.md#6-set-up-your-router-only-cloudflare-may-connect). Keep a way in that doesn't go through Cloudflare, such as your LAN or a VPN, before you change firewall rules.

### fail2ban's own Cloudflare action

fail2ban comes with its own Cloudflare action, `cloudflare-token`. If a jail's `action =` line in your `jail.local` includes it, fail2ban already copies that jail's bans to Cloudflare. Its token and zone ID are usually in `action.d/cloudflare-token.local`. Nothing on this page changes that file.

You can keep using it, or let the dashboard do the job instead (`CF_BLOCK`). Use one, not both.

**Is your unban the broken one?** fail2ban 1.1.0's own copy of the action has a bug. When it lifts a ban, its search for the rule isn't filtered, so it deletes the first rule in your Cloudflare list, which can belong to another address or be one you made yourself. fail2ban 1.1.1 fixes it. The LinuxServer.io image replaces the action with its own copy, which already has the fix. The dashboard reads the action's unban over fail2ban's socket and shows a warning if yours is the broken one or is switched off.

#### Keep fail2ban's action

Add one small file next to your token file. With it:

- **Unbanning removes that address's rule, and nothing else.** That includes pressing **UNBAN** in the dashboard. It only deletes a rule whose note is that jail's (`Fail2Ban <jail>`), so a rule you made yourself for the same address stays. It works the same for IPv6 addresses. (The stock action's IPv6 search uses a filter that Cloudflare's API documentation doesn't list.)
- **Restarts leave your Cloudflare rules alone.** Normally fail2ban lifts every ban when it stops, which deletes every rule, then adds them all back when it starts. With many long or permanent bans that's a lot of requests, and Cloudflare limits how many it accepts. With the file, fail2ban leaves the rules in place when it stops, and sends the bans again when it starts. Cloudflare ignores any it already has.

1. Create the file. Copy the whole block, from `docker` to the final `EOF`:

   ```bash
   docker exec -i fail2ban sh -c 'mkdir -p /config/fail2ban/action.d/cloudflare-token.d && cat > /config/fail2ban/action.d/cloudflare-token.d/dashboard-unban.local' <<'EOF'
   [Definition]
   # From the fail2ban-dashboard deployment guide. Your token and zone stay in cloudflare-token.local.
   # Leave the Cloudflare rules in place when fail2ban stops. It sends the bans again when it starts.
   actionflush = true
   # Delete this jail's rule for the address only (IPv6 too).
   actionunban = curl -s -G "<_cf_api_url>" <_cf_api_prms> --data-urlencode "configuration.value=<ip>" --data-urlencode "mode=<cfmode>" --data-urlencode "notes=<notes>" --data-urlencode "per_page=100" |
                 python3 -c 'import json, sys; [print(r["id"]) for r in json.load(sys.stdin).get("result") or [] if r.get("notes") == sys.argv[1]]' "<notes>" |
                 while read -r id; do curl -s -X DELETE "<_cf_api_url>/$id" <_cf_api_prms>; done
   EOF
   ```

2. Reload fail2ban:

   ```bash
   docker exec fail2ban fail2ban-client reload
   ```

3. Update the dashboard (`docker compose pull` and `docker compose up -d` in its folder) so it knows about the file.

✅ **Check:** the dashboard's warning about fail2ban's Cloudflare action is gone, and a banned address's IP card ends with **Unbanning removes it there too**. To see it work, ban a test address (`198.51.100.77` is set aside for documentation, so it's never a real visitor). Put your jail's name in place of `YOUR-JAIL`:

```bash
docker exec fail2ban fail2ban-client set YOUR-JAIL banip 198.51.100.77
```

In Cloudflare, **Security › Security rules** now lists `198.51.100.77` with the note `Fail2Ban YOUR-JAIL`. Open `#map?ip=198.51.100.77` in the dashboard, press **UNBAN** next to the jail, then refresh Cloudflare: the rule is gone.

Good to know:

- To remove the file again, delete it and reload fail2ban: `docker exec fail2ban rm /config/fail2ban/action.d/cloudflare-token.d/dashboard-unban.local`.
- `fail2ban-client unban --all` lifts bans the same way a stop does, so it leaves their rules in Cloudflare. Unban addresses one at a time, as the dashboard does, to remove their rules.
- Not using the LinuxServer.io image? fail2ban's folder is usually `/etc/fail2ban`. Create `/etc/fail2ban/action.d/cloudflare-token.d/dashboard-unban.local` with the lines between `<<'EOF'` and `EOF`, using `sudo`, then run `sudo fail2ban-client reload`.

#### Or switch to the dashboard's blocking

1. If the dashboard warns that your action's unban is fail2ban 1.1.0's, first add the file from [Keep fail2ban's action](#keep-fail2bans-action) and reload. Otherwise the next step would run the broken unban once for every banned address.
2. In `jail.local`, delete the `cloudflare-token` line, keeping the rest of the `action =` setting. For example, change

   ```ini
   action = %(action_)s
            cloudflare-token
   ```

   to

   ```ini
   action = %(action_)s
   ```

3. Reload fail2ban:

   ```bash
   docker exec fail2ban fail2ban-client reload
   ```

   ✅ **Check:** `docker exec fail2ban fail2ban-client get YOUR-JAIL actions` no longer lists `cloudflare-token`.

4. Turn on [the dashboard's blocking](#blocking-banned-ips-at-cloudflare): the token's permission, `IGNORE_IPS` and `CF_BLOCK=auto`. Then run `docker compose up -d` in the dashboard's folder.

When fail2ban lets go of the action, its normal unban deletes the rules it made. The dashboard then adds its own for every address that is still banned, within ten minutes. If you added the file in step 1, fail2ban's rules stay instead (their note reads `Fail2Ban <jail>`). The dashboard never changes rules it didn't make, and its IP card labels them **made by fail2ban's own Cloudflare action**. Delete them in Cloudflare when you're ready, and the dashboard adds its own in their place.

If the dashboard warned about fail2ban 1.1.0's unban, also check **Security › Security rules** for rules of your own that it may have deleted earlier, and add back any that are missing.

### Map, location and names

- **Location and network owner** come from [DB-IP](https://db-ip.com)'s free Lite databases, downloaded into the data folder and refreshed monthly. For a server without internet access, put your own `.mmdb` files (DB-IP or MaxMind GeoLite2) in the data folder and set `GEOIP_CITY_FILE` and `GEOIP_ASN_FILE` to their paths inside the container, for example `/data/GeoLite2-City.mmdb`.
- **Home arcs:** set `HOME_LAT` and `HOME_LON` to draw an arc from each attacker to you. Two decimals are plenty. `HOME_LABEL` changes the label.
- **Reverse DNS** names are looked up in the background and cached for a week. Turn this off with `RDNS_ENABLED=false`.
- **Service and attack type** are worked out from jail names (`sshd`, `npm-jellyfin`, `nginx-botsearch`, ...). Correct any with `JAIL_LABELS=jail=Service:Attack type,...`, for example `JAIL_LABELS=npm-music=Navidrome:Brute force`.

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

**Behind Cloudflare's proxy, a firewall ban on your server doesn't stop a banned visitor:** their requests reach you from Cloudflare's addresses. Turn on [blocking at Cloudflare](#blocking-banned-ips-at-cloudflare) so each ban stops them at Cloudflare's edge as well.

## Putting it behind Nginx Proxy Manager

To reach the dashboard on a name such as `f2b.example.com` with HTTPS:

1. Set a password and `TRUST_PROXY=true` in `.env`, and run `docker compose up -d`.
2. In NPM, **Hosts › Proxy Hosts › Add Proxy Host**:
   - **Domain Names:** `f2b.example.com`
   - **Scheme:** `http`, **Forward Hostname / IP:** the Docker host's LAN address (or `127.0.0.1` if NPM uses `network_mode: host`), **Forward Port:** `8070`
   - Turn on **Block Common Exploits**. **Websockets Support** isn't needed.
3. On the **SSL** tab, request a Let's Encrypt certificate and turn on **Force SSL** and **HTTP/2 Support**.
4. Optionally, add an **Access List** to allow only your own networks.

Live updates use Server-Sent Events. The dashboard tells nginx not to buffer them, so they work through NPM without extra settings. The header shows **LIVE** when they get through and **POLLING** when something in between buffers them; polling still works, just a little slower.

Once NPM is the only way in, you can stop the port being reachable from the rest of the network. If NPM uses host networking, bind the port to the loopback address in `.env`:

```ini
DASHBOARD_PORT=127.0.0.1:8070
```

Note that ports Docker publishes bypass `ufw` rules on the host, so binding the port this way is more reliable than a firewall rule.

The session cookie is marked `Secure` automatically when the request came over HTTPS, which NPM signals with `X-Forwarded-Proto`.

## Example: fail2ban and the dashboard in one compose file

If you're setting up fail2ban as well, this runs the LinuxServer.io fail2ban image and the dashboard together, with the socket shared and Nginx Proxy Manager's logs read by both. Change the paths and `TZ` to yours.

```yaml
services:
  fail2ban:
    image: lscr.io/linuxserver/fail2ban:latest
    container_name: fail2ban
    cap_add:
      - NET_ADMIN
      - NET_RAW
    network_mode: host
    environment:
      - PUID=1000
      - PGID=1000
      - TZ=Europe/Berlin
      - VERBOSITY=-vv
    volumes:
      - /home/you/fail2ban/config:/config
      - /home/you/fail2ban/run:/var/run/fail2ban
      - /var/log:/var/log:ro
      - /home/you/nginxproxy/data/logs:/remotelogs/nginxpm:ro
      - /home/you/fail2ban-dashboard/data:/remotelogs/dashboard:ro
    restart: unless-stopped

  fail2ban-dashboard:
    image: ghcr.io/dean1850/fail2ban-dashboard:latest
    container_name: fail2ban-dashboard
    depends_on:
      - fail2ban
    environment:
      - TZ=Europe/Berlin
      - DASHBOARD_PASSWORD=${DASHBOARD_PASSWORD:?Set DASHBOARD_PASSWORD in .env}
      - TRUST_PROXY=true
      - HOME_LAT=52.52
      - HOME_LON=13.40
    ports:
      - "8070:8070"
    volumes:
      - /home/you/fail2ban/config/log/fail2ban:/logs:ro
      - /home/you/fail2ban/run:/var/run/fail2ban:ro
      - /home/you/nginxproxy/data/logs:/npm-logs:ro
      - /home/you/fail2ban-dashboard/data:/data
    restart: unless-stopped
```

This fail2ban image doesn't say how to ban, and stops at the first jail you switch on without it. Put `banaction = iptables-multiport` and `banaction_allports = iptables-allports` under `[DEFAULT]` in your `jail.local`.

Put `DASHBOARD_PASSWORD=...` in a `.env` file next to the compose file. The paths on the right-hand side of the dashboard's volumes are fixed: `/logs`, `/var/run/fail2ban`, `/npm-logs` and `/data`.

## Dockhand

1. Create a stack named `fail2ban-dashboard` and paste [docker-compose.yml](../docker-compose.yml) into its editor.
2. Paste your filled-in `.env` into the stack's environment variables.
3. Write every folder in full, starting with `/`. A relative one like `./data` may end up inside Dockhand's own folder. Set `DATA_PATH` too, for example `/home/you/fail2ban-dashboard/data`.
4. Deploy the stack.

With CrowdSec in another stack, `CROWDSEC_NETWORK` is usually that stack's name followed by `_default`. `docker network ls` lists them all.

## Portainer

To deploy as a Portainer stack:

1. **Stacks › Add stack**, and paste [docker-compose.yml](../docker-compose.yml) into the web editor.
2. Change `env_file: .env` to `env_file: stack.env`.
3. Under **Environment variables**, use **Load variables from .env file** with your filled-in `.env`, or add the variables one by one.
4. Set `DATA_PATH` to an absolute path such as `/home/you/fail2ban-dashboard/data`. A relative path like `./data` would end up inside Portainer's own folder.
5. **Deploy the stack**.

## Without Docker

The dashboard is a plain Python app (the image uses Python 3.13) and can run straight on the host, next to a fail2ban installed from packages:

```bash
sudo git clone https://github.com/dean1850/fail2ban-dashboard /opt/fail2ban-dashboard
cd /opt/fail2ban-dashboard
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt
```

Outside Docker the paths are set with these variables instead of volumes:

| Variable | Default | Instead of the volume |
| --- | --- | --- |
| `F2B_LOG_FILE` | `/logs/fail2ban.log` | `FAIL2BAN_LOG_DIR` |
| `F2B_SOCKET_FILE` | `/var/run/fail2ban/fail2ban.sock` | `FAIL2BAN_RUN_DIR` |
| `NPM_LOG_PATH` | `/npm-logs` | `NPM_LOG_DIR` |
| `DATA_DIR` | `/data` | `DATA_PATH` |

A systemd unit, `/etc/systemd/system/fail2ban-dashboard.service`:

```ini
[Unit]
Description=fail2ban dashboard
After=network-online.target fail2ban.service

[Service]
WorkingDirectory=/opt/fail2ban-dashboard
Environment=F2B_LOG_FILE=/var/log/fail2ban.log
Environment=DATA_DIR=/var/lib/fail2ban-dashboard
Environment=TZ=Europe/Berlin
EnvironmentFile=-/etc/fail2ban-dashboard.env
ExecStart=/opt/fail2ban-dashboard/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8070 --no-access-log
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Put `DASHBOARD_PASSWORD=...` and any other settings in `/etc/fail2ban-dashboard.env` (`chmod 600`), then:

```bash
sudo mkdir -p /var/lib/fail2ban-dashboard
sudo systemctl daemon-reload
sudo systemctl enable --now fail2ban-dashboard
```

It runs as root because fail2ban's socket only accepts root.

## Updating

```bash
cd ~/fail2ban-dashboard
docker compose pull
docker compose up -d
docker image prune -f      # optional: remove the old image
```

Your data stays in the data folder. New settings are listed in [.env.example](../.env.example); compare it with your `.env` after an update.

To stay on a known version, replace `latest` in `docker-compose.yml` with a commit tag such as `sha-38cc20e`. All the tags are on the [package page](https://github.com/dean1850/fail2ban-dashboard/pkgs/container/fail2ban-dashboard).

**Upgrading from version 1:** version 2 stores its data in `DATA_PATH`, so replace `docker-compose.yml` with the new one and add the new settings from `.env.example` to your `.env`. `FAIL2BAN_LOG_DIR` and `TZ` keep working as before.

## Backups

Everything the dashboard keeps is in the data folder:

| File | What it is |
| --- | --- |
| `dashboard.db` (with `-wal` and `-shm`) | The history: bans, attempts, requests, Cloudflare events |
| `.secret_key` | Signs login sessions. Losing it only logs everyone out |
| `auth.log` | Failed logins, for fail2ban |
| `geoip/` | The location databases. Downloaded again if missing |

The simplest backup stops the container for a moment:

```bash
docker compose stop
tar czf fail2ban-dashboard-$(date +%F).tar.gz data
docker compose start
```

Or take a consistent copy of the database while it runs:

```bash
docker compose exec fail2ban-dashboard python -c "import sqlite3; s = sqlite3.connect('/data/dashboard.db'); d = sqlite3.connect('/data/backup.db'); s.backup(d); d.close()"
```

That writes `data/backup.db`. To restore, stop the container, put the backup in place as `data/dashboard.db` (delete `dashboard.db-wal` and `dashboard.db-shm`), and start it.

If you lose the database, the dashboard rebuilds what it can from fail2ban's log on the next start, including rotated logs, so only older history and the NPM and Cloudflare detail are gone.

## Troubleshooting

Start with the header lights (hover for details) and the container's log:

```bash
docker compose logs --tail 100 fail2ban-dashboard
docker compose exec fail2ban-dashboard ls -l /logs /var/run/fail2ban /npm-logs
```

| Symptom | Cause and fix |
| --- | --- |
| LOG light amber, tooltip says `/logs/fail2ban.log not found` | `FAIL2BAN_LOG_DIR` doesn't point at the folder holding `fail2ban.log`. It must be the folder, not the file. Fix it and run `docker compose up -d` |
| `docker compose up` says `Set FAIL2BAN_LOG_DIR in .env` | `.env` is missing or not in the same folder as `docker-compose.yml` |
| Times are a few hours off | `TZ` doesn't match fail2ban's. Set the same time zone in both |
| fail2ban doesn't start: `Bad value substitution` and `banaction` in its log | The LinuxServer.io image leaves these two unset. Add `banaction = iptables-multiport` and `banaction_allports = iptables-allports` under `[DEFAULT]` in `jail.local` |
| Bans show up but no failed attempts | fail2ban's log level is `NOTICE` or higher, so it doesn't write the `Found` lines. Set `loglevel = INFO` under `[Definition]` in `fail2ban.local` and restart fail2ban |
| Nothing appears although fail2ban bans | Verbosity `-vvv` or higher leaves the date off log lines. Use `VERBOSITY=-vv` or less |
| SOCKET light off: `no socket at /var/run/fail2ban/fail2ban.sock` | The socket folder isn't shared. Check `ls -l <FAIL2BAN_RUN_DIR>` on the host lists `fail2ban.sock`. For the LinuxServer.io image, fail2ban must have been recreated after adding the `/var/run/fail2ban` volume |
| No unban or ban buttons | They need both a login (`DASHBOARD_PASSWORD`) and a working socket |
| Warning: no GeoIP database is loaded | The container can't reach `download.db-ip.com`. Allow outbound HTTPS, or use your own `.mmdb` files |
| NPM light amber: `No access logs in /npm-logs` | `NPM_LOG_DIR` should be NPM's `logs` folder, the one with `proxy-host-*_access.log` files |
| CF light amber | The tooltip shows Cloudflare's error. Usually the token lacks **Zone › Analytics › Read** for that zone, or a zone ID is wrong |
| THREATS › CLOUDFLARE, or the log, says the token `isn't allowed to read them` | The token in `CF_API_TOKEN` can read events but not these rules. Add the permission it names to that token, not to fail2ban's own, see [Cloudflare firewall events](#cloudflare-firewall-events). No restart needed |
| CROWDSEC light amber: `the address in CROWDSEC_URL isn't CrowdSec's` | It points at a CrowdSec web UI or another site. Set `CROWDSEC_URL=http://crowdsec:8080`, or remove the line |
| CROWDSEC light amber: `can't find "crowdsec"` | CrowdSec isn't running, or the dashboard isn't on its Docker network: step 4 under [CrowdSec](#crowdsec) |
| CROWDSEC light amber: `no answer from …` | Nothing listens at that address. CrowdSec's port is often open to the Docker host only, so use `http://crowdsec:8080` over its Docker network |
| CROWDSEC light amber: `login refused` | `CROWDSEC_USER` and `CROWDSEC_PASSWORD` must be the `AGENT_USERNAME` and `AGENT_PASSWORD` of the CrowdSec container, not a web UI's login |
| Warning that fail2ban's bans aren't sent to CrowdSec | `CROWDSEC_SEND_BANS` needs the [CrowdSec](#crowdsec) login and fail2ban's [socket](#fail2bans-socket-live-bans-and-the-unban-button). The warning says which one is missing |
| Warning that banned IPs belong to Cloudflare, or that NPM requests show Cloudflare addresses | Your apps or NPM log Cloudflare's address instead of the visitor's. Set up real-IP, see [Behind Cloudflare](#behind-cloudflare-log-the-visitors-address-not-cloudflares) |
| EDGE light amber, or a warning that Cloudflare refused to manage IP Access Rules | The tooltip shows Cloudflare's error. Usually the token lacks **Zone › Firewall Services › Edit** (with `CF_ACCOUNT_ID`: **Account › Account Firewall Access Rules › Edit**). After fixing the token, restart the container or block an IP by hand to try again at once |
| Warning about fail2ban's own Cloudflare action | Either `CF_BLOCK` is on as well (use one), or the action's unban is fail2ban 1.1.0's or switched off. See [fail2ban's own Cloudflare action](#fail2bans-own-cloudflare-action) for each fix |
| A banned IP isn't blocked at Cloudflare | Open its card: the **Cloudflare block** section says why, for example a private or `IGNORE_IPS` address, a jail not in `CF_BLOCK_JAILS`, or Cloudflare's refusal |
| Header shows POLLING instead of LIVE | A proxy between you and the dashboard buffers the event stream. Turn off response buffering for `/api/stream`. The page still refreshes every `REFRESH_SECONDS` |
| "Too many failed attempts" at login | Wait 15 minutes, or restart the container with `docker compose restart` |
| `port is already allocated` | Something else uses 8070. Set `DASHBOARD_PORT` to a free port |

## Uninstalling

With `CROWDSEC_SEND_BANS=true`, first set it to `false` and run `docker compose up -d`, so the dashboard takes its bans out of CrowdSec. Then:

```bash
cd ~/fail2ban-dashboard
docker compose down
docker image rm ghcr.io/dean1850/fail2ban-dashboard
```

Then delete the folder, and remove the `/var/run/fail2ban` and `/remotelogs/dashboard` volumes and the `fail2ban-dashboard` jail from fail2ban if you added them.
