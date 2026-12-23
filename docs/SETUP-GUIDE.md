# Complete setup guide: from nothing to a protected home server

This guide sets up everything from scratch, one step at a time: Docker, Cloudflare, Nginx Proxy Manager, your router, fail2ban and the dashboard. It's written for beginners. If you can copy a command into a terminal and click through a web page, you can follow it.

Already running fail2ban and only want the dashboard? The shorter [deployment guide](DEPLOYMENT.md) is for you.

## Contents

1. [How it fits together](#1-how-it-fits-together)
2. [What you need, and the placeholders used here](#2-what-you-need-and-the-placeholders-used-here)
3. [Install Docker](#3-install-docker)
4. [Put your domain on Cloudflare](#4-put-your-domain-on-cloudflare)
5. [Install Nginx Proxy Manager](#5-install-nginx-proxy-manager)
6. [Set up your router: only Cloudflare may connect](#6-set-up-your-router-only-cloudflare-may-connect)
7. [Cloudflare encryption: Full (strict)](#7-cloudflare-encryption-full-strict)
8. [Install fail2ban](#8-install-fail2ban)
9. [Install the dashboard](#9-install-the-dashboard)
10. [Test that everything works](#10-test-that-everything-works)
11. [Keeping it running](#11-keeping-it-running)
12. [Troubleshooting](#12-troubleshooting)

Also: [Cloudflare's IP ranges](#cloudflares-ip-ranges) · [Already using fail2ban's own Cloudflare action?](#already-using-fail2bans-own-cloudflare-action)

---

## 1. How it fits together

```mermaid
flowchart LR
    V[Visitor] -->|https://app.example.com| CF[Cloudflare<br/>turns banned IPs away]
    CF -->|port 443, only from<br/>Cloudflare's addresses| R[Your router]
    R --> NPM[Nginx Proxy Manager]
    NPM --> APPS[Your apps]
    NPM -. access logs .-> F2B[fail2ban<br/>spots attackers]
    F2B -. bans .-> D[fail2ban-dashboard<br/>shows everything]
    D -. copies each ban .-> CF
```

- **Cloudflare** sits in front of your server. Visitors connect to Cloudflare, never straight to your home, so your home's address stays hidden.
- **Your router** forwards web traffic (port 443) to your server, but **only from Cloudflare's addresses**. Anyone who finds your home address and tries to skip Cloudflare is dropped.
- **Nginx Proxy Manager** (NPM) receives the traffic and passes each address, such as `jellyfin.example.com`, to the right app. It handles the HTTPS certificates.
- **fail2ban** reads NPM's logs and bans addresses that fail logins or probe for secret files.
- **The dashboard** shows every attacker on a map, and **copies each ban to Cloudflare**.

That last part matters. Because everything comes through Cloudflare, your server only ever sees Cloudflare's addresses connecting. A ban in your server's own firewall can't stop a visitor it never sees. Cloudflare can, so the dashboard adds a block rule there for every ban and removes it when the ban ends.

---

## 2. What you need, and the placeholders used here

**You need:**

- **A computer that stays on**, running Linux. Ubuntu Server 24.04 LTS or Debian 12 are good choices. A mini PC, an old laptop or a Raspberry Pi 4 or 5 (64-bit OS) all work. It needs a fixed address on your home network: set a DHCP reservation for it in your router.
- **A domain name**, such as `example.com`, from any registrar. About the price of a coffee a year.
- **A free Cloudflare account.**
- **Access to your router's settings**, to forward a port and add a firewall rule. Not every ISP-supplied modem can limit a port to certain addresses. See [step 6](#6-set-up-your-router-only-cloudflare-may-connect).
- **About two hours.**

**Placeholders.** Wherever you see one of these, put in your own value:

| In this guide | Means | How to find yours |
| --- | --- | --- |
| `example.com` | Your domain | You bought it |
| `app.example.com` | The address of one of your apps, for example `jellyfin.example.com` | You choose it |
| `192.168.0.10` | Your server's address on your home network | Run `hostname -I` on the server (the first address) |
| `8096` | The port your app listens on | The app's documentation (Jellyfin uses 8096) |
| `/home/you` | Your home folder on the server | Run `echo $HOME` |
| `Etc/UTC` | Your time zone | Run `timedatectl` (for example `Europe/London` or `America/New_York`) |
| `203.0.113.45` | Your home's public internet address | Search the web for "what is my IP" from a device at home |
| `paste-...-here` | A token or password you create in a step | The step tells you |

> [!TIP]
> Open a text file and keep notes as you go: your server address, Cloudflare zone ID, tokens and passwords. You'll need them in later steps. Keep that file private.

The guide puts everything in one folder per service:

```
/home/you/docker/
├── npm/                  Nginx Proxy Manager
├── fail2ban/             fail2ban
└── fail2ban-dashboard/   the dashboard
```

---

## 3. Install Docker

Docker runs each service in its own container, so nothing clutters your system and updating is one command.

Log in to your server (directly or with `ssh you@192.168.0.10`) and run Docker's official install script:

```bash
curl -fsSL https://get.docker.com -o get-docker.sh
```

```bash
sudo sh get-docker.sh
```

Let your user run Docker without `sudo`:

```bash
sudo usermod -aG docker $USER
```

**Log out and back in** so that takes effect, then check:

```bash
docker compose version
```

✅ **Check:** it prints a version such as `Docker Compose version v2.x`.

Make the folders for the next steps:

```bash
mkdir -p ~/docker/npm ~/docker/fail2ban ~/docker/fail2ban-dashboard
```

---

## 4. Put your domain on Cloudflare

### 4.1 Add your domain

1. Sign up at [dash.cloudflare.com](https://dash.cloudflare.com) and choose **Add a domain** (or **Onboard a domain**).
2. Enter `example.com` and pick the **Free** plan.
3. Cloudflare shows you two **nameservers**, such as `ada.ns.cloudflare.com`. Log in at your domain registrar, find the nameserver setting for your domain, and replace what's there with Cloudflare's two.
4. Wait for Cloudflare's email saying the domain is **active**. It's often minutes, occasionally a day.

### 4.2 Point your domain at your home

In Cloudflare, open your domain, go to **DNS › Records** and add:

| Type | Name | Content | Proxy status |
| --- | --- | --- | --- |
| `A` | `@` | `203.0.113.45` (your home's public address) | **Proxied** (orange cloud) |
| `CNAME` | `*` | `example.com` | **Proxied** (orange cloud) |

The first record is your domain itself. The second makes every name under it, such as `app.example.com`, go to the same place, so you don't need a new record for each app.

> [!IMPORTANT]
> Keep the orange cloud on. **Proxied** means visitors only ever see Cloudflare's addresses, never your home's. A grey-cloud ("DNS only") record pointing at your home gives your address away.

### 4.3 If your home address changes

Most home internet addresses change now and then. When yours does, Cloudflare must be told, or your sites stop working. A small dynamic DNS container does that for you. [cloudflare-ddns](https://github.com/favonia/cloudflare-ddns) is a popular one: give it a Cloudflare token with **Zone › DNS › Edit** and your domain, and it keeps the `A` record up to date. If your ISP gives you a fixed address, skip this.

### 4.4 Note your zone ID

On your domain's **Overview** page, the **API** section (bottom right) shows the **Zone ID**. Copy it into your notes. The dashboard needs it in [step 9](#9-install-the-dashboard).

---

## 5. Install Nginx Proxy Manager

### 5.1 Start it

Create `~/docker/npm/docker-compose.yml`:

```bash
cd ~/docker/npm
nano docker-compose.yml
```

Paste this in, change `TZ` to your time zone, then save with `Ctrl+O`, `Enter`, and exit with `Ctrl+X`:

```yaml
services:
  npm:
    image: jc21/nginx-proxy-manager:latest
    container_name: npm
    restart: unless-stopped
    ports:
      - "80:80"     # web (your home network only; not forwarded on the router)
      - "443:443"   # secure web (forwarded on the router, from Cloudflare only)
      - "81:81"     # NPM's admin page (home network only, never forward it)
    environment:
      TZ: "Etc/UTC"
    volumes:
      - ./data:/data
      - ./letsencrypt:/etc/letsencrypt
```

Start it:

```bash
docker compose up -d
```

Open `http://192.168.0.10:81` in your browser. The first start takes a minute. Create your admin account when asked. (Older versions log in with `admin@example.com` and `changeme`, then ask you to change both.)

### 5.2 Make NPM log the visitor's real address

Behind Cloudflare, every request reaches NPM from a Cloudflare address. Cloudflare puts the visitor's real address in a header called `CF-Connecting-IP`, but NPM doesn't read that header out of the box. Without this step, fail2ban would see Cloudflare in the logs instead of the attacker.

Create the file with one line in it. NPM's `data` folder belongs to root, hence `sudo`:

```bash
sudo mkdir -p ~/docker/npm/data/nginx/custom
echo 'real_ip_header CF-Connecting-IP;' | sudo tee ~/docker/npm/data/nginx/custom/server_proxy.conf
```

Check nginx accepts it, then restart NPM:

```bash
docker exec npm nginx -t
```

```bash
docker restart npm
```

✅ **Check:** `nginx -t` ends with `test is successful`.

NPM includes this file in every proxy host. It only believes the header from Cloudflare's addresses and your home network, so nobody can fake it by sending the header themselves. (If you ever added the same line to a proxy host's **Advanced** tab, remove it there, or nginx refuses to start.)

### 5.3 Get an HTTPS certificate

Cloudflare's **Full (strict)** mode, which you'll turn on in [step 7](#7-cloudflare-encryption-full-strict), only connects to your server if it has a valid certificate. Pick **one** of these two options.

<details open>
<summary><b>Option A (recommended): a free Let's Encrypt certificate, renewed automatically</b></summary>

NPM proves you own the domain by adding a temporary DNS record at Cloudflare, so no extra port needs to be open.

1. **Make a token for NPM.** In Cloudflare, click your profile icon (top right) › **Profile › API Tokens › Create Token**. Use the **Edit zone DNS** template. Under **Zone Resources** choose **Include › Specific zone › example.com**. Select **Continue to summary › Create Token** and copy the token. It's only shown once.
2. **Request the certificate.** In NPM, go to **SSL Certificates › Add SSL Certificate › Let's Encrypt**.
   - **Domain Names:** add `example.com` and `*.example.com`. The second one, a wildcard, covers every app's address.
   - Turn on **Use a DNS Challenge**, and pick **Cloudflare** as the provider.
   - In the credentials box, replace the sample token so it reads:

     ```ini
     dns_cloudflare_api_token=paste-the-npm-token-here
     ```

   - Agree to the terms and select **Save**. It takes a minute or two.

✅ **Check:** the certificate appears in the list with an expiry date about three months away. NPM renews it by itself.

</details>

<details>
<summary><b>Option B: a Cloudflare Origin Certificate, valid for up to 15 years</b></summary>

Only Cloudflare trusts this certificate. That's fine here, because every visitor comes through Cloudflare. Opening your server directly, bypassing Cloudflare, shows a browser warning.

1. In Cloudflare, go to **SSL/TLS › Origin Server › Create Certificate**.
2. Keep the defaults: **Generate private key and CSR with Cloudflare**, the hostnames `example.com` and `*.example.com`, and the longest validity. Select **Create**.
3. On your computer, paste the **Origin Certificate** into a text file named `origin.pem` and the **Private Key** into one named `origin.key`. The key is only shown once.
4. In NPM, go to **SSL Certificates › Add SSL Certificate › Custom**. Give it a name, choose `origin.key` as the **Certificate Key** and `origin.pem` as the **Certificate**, and save.

Cloudflare doesn't email you before an origin certificate expires, so note its end date somewhere.

</details>

### 5.4 Add your first app

In NPM, go to **Hosts › Proxy Hosts › Add Proxy Host**:

- **Details** tab:
  - **Domain Names:** `app.example.com`
  - **Scheme:** `http`
  - **Forward Hostname / IP:** `192.168.0.10` (the machine the app runs on)
  - **Forward Port:** `8096` (the app's port)
  - Turn on **Block Common Exploits** and **Websockets Support**.
- **SSL** tab:
  - **SSL Certificate:** the one from 5.3.
  - Turn on **Force SSL** and **HTTP/2 Support**.

Save, and repeat for each app. NPM writes a log for each proxy host, named like `proxy-host-1_access.log`, in `~/docker/npm/data/logs`. fail2ban will read those.

> [!NOTE]
> Your apps won't load from the internet yet. The router comes next.

---

## 6. Set up your router: only Cloudflare may connect

Two things to do in your router:

1. **Forward port 443** (TCP) to your server, `192.168.0.10`, port `443`. Port 443 only. Never forward 81 (NPM's admin page), 8070 (the dashboard) or 22 (SSH).
2. **Allow that port only from [Cloudflare's IP ranges](#cloudflares-ip-ranges).** Everything else is dropped.

You don't need port 80: Cloudflare connects on 443, and it redirects visitors from `http://` to `https://` itself ([step 7](#7-cloudflare-encryption-full-strict)).

> [!WARNING]
> Make sure you can still reach your server from home (your LAN) before changing firewall rules. These rules only affect traffic coming in from the internet.

### Cloudflare's IP ranges

These are the only addresses Cloudflare connects to your server from. Cloudflare publishes them at [cloudflare.com/ips](https://www.cloudflare.com/ips/). They rarely change, but check that page now and then. If the dashboard ever warns about Cloudflare addresses, check it first.

**IPv4** (15 ranges, the ones you need):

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

**IPv6** (7 ranges, only if you add an `AAAA` record):

```text
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
```

Cloudflare connects to your home using the address in your DNS record. This guide only creates an `A` (IPv4) record, so the IPv4 list is all you need.

### Example: Ubiquiti EdgeRouter (EdgeOS)

You can click through the web interface, or paste commands into the router's own command line. The commands are quicker and avoid typos.

**In the web interface:**

1. **Firewall/NAT › Port Forwarding:**
   - **WAN interface:** your internet connection (for example `pppoe0` or `eth0`). **LAN interface:** your home network (for example `switch0`).
   - **Add Rule:** Original port `443`, Protocol `TCP`, Forward-to address `192.168.0.10`, Forward-to port `443`, Description `nginx`.
   - Tick **Show advanced options** and make sure **Auto firewall** is **off**. With it on, the router opens the forwarded port to the whole internet, and the Cloudflare-only rule below does nothing.
   - Select **Apply**.
2. **Firewall/NAT › Firewall/NAT Groups › Add Group:** Name `Cloudflare`, Group Type **Network Group**, and save. Then open the group (**Actions › Config**), add each IPv4 range from the list above as a **Network**, and save again.
3. **Firewall/NAT › Firewall Policies:** on `WAN_IN`, choose **Actions › Edit Ruleset › Add New Rule**:
   - **Basic:** Description `Cloudflare to NPM`, Action **Accept**, Protocol **TCP**.
   - **Advanced:** tick **New** under State.
   - **Source:** Network Group `Cloudflare`.
   - **Destination:** Address `192.168.0.10`, Port `443`.
   - Save. Keep the rules in this order: **Allow established/related**, **Drop invalid state**, then **Cloudflare to NPM**. Select **Save Rule Order**.
4. On the **Configuration** tab of `WAN_IN`, check that the **Default action** is **Drop**.

**Or with commands.** Select **CLI** at the top right of the router's web page (or `ssh` into the router) and log in. First see which rule numbers `WAN_IN` already uses:

```text
show firewall name WAN_IN
```

The commands below use rule **30**. If 30 is already taken, change `rule 30` to an unused number in every line. Then paste:

```text
configure
set firewall group network-group Cloudflare description "Cloudflare IPv4 ranges"
set firewall group network-group Cloudflare network 173.245.48.0/20
set firewall group network-group Cloudflare network 103.21.244.0/22
set firewall group network-group Cloudflare network 103.22.200.0/22
set firewall group network-group Cloudflare network 103.31.4.0/22
set firewall group network-group Cloudflare network 141.101.64.0/18
set firewall group network-group Cloudflare network 108.162.192.0/18
set firewall group network-group Cloudflare network 190.93.240.0/20
set firewall group network-group Cloudflare network 188.114.96.0/20
set firewall group network-group Cloudflare network 197.234.240.0/22
set firewall group network-group Cloudflare network 198.41.128.0/17
set firewall group network-group Cloudflare network 162.158.0.0/15
set firewall group network-group Cloudflare network 104.16.0.0/13
set firewall group network-group Cloudflare network 104.24.0.0/14
set firewall group network-group Cloudflare network 172.64.0.0/13
set firewall group network-group Cloudflare network 131.0.72.0/22
set firewall name WAN_IN rule 30 description "Cloudflare to NPM"
set firewall name WAN_IN rule 30 action accept
set firewall name WAN_IN rule 30 protocol tcp
set firewall name WAN_IN rule 30 state new enable
set firewall name WAN_IN rule 30 source group network-group Cloudflare
set firewall name WAN_IN rule 30 destination address 192.168.0.10
set firewall name WAN_IN rule 30 destination port 443
set port-forward auto-firewall disable
commit
save
exit
```

These commands don't create the port forward itself. Add that in the web interface (step 1 above) if you haven't already.

<details>
<summary>Only if you added an <code>AAAA</code> (IPv6) record</summary>

IPv6 has no port forwarding: allow Cloudflare's IPv6 ranges straight to your server's IPv6 address in the IPv6 ruleset (often called `WANv6_IN`). Replace `2001:db8::10` with your server's IPv6 address:

```text
configure
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2400:cb00::/32
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2606:4700::/32
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2803:f800::/32
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2405:b500::/32
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2405:8100::/32
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2a06:98c0::/29
set firewall group ipv6-network-group Cloudflare6 ipv6-network 2c0f:f248::/32
set firewall ipv6-name WANv6_IN rule 30 description "Cloudflare to NPM"
set firewall ipv6-name WANv6_IN rule 30 action accept
set firewall ipv6-name WANv6_IN rule 30 protocol tcp
set firewall ipv6-name WANv6_IN rule 30 source group ipv6-network-group Cloudflare6
set firewall ipv6-name WANv6_IN rule 30 destination address 2001:db8::10
set firewall ipv6-name WANv6_IN rule 30 destination port 443
commit
save
exit
```

</details>

### Other routers

The idea is always the same: forward 443 to your server, and limit it to Cloudflare's ranges.

- **pfSense or OPNsense:** under **Firewall › Aliases**, add an alias of type **URL Table (IPs)** with the address `https://www.cloudflare.com/ips-v4`. It keeps itself up to date. Then set the **Source** of the port forward's firewall rule to that alias.
- **MikroTik:** add each range to an address list (`/ip firewall address-list add list=cloudflare address=173.245.48.0/20`, one line per range), then set `src-address-list=cloudflare` on the `dstnat` rule for port 443.
- **Other routers:** look for a **Source**, **From** or **Allowed IPs** setting on the port forward, or a firewall rule that can match source addresses or address groups.
- **ISP modems that can't do this:** many can't. Put a router of your own behind the modem, or use a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/), which needs no open port at all. With a tunnel, skip this step and the router test in step 10. Everything else in this guide still works, and blocking at Cloudflare becomes the only thing that stops a banned visitor.

---

## 7. Cloudflare encryption: Full (strict)

Cloudflare encrypts the connection from the visitor to Cloudflare. **Full (strict)** makes it encrypt the second half too, from Cloudflare to your server, and check that your server's certificate is valid. It's the safest setting. The other modes either send that second half unencrypted (**Flexible**) or accept any certificate, even a fake one (**Full**).

In Cloudflare, open your domain:

1. **SSL/TLS › Overview › Configure.** Under **Encryption mode** choose **Full (strict)**, then **Save**.
2. **SSL/TLS › Edge Certificates:**
   - Turn on **Always Use HTTPS**. Visitors typing `http://` are sent to `https://` by Cloudflare.
   - Set **Minimum TLS Version** to **TLS 1.2**.
   - Leave **HSTS** off for now. Once on, it's hard to undo if something breaks.

✅ **Check:** open `https://app.example.com`. Your app loads with a padlock in the address bar.

If you see a Cloudflare error page instead, look up its number in [Troubleshooting](#12-troubleshooting).

---

## 8. Install fail2ban

fail2ban watches NPM's logs. When an address fails to log in five times in ten minutes, or asks once for a file only attackers look for (such as `/.env` or `/.git/config`), fail2ban bans it.

### 8.1 Start it

Find your user and group IDs (usually 1000):

```bash
id
```

Create `~/docker/fail2ban/docker-compose.yml`:

```bash
cd ~/docker/fail2ban
nano docker-compose.yml
```

Paste this, and change `TZ`, `PUID`, `PGID` and the `/home/you` path:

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
      - TZ=Etc/UTC          # the same time zone everywhere
      - VERBOSITY=-vv
    volumes:
      - ./config:/config
      - ./run:/var/run/fail2ban                              # lets the dashboard talk to fail2ban
      - /home/you/docker/npm/data/logs:/remotelogs/npm:ro    # NPM's logs, read-only
    restart: unless-stopped
```

Start it once, so it creates its config folder:

```bash
docker compose up -d
```

### 8.2 Add the filters

A filter tells fail2ban what a bad line in the log looks like. These two match NPM's log format.

**Failed logins and refused requests** (`npm-auth`): any request NPM or your app answered with 401 (wrong password) or 403 (forbidden).

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/filter.d/npm-auth.local > /dev/null <<'EOF'
[Definition]
failregex = ^[^"]* (?:401|403) - [A-Z]+ \S+ \S+ "[^"]*" \[Client <HOST>\]
ignoreregex =
EOF
```

**Scanners** (`npm-scan`): requests for files that real visitors never ask for, such as `/.env`, `/.git/config` or `/wp-login.php`.

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/filter.d/npm-scan.local > /dev/null <<'EOF'
[Definition]
failregex = ^[^"]* \d{3} - [A-Z]+ \S+ \S+ "(?:[^"]*/)?(?:\.env|\.git/|\.aws/|\.ssh/|\.ht(?:access|passwd)|\.DS_Store|wp-login\.php|wp-config|xmlrpc\.php|phpmyadmin|phpMyAdmin|vendor/phpunit|cgi-bin/)[^"]*" \[Client <HOST>\]
ignoreregex =
EOF
```

> [!NOTE]
> Running WordPress? Then `wp-login.php` and `xmlrpc.php` are real pages: delete `|wp-login\.php|wp-config|xmlrpc\.php` from the scanner filter.

### 8.3 Add the jails

A jail joins a filter to a log file and says how long to ban for:

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/jail.local > /dev/null <<'EOF'
[DEFAULT]
# Never ban your home network. Add your home's public address too (separated by spaces).
ignoreip = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
bantime  = 1d
findtime = 10m
maxretry = 5
# Each time an address is banned again, the ban gets longer, up to 5 weeks
bantime.increment = true
bantime.maxtime   = 5w

[npm-auth]
enabled  = true
filter   = npm-auth
logpath  = /remotelogs/npm/proxy-host-*_access.log
port     = http,https
chain    = DOCKER-USER

[npm-scan]
enabled  = true
filter   = npm-scan
logpath  = /remotelogs/npm/proxy-host-*_access.log
port     = http,https
chain    = DOCKER-USER
maxretry = 1
bantime  = 1w
EOF
```

What the settings mean:

- **`maxretry`, `findtime`:** five failures within ten minutes earn a ban. A single scanner request is enough for `npm-scan`.
- **`bantime`:** one day for failed logins, one week for scanners, longer for repeat visitors.
- **`chain = DOCKER-USER`:** where fail2ban puts its own firewall rule. NPM runs in a Docker container with its ports published, and that traffic passes through Docker's `DOCKER-USER` chain. If you run NPM with `network_mode: host` instead, use `chain = INPUT`.

Restart fail2ban to load them:

```bash
docker restart fail2ban
```

```bash
docker exec fail2ban fail2ban-client status
```

✅ **Check:** the jail list shows `npm-auth, npm-scan`. If fail2ban doesn't answer, see [Troubleshooting](#12-troubleshooting).

You can test a filter against your real logs at any time. It lists how many lines matched:

```bash
docker exec fail2ban sh -c 'fail2ban-regex "$(ls /remotelogs/npm/proxy-host-*_access.log | head -1)" /config/fail2ban/filter.d/npm-scan.local'
```

---

## 9. Install the dashboard

### 9.1 Make a Cloudflare token for the dashboard

The dashboard reads Cloudflare's firewall events and adds and removes block rules. Give it its own token:

1. In Cloudflare: profile icon › **Profile › API Tokens › Create Token › Create Custom Token** (**Get started**).
2. **Token name:** `fail2ban-dashboard`.
3. **Permissions**, three lines (use **+ Add more** for the next one):
   - **Zone** · **Analytics** · **Read**
   - **Zone** · **Firewall Services** · **Edit**
   - **Zone** · **Zone WAF** · **Read**
4. **Zone Resources:** **Include** · **Specific zone** · `example.com`. (Or **All zones** if you'll list several domains.)
5. **Continue to summary › Create Token**, and copy the token into your notes.

### 9.2 Download and fill in the settings

```bash
cd ~/docker/fail2ban-dashboard
curl -fsSLO https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/.env.example -o .env
chmod 600 .env
nano .env
```

`.env` explains every setting. Set these (find each line and change it, or delete the `#` at its start):

```ini
FAIL2BAN_LOG_DIR=/home/you/docker/fail2ban/config/log/fail2ban
FAIL2BAN_RUN_DIR=/home/you/docker/fail2ban/run
NPM_LOG_DIR=/home/you/docker/npm/data/logs
TZ=Etc/UTC
DASHBOARD_PASSWORD=paste-a-long-password-here
CF_API_TOKEN=paste-the-dashboard-token-here
CF_ZONE_IDS=paste-your-zone-id-here
CF_BLOCK=auto
IGNORE_IPS=203.0.113.45
```

- **`TZ`** must be the same as fail2ban's.
- **`DASHBOARD_PASSWORD`** turns on the login and the ban and unban buttons.
- **`CF_BLOCK=auto`** copies every fail2ban ban to Cloudflare and removes it when the ban ends.
- **`IGNORE_IPS`** is your home's public address. The dashboard never blocks it at Cloudflare, so you can't lock yourself out. Add other addresses you trust, separated by commas.

### 9.3 Start it

```bash
docker compose up -d
```

Open `http://192.168.0.10:8070` and log in as `admin` with your password. The first start downloads the location databases and reads fail2ban's history, so give it a minute.

✅ **Check:** the lights at the top. Hover over one, or tap it, to see the details:

| Light | Should say |
| --- | --- |
| **LOG** | Reading `fail2ban.log` |
| **SOCKET** | `OK · 2 jails` |
| **GEO** | Location databases loaded |
| **NPM** | Logs found. After some visits from the internet: **visitor IPs look right** |
| **CF** | Cloudflare answered |
| **EDGE** | `auto · 0 IPs blocked in 1 zone · block` |

Keep the dashboard on your home network (don't forward port 8070). To reach it from outside, see [putting it behind Nginx Proxy Manager](DEPLOYMENT.md#putting-it-behind-nginx-proxy-manager).

For everything the dashboard shows, see the [user guide](USER-GUIDE.md).

---

## 10. Test that everything works

Use your phone **with Wi-Fi turned off**, so it connects from the internet like a stranger would.

1. **Your site works through Cloudflare.** Open `https://app.example.com` on the phone. ✅ It loads with a padlock.
2. **Nobody can skip Cloudflare.** On the phone, open `https://203.0.113.45` (your home's public address). ✅ It fails to load (it spins, then times out). If NPM answers instead, the router still accepts traffic from everyone: check the Cloudflare-only rule and **Auto firewall** in [step 6](#6-set-up-your-router-only-cloudflare-may-connect).
3. **The whole chain works: log, ban and Cloudflare block.** On the phone, open `https://app.example.com/.env`.
   - Within seconds the dashboard shows a new ban in `npm-scan`. The address is your phone's mobile address, which proves NPM logs real visitor addresses.
   - Open the ban's card: it says **⊘ BLOCKED AT CLOUDFLARE**.
   - Reload the page on the phone: Cloudflare now shows its own block page (such as **Access denied** or **Sorry, you have been blocked**) instead of your app.
   - In Cloudflare, **Security › Security rules** lists an IP access rule for that address with the note `fail2ban-dashboard: npm-scan`.
4. **Unban yourself.** On the ban's card in the dashboard, select **UNBAN** next to the jail. ✅ The Cloudflare block goes too, and the phone can open your site again.

If every step behaved like that, you're done. 🎉

---

## 11. Keeping it running

**Updates.** Every month or so, update each part:

```bash
cd ~/docker/npm && docker compose pull && docker compose up -d
```

```bash
cd ~/docker/fail2ban && docker compose pull && docker compose up -d
```

```bash
cd ~/docker/fail2ban-dashboard && docker compose pull && docker compose up -d
```

**Backups.** Back up the three folders in `~/docker`. They hold all your settings, certificates and history.

**Ubuntu updates.** `sudo apt update && sudo apt upgrade` now and then keeps the server itself patched.

**Cloudflare's ranges.** If Cloudflare ever adds a range, add it to your router too. The dashboard warns when NPM starts seeing Cloudflare addresses instead of visitors.

---

## 12. Troubleshooting

| What you see | What to check |
| --- | --- |
| Cloudflare **Error 521** or **522** (web server down, or timed out) | Cloudflare can't reach your server. Check the port forward (443 to your server), the Cloudflare-only rule, that NPM is running (`docker ps`), and that your home address in Cloudflare's `A` record is current |
| Cloudflare **Error 525** (SSL handshake failed) | The proxy host in NPM has no certificate. Choose one on its **SSL** tab |
| Cloudflare **Error 526** (invalid SSL certificate) | Full (strict) checks the certificate. Make sure the certificate covers the name (`*.example.com` covers `app.example.com` but not `a.b.example.com`) and hasn't expired |
| **Too many redirects** | Encryption mode is **Flexible** while NPM forces HTTPS. Use **Full (strict)** |
| NPM light says many clients are **Cloudflare addresses** | Step 5.2 is missing: check `server_proxy.conf` exists and restart NPM |
| `fail2ban-client status` hangs, or fail2ban keeps restarting | Run `docker logs fail2ban`. `Have not found any log file` means no proxy host exists yet, or the NPM log folder in fail2ban's compose file is wrong |
| fail2ban's log shows `iptables` errors about `DOCKER-USER` | NPM uses `network_mode: host`: set `chain = INPUT` in both jails |
| **EDGE** light is amber | Hover over it for Cloudflare's message. Usually the token lacks **Zone › Firewall Services › Edit** |
| A ban shows up but isn't blocked at Cloudflare | Open the IP's card: its **Cloudflare block** section says why (for example the address is in `IGNORE_IPS`) |
| Times in the dashboard are hours off | `TZ` differs between fail2ban and the dashboard |
| You banned yourself | Unban from the dashboard, or run `docker exec fail2ban fail2ban-client unban 203.0.113.45`. Add your address to `ignoreip` and `IGNORE_IPS` |

More dashboard problems are covered in the [deployment guide's troubleshooting](DEPLOYMENT.md#troubleshooting).

---

## Already using fail2ban's own Cloudflare action?

fail2ban comes with its own Cloudflare action, `cloudflare-token`. If a jail's `action =` line in your `jail.local` includes it, fail2ban already copies that jail's bans to Cloudflare. Its token and zone ID are usually in `action.d/cloudflare-token.local`. Nothing on this page changes that file.

You can keep using it, or let the dashboard do the job instead (`CF_BLOCK`). Use one, not both.

**Is your unban the broken one?** fail2ban 1.1.0's own copy of the action has a bug. When it lifts a ban, its search for the rule isn't filtered, so it deletes the first rule in your Cloudflare list, which can belong to another address or be one you made yourself. fail2ban 1.1.1 fixes it. The LinuxServer.io image replaces the action with its own copy, which already has the fix. The dashboard reads the action's unban over fail2ban's socket and shows a warning if yours is the broken one or is switched off.

### Keep fail2ban's action

Add one small file next to your token file. With it:

- **Unbanning removes that address's rule, and nothing else.** That includes pressing **UNBAN** in the dashboard. It only deletes a rule whose note is that jail's (`Fail2Ban <jail>`), so a rule you made yourself for the same address stays. It works the same for IPv6 addresses. (The stock action's IPv6 search uses a filter that Cloudflare's API documentation doesn't list.)
- **Restarts leave your Cloudflare rules alone.** Normally fail2ban lifts every ban when it stops, which deletes every rule, then adds them all back when it starts. With many long or permanent bans that's a lot of requests, and Cloudflare limits how many it accepts. With the file, fail2ban leaves the rules in place when it stops, and sends the bans again when it starts. Cloudflare ignores any it already has.

1. Create the file. Copy the whole block, from `docker` to the final `EOF`:

   ```bash
   docker exec -i fail2ban sh -c 'mkdir -p /config/fail2ban/action.d/cloudflare-token.d && cat > /config/fail2ban/action.d/cloudflare-token.d/dashboard-unban.local' <<'EOF'
   [Definition]
   # From the fail2ban-dashboard setup guide. Your token and zone stay in cloudflare-token.local.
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

### Or switch to the dashboard's blocking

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

4. Set up the dashboard's blocking: the token permission in [9.1](#91-make-a-cloudflare-token-for-the-dashboard), and `CF_BLOCK=auto` and `IGNORE_IPS` in [9.2](#92-download-and-fill-in-the-settings). Then run `docker compose up -d` in the dashboard's folder.

When fail2ban lets go of the action, its normal unban deletes the rules it made. The dashboard then adds its own for every address that is still banned, within ten minutes. If you added the file in step 1, fail2ban's rules stay instead (their note reads `Fail2Ban <jail>`). The dashboard never changes rules it didn't make, and its IP card labels them **made by fail2ban's own Cloudflare action**. Delete them in Cloudflare when you're ready, and the dashboard adds its own in their place.

If the dashboard warned about fail2ban 1.1.0's unban, also check **Security › Security rules** for rules of your own that it may have deleted earlier, and add back any that are missing.
