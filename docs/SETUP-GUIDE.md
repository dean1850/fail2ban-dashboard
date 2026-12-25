# Setup guide: from an empty server to a protected one

This guide builds everything from scratch, one step at a time. You don't need to know any of it beforehand: if you can copy a command and click through a web page, you can follow it.

At the end you have:

- **Your apps on the internet** under your own name, such as `https://app.example.com`, with the padlock in the address bar.
- **Your home's internet address hidden**, and your router closed to everyone but Cloudflare.
- **Attackers banned within seconds**, and turned away before they reach your home.
- **A dashboard** that shows who tried, where they came from and what they were after.

![The dashboard: a world map with a dot for every attacker, a live feed and today's figures](images/map.webp)

**Time:** about two hours. You can stop after any step and carry on another day. **Cost:** only the domain name, roughly 10 dollars a year.

> [!NOTE]
> Already running fail2ban and only want the dashboard? The [deployment guide](DEPLOYMENT.md) is shorter.

*Last checked in December 2026: all the programs were set up with exactly these files, in their current versions, and the steps on Cloudflare's website follow its current help pages. If a button has moved since, look for the nearest match.*

## Contents

**Understand it**

1. [How it works](#1-how-it-works)
2. [Before you start](#2-before-you-start)

**Build it**

3. [Install Docker](#3-install-docker) (10 minutes)
4. [Put your domain on Cloudflare](#4-put-your-domain-on-cloudflare) (20 minutes, plus some waiting)
5. [Install Nginx Proxy Manager](#5-install-nginx-proxy-manager) (20 minutes)
6. [Set up your router: only Cloudflare may connect](#6-set-up-your-router-only-cloudflare-may-connect) (20 minutes)
7. [Cloudflare encryption: Full (strict)](#7-cloudflare-encryption-full-strict) (5 minutes)
8. [Install fail2ban](#8-install-fail2ban) (15 minutes)
9. [Install the dashboard](#9-install-the-dashboard) (15 minutes)
10. [Test that everything works](#10-test-that-everything-works) (5 minutes)
11. [Optional: add CrowdSec](#11-optional-add-crowdsec) (15 minutes)

**Live with it**

12. [Looking after it](#12-looking-after-it): adding another app, updates, backups
13. [When something doesn't work](#13-when-something-doesnt-work)
14. [Common questions](#14-common-questions)

---

## 1. How it works

Put anything on the internet and strangers soon start trying the door. Most are programs that guess passwords and look for files left open by mistake, day and night, at every address there is. This setup notices them and has Cloudflare turn them away.

```mermaid
flowchart TB
    V([Visitor]) --> CF["Cloudflare<br/>turns blocked addresses away"]
    CF -->|only Cloudflare gets in| R["Your router"]
    R --> NPM["Nginx Proxy Manager<br/>passes visitors on and keeps a log"]
    NPM --> APPS["Your apps"]
    NPM -. log .-> F2B["fail2ban<br/>spots attackers and bans them"]
    F2B -. ban .-> D["The dashboard<br/>shows it all"]
    D -. block this address .-> CF
```

**When someone visits your app:**

1. Their browser connects to **Cloudflare**, which stands in front of your home like a doorman. Is their address on the blocked list? Then they get an error page, and that's the end of it.
2. Otherwise Cloudflare passes the request on to your home. **Your router** lets it in because it comes from Cloudflare. Anyone who tries to go around Cloudflare is ignored.
3. **Nginx Proxy Manager** (NPM) looks at the name they asked for, such as `app.example.com`, and hands the request to the right app. It also writes one line in its log: who asked, for what, and how it went.

**When that someone is an attacker:**

1. **fail2ban** reads the log as it is written. Five wrong passwords in ten minutes, or one request for a file only an attacker looks for, and it bans the address.
2. **The dashboard** sees the ban and adds a block rule for that address at Cloudflare. From now on they are stopped at the door. When the ban ends, the rule goes too.

**CrowdSec** is an optional second guard. It reads the same log for patterns fail2ban doesn't look for, such as someone trying one page after another that doesn't exist, and hands what it finds to fail2ban. If you like, it gets fail2ban's bans in return ([step 11.5](#115-optional-pass-fail2bans-bans-on-to-crowdsec)).

### Why block at Cloudflare and not only at home?

Your server only ever gets connections from Cloudflare. A ban in your server's own firewall waits for the attacker's address to connect, and it never does. Cloudflare is the one that meets the attacker, so that's where the block has to be.

### Whose address do you see?

A fair question: if your router only lets Cloudflare in, doesn't every visitor look like Cloudflare?

| Who | Is connected to | Knows the visitor's real address? |
| --- | --- | --- |
| **Cloudflare** | the visitor | Yes |
| **Your router** | Cloudflare | No, and it doesn't need to. It only checks that the connection is Cloudflare's |
| **NPM** | Cloudflare | Yes. Cloudflare writes it on every request, in a field called `CF-Connecting-IP`, and [step 5](#51-start-it) tells NPM to use it |
| **fail2ban, CrowdSec and the dashboard** | nobody: they read NPM's log | Yes |

So the address, the country and the **network** you see in the dashboard are the **visitor's**, not Cloudflare's. If NPM ever starts logging Cloudflare's addresses instead, the dashboard warns you.

The network is the provider that address belongs to. For an attacker that is usually one of these:

- **A hosting company**, such as Google Cloud, Microsoft or one you have never heard of. The attacker rents a server there, or broke into someone else's. The company itself isn't attacking you, and most of them act on abuse reports.
- **A home or mobile provider:** somebody's infected computer or camera, or a real person. Sometimes that's you, on your phone, with an old password.
- **A VPN**, which hides where the person really is.

It tells you where the attack came from on the internet, not who is behind it.

### Words you'll meet

| Word | What it means |
| --- | --- |
| **IP address** | The number of a device on a network, like a phone number. `192.168.0.10` only works inside your home, `203.0.113.45` works everywhere |
| **Domain** | A name you buy, such as `example.com`. You can put any word in front: `app.example.com` |
| **DNS record** | A line in the internet's phone book: "this name is at that address" |
| **Proxied** (orange cloud) | Cloudflare gives visitors its own address instead of yours |
| **Port** | A numbered door on a computer. Secure websites use door 443 |
| **Port forward** | A router setting: "what arrives at door 443 goes to this computer" |
| **Reverse proxy** | A program that receives all web visitors and passes each to the right app. NPM is one |
| **Certificate** | What gives a website its padlock |
| **Docker, container** | A way to run a program in its own box, so it's easy to add, update and remove |
| **Token** | A password for a program, limited to the few things you allow |
| **Ban** | An address is refused for a while |
| **Jail** | fail2ban's word for one rule: which log to watch, what counts as an attack and how long to ban |
| **Zone** | Cloudflare's word for one of your domains |

---

## 2. Before you start

### What you need

- [ ] **A computer that stays on**, with a current Ubuntu Server or Debian. A mini PC, an old laptop or a Raspberry Pi 4 or 5 (64-bit) is plenty. Give it a fixed address on your home network: look for "DHCP reservation" or "static lease" in your router.
- [ ] **An app on it that already works at home**, for example Jellyfin at `http://192.168.0.10:8096`. No app yet? [Step 3](#3-install-docker) has a test page you can use.
- [ ] **A domain name**, ideally one you don't use for anything else yet. No domain yet? [Buy it from Cloudflare itself](https://developers.cloudflare.com/registrar/get-started/register-domain/) and half of step 4 is done for you.
- [ ] **A free [Cloudflare](https://dash.cloudflare.com) account.**
- [ ] **The login of your router.**
- [ ] **An internet address of your own.** Check this first: without one, a port forward can't work.

To check your address, search the web for "what is my IP" on a device at home, and compare it with the address your router shows for its internet connection (often called **WAN** or **Internet**).

- **The same?** Good, go on.
- **The router's starts with `192.168.` or `10.`?** There is probably another router in front of it, usually your provider's box. Set that box to "bridge mode", or ask your provider to.
- **Something else, often `100.64` to `100.127`?** Your provider shares one address between several homes. Ask for a public IPv4 address, or use a [Cloudflare Tunnel](#if-your-router-cant-do-this).

### Your own values

The guide uses example values. Wherever you see one, put in your own:

| In this guide | Means | How to find yours |
| --- | --- | --- |
| `example.com` | Your domain | You bought it |
| `app.example.com` | The name for your first app | You choose the first word, for example `jellyfin.example.com` |
| `192.168.0.10` | Your server's address at home | Run `hostname -I` on the server and take the first one |
| `8096` | The port your app uses | It's in the address you open at home, after the colon |
| `203.0.113.45` | Your home's internet address | "What is my IP", as above |
| `Etc/UTC` | Your time zone | Run `timedatectl`. It looks like `Europe/London` or `America/New_York` |
| `paste-...-here` | A password or token you make along the way | The step tells you |

Keep yours together in a private note, ideally in a password manager. You can copy this:

```text
My domain:
Name of my first app:
My server's address at home:
The app's port:
My home's internet address:
My time zone:

Cloudflare zone ID:            (step 4)
Cloudflare DNS token:          (step 4)
Cloudflare dashboard token:    (step 9)
Dashboard password:            (step 9)
CrowdSec password:             (step 11)
```

> [!CAUTION]
> Tokens and passwords are keys to your home. Don't post them anywhere, not even in a screenshot when you ask for help. If one slips out, make a new one and delete the old one.

### Three things about the terminal

Most steps have commands to paste into your server's terminal. From another computer, open **Terminal** (it comes with Windows, macOS and Linux) and type `ssh you@192.168.0.10`, with your own user name.

- **Copying:** point at a grey box on this page and press the copy button in its top right corner. Paste into the terminal with a right-click or `Ctrl+Shift+V` (`Cmd+V` on a Mac), then press `Enter`.
- **Editing a file:** `nano somefile` opens it. Paste or type, press `Ctrl+O` and `Enter` to save, then `Ctrl+X` to leave.
- **`sudo`** in front of a command runs it as administrator. It may ask for your password, and shows nothing while you type it. That's normal.

<details>
<summary><b>Do you use Dockhand, Portainer or another web page to manage Docker?</b></summary>

You can. Every `docker-compose.yml` in this guide becomes a **stack**, with the same contents and the name of its folder (`npm`, `fail2ban`, `fail2ban-dashboard`, `crowdsec`). Two things to change:

- **Write folders in full.** `./data` and `../npm/data/logs` mean "next to this file", and a web page may look somewhere else. Write `/home/you/docker/npm/data` and `/home/you/docker/npm/data/logs` instead, with your own user name. The same goes for the folders in `.env`.
- **A `.env` file** goes into the stack's environment variables (`.env`) box. In Portainer also change `env_file: .env` to `env_file: stack.env`.

Commands that start with `docker exec` or `sudo` still need the server's terminal.

</details>

---

## 3. Install Docker

*10 minutes. Docker runs every part of this setup, so nothing clutters your server and updating is one command.*

1. Get the two small tools this guide uses, then Docker with its official install script:

   ```bash
   sudo apt update && sudo apt install -y curl nano
   ```

   ```bash
   curl -fsSL https://get.docker.com -o get-docker.sh
   ```

   ```bash
   sudo sh get-docker.sh
   ```

2. Allow your user to run Docker without `sudo`:

   ```bash
   sudo usermod -aG docker $USER
   ```

3. **Log out and log in again**, or that last command has no effect. Then make a folder for each part:

   ```bash
   mkdir -p ~/docker/npm ~/docker/fail2ban ~/docker/fail2ban-dashboard ~/docker/crowdsec/bans
   ```

✅ **Check:** this prints `Hello from Docker!`

```bash
docker run --rm hello-world
```

**"Permission denied"?** You haven't logged out and in again since step 2.

<details>
<summary><b>No app to put online yet? Start this test page</b></summary>

```bash
docker run -d --name test-page --restart unless-stopped -p 8096:80 nginx:alpine
```

Open `http://192.168.0.10:8096` on a device at home: it says "Welcome to nginx!". Use it as your app in this guide, and remove it later with `docker rm -f test-page`.

</details>

---

## 4. Put your domain on Cloudflare

*20 minutes, plus up to a day of waiting for the domain to move. From now on, visitors meet Cloudflare instead of your home.*

### 4.1 Add your domain

Bought your domain from Cloudflare? It's already there: go on to 4.2.

1. Sign up at [dash.cloudflare.com](https://dash.cloudflare.com). When it offers two-factor login, turn it on: whoever gets into this account controls your domain. Then select **Onboard a domain**.
2. Enter `example.com`, continue, and choose the **Free** plan.
3. Cloudflare lists the DNS records it found. Continue: you'll set the right ones in 4.2. (Do you already use this domain, for example for email? First compare the list with your old provider's and add what's missing, or your email stops.)
4. Cloudflare shows you two **nameservers**, such as `ada.ns.cloudflare.com`. Log in where you bought the domain, find its nameserver setting, and replace what's there with Cloudflare's two. If **DNSSEC** is on there, turn it off first.
5. Wait for Cloudflare's email saying your domain is active. It's often minutes, sometimes a day.

### 4.2 Point your domain at your home

Open your domain in Cloudflare and go to **DNS › Records**. Select **Add record** twice, for these two:

| Type | Name | Points to | Proxy status |
| --- | --- | --- | --- |
| `A` | `@` | `203.0.113.45` (your home's internet address) | **Proxied** (orange cloud) |
| `CNAME` | `*` | `example.com` | **Proxied** (orange cloud) |

The first is your domain itself. The second covers every name in front of it, such as `app.example.com`, so you never have to come back here for a new app.

Is there already an `A` record for your domain, often for a parking page? Edit that one instead of adding a second.

> [!IMPORTANT]
> The cloud must be orange. A grey one ("DNS only") tells the whole world your home's address.

### 4.3 Make a DNS token

A **token** lets a program do a few things in your Cloudflare account and nothing else. This one may only change your DNS records. You'll use it twice: to keep your home's address up to date (4.4) and to get a certificate (step 5).

1. Select your profile icon (top right) › **Settings**. In the window that opens, under **User settings**, go to **API credentials › API tokens**.
2. Select **Create token** and name it `dns`.
3. Under **Policies**, choose the template **Edit Zone DNS**, and set it to **your domain** rather than all of them.
4. Leave **Token expiration** at **No expiration**. Otherwise things quietly stop working on that day.
5. Select **Continue to summary**. It should list `DNS: Edit` for your domain and nothing more. Select **Create token**.
6. Copy the token into your notes now. Cloudflare shows it only once.

### 4.4 If your home's address changes

Most home connections get a new internet address now and then, and your apps would stop working until you change the `A` record. This small program checks every five minutes and changes it for you. Skip it if your provider gave you a fixed address.

```bash
mkdir -p ~/docker/ddns && cd ~/docker/ddns
nano docker-compose.yml
```

Paste this, with your own domain and token:

```yaml
services:
  ddns:
    image: favonia/cloudflare-ddns:1
    container_name: ddns
    restart: unless-stopped
    user: "1000:1000"        # it needs no special rights
    read_only: true
    cap_drop: [all]
    environment:
      - CLOUDFLARE_API_TOKEN=paste-the-dns-token-here
      - DOMAINS=example.com
      - PROXIED=true
      - IP6_PROVIDER=none    # this guide uses IPv4 only
```

```bash
docker compose up -d
```

✅ **Check:** `docker logs ddns` shows your home's internet address after `Detected IPv4 address`, and no errors.

### 4.5 Note your zone ID

On your domain's **Overview** page, scroll to the **API** section near the bottom and copy the **Zone ID** into your notes. The dashboard needs it in step 9.

---

## 5. Install Nginx Proxy Manager

*20 minutes. NPM receives every visitor, gives your apps their padlock, and keeps the log that everything else reads.*

### 5.1 Start it

First, one small file:

```bash
cd ~/docker/npm
mkdir -p data/nginx/custom
echo 'real_ip_header CF-Connecting-IP;' > data/nginx/custom/server_proxy.conf
```

That one line tells NPM to log the **visitor's** address, which Cloudflare sends along with each request. Without it, NPM logs Cloudflare's own address, and fail2ban would ban Cloudflare instead of the attacker. Visitors can't fake it: Cloudflare always fills in the real one, and [step 6](#6-set-up-your-router-only-cloudflare-may-connect) makes sure that everyone comes through Cloudflare.

Now NPM itself:

```bash
nano docker-compose.yml
```

Paste this, and change `Etc/UTC` to your time zone:

```yaml
services:
  npm:
    image: jc21/nginx-proxy-manager:latest
    container_name: npm
    restart: unless-stopped
    ports:
      - "443:443"   # secure web: the only door your router will open
      - "80:80"     # plain web, at home only
      - "81:81"     # NPM's own settings page, at home only
    environment:
      TZ: "Etc/UTC"
    volumes:
      - ./data:/data
      - ./letsencrypt:/etc/letsencrypt
```

```bash
docker compose up -d
```

✅ **Check:** after a minute, `http://192.168.0.10:81` opens on a device at home and welcomes you. Fill in your name, your email address and a new password, and select **Save**. This account only exists on your server.

### 5.2 Get a certificate

The certificate gives your apps their padlock. It's also how Cloudflare can tell that it's really talking to your server.

In NPM, go to **Certificates › Add Certificate › Let's Encrypt via DNS** and fill in the form like this:

<img src="images/npm-certificate.webp" width="420" alt="The Add Let's Encrypt via DNS form: example.com and *.example.com, provider Cloudflare, and the token line in the credentials box">

1. **Domain Names:** type `example.com` and press `Enter`, then `*.example.com` and `Enter`. The one with the star covers every app.
2. **DNS Provider:** Cloudflare.
3. **Credentials File Content:** replace everything after the `=` with your DNS token from [step 4.3](#43-make-a-dns-token). That's all the orange note above it is about.
4. Leave the rest as it is and select **Save**. It takes a minute or two.

✅ **Check:** the certificate is in the list and expires in about three months. NPM renews it by itself.

**An error instead?** Either the token isn't right, or your domain isn't active at Cloudflare yet ([step 4.1](#41-add-your-domain)).

<details>
<summary><b>Another way: a Cloudflare Origin Certificate, valid for up to 15 years</b></summary>

Only Cloudflare trusts this kind. That's fine, because every visitor comes through Cloudflare.

1. In Cloudflare, open your domain and go to **SSL/TLS › Origin Server**. On **Origin Certificates**, select **Create Certificate**.
2. Keep **Generate private key and CSR with Cloudflare**, the names `example.com` and `*.example.com`, and the longest validity. Select **Create**.
3. Copy the **Origin Certificate** into a text file named `origin.pem` and the **Private Key** into one named `origin.key`. The key is shown only once.
4. In NPM, go to **Certificates › Add Certificate › Custom Certificate**. Give it a name, choose `origin.key` as **Certificate Key** and `origin.pem` as **Certificate**, and select **Save**.

Write down when it expires: Cloudflare doesn't remind you.

</details>

### 5.3 Add your first app

In NPM, go to **Hosts › Proxy Hosts › Add Proxy Host**. Fill in the **Details** tab, then the **SSL** tab, and select **Save** once at the end:

![The Add Proxy Host form: the Details tab on the left, the SSL tab on the right](images/npm-proxy-host.webp)

- **Domain Names:** the name you want for this app, then press `Enter`.
- **Forward Hostname / IP** and **Forward Port:** where the app is at home. If you open it at `http://192.168.0.10:8096`, that's `192.168.0.10` and `8096`.
- **SSL Certificate:** the one you just made.
- **Switches:** turn on the ones that are green in the picture.

✅ **Check:** the app is in the list as **Online**. This command asks NPM for it on the server itself:

```bash
curl -sk -o /dev/null -w '%{http_code}\n' --resolve app.example.com:443:127.0.0.1 https://app.example.com/
```

- `200`, `301`, `302` or `401`: NPM reached your app.
- `502` or `504`: NPM can't reach it. Check the address and the port.
- `400`: the app is there but doesn't trust NPM yet. Home Assistant does this, for example. Look for "reverse proxy" or "trusted proxies" in the app's documentation.

From now on NPM keeps a log for each app, in `~/docker/npm/data/logs`.

---

## 6. Set up your router: only Cloudflare may connect

*20 minutes. This opens the one door your visitors need, and only for Cloudflare.*

Your router needs two settings:

1. **Forward port 443** (TCP) to your server, `192.168.0.10`, port `443`.
2. **Accept it only from [Cloudflare's addresses](#cloudflares-ip-ranges).** Everyone else is ignored.

Forward no other port for this. Not 81 (NPM's settings page), not 8070 (the dashboard) and not 22 (your server's login).

| Your router | Where to go |
| --- | --- |
| Ubiquiti EdgeRouter | [The steps, one by one](#ubiquiti-edgerouter) |
| pfSense, OPNsense, UniFi, MikroTik | [The short version](#other-routers) |
| Your provider's box, or a simple home router | [If your router can't do this](#if-your-router-cant-do-this) |

### Cloudflare's IP ranges

These are the only addresses Cloudflare connects to your home from. Cloudflare publishes them at [cloudflare.com/ips](https://www.cloudflare.com/ips/) and rarely changes them.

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

<details>
<summary><b>IPv6</b> (7 ranges, only if you added an <code>AAAA</code> record yourself)</summary>

```text
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
```

Cloudflare reaches your home over the address in your DNS record. This guide makes an `A` record, which is IPv4, so you don't need these.

</details>

### Ubiquiti EdgeRouter

<details>
<summary><b>Show the steps</b></summary>

**First forward the port**, in the router's web page:

1. Go to **Firewall/NAT › Port Forwarding**.
2. **WAN interface:** your internet connection (for example `pppoe0` or `eth0`). **LAN interface:** your home network (for example `switch0`).
3. Tick **Show advanced options** and turn **Auto firewall** **off**. When it's on, the router opens the port to the whole internet, whatever your other rules say.
4. Select **Add Rule:** Original port `443`, Protocol `TCP`, Forward-to address `192.168.0.10`, Forward-to port `443`, Description `nginx`.
5. Select **Apply**.

Already forwarding other ports? With **Auto firewall** off, each of them needs its own accept rule in `WAN_IN`.

**Then allow only Cloudflare.** Commands are quicker here and avoid typing mistakes. Select **CLI** at the top right of the router's web page, log in, and see which rule numbers are taken:

```text
show firewall name WAN_IN
```

The commands below use rule **30**. If that's taken, use a free number in every line. Change `192.168.0.10` to your server's address, then paste them all:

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

✅ **Check:** back in the web page, go to **Firewall/NAT › Firewall Policies** and open `WAN_IN` with **Actions › Edit Ruleset**:

- **Rules** lists `Cloudflare to NPM` with action **accept**, next to the router's own **Allow established/related** and **Drop invalid state**.
- **Configuration** shows **Default action: Drop**. This is what turns everyone else away. If it says Accept, change it and save.

**Prefer to click?** Make the group under **Firewall/NAT Groups › Add Group** (name `Cloudflare`, type **Network Group**, one **Network** per range). Then on `WAN_IN` use **Add New Rule**: Action **Accept** and Protocol **TCP** on the Basic tab, State **New** on Advanced, Network Group `Cloudflare` on Source, and address `192.168.0.10` with port `443` on Destination.

<details>
<summary>Only if you added an <code>AAAA</code> (IPv6) record</summary>

IPv6 has no port forwarding: allow Cloudflare's IPv6 ranges straight to your server's IPv6 address, in the IPv6 rules (often called `WANv6_IN`). Replace `2001:db8::10` with your server's IPv6 address:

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

</details>

### Other routers

- **pfSense or OPNsense:** under **Firewall › Aliases**, add an alias of type **URL Table (IPs)** with the address `https://www.cloudflare.com/ips-v4`. It keeps itself up to date. Choose that alias as the **Source** of the port forward's firewall rule.
- **UniFi:** make a list with Cloudflare's IPv4 ranges, and choose it as the source of the port forward instead of "Any".
- **MikroTik:** add each range to an address list (`/ip firewall address-list add list=cloudflare address=173.245.48.0/20`, one line per range), then set `src-address-list=cloudflare` on the `dstnat` rule for port 443.
- **Any other:** look for **Source**, **From** or **Allowed IPs** in the port forward's settings.

### If your router can't do this

Many simple routers can forward a port but can't limit it. There are two good ways out.

**Let NPM do the checking.** Forward port 443 on the router, then have NPM hang up on everyone who didn't come through Cloudflare or from your home network. Paste both blocks on the server:

```bash
cd ~/docker/npm
sudo tee data/nginx/custom/http_top.conf > /dev/null <<'EOF'
# 1 = this connection comes from your home network or from Cloudflare
geo $realip_remote_addr $came_through_cloudflare {
    default 0;
    127.0.0.0/8 1;
    10.0.0.0/8 1;
    172.16.0.0/12 1;
    192.168.0.0/16 1;
    173.245.48.0/20 1;
    103.21.244.0/22 1;
    103.22.200.0/22 1;
    103.31.4.0/22 1;
    141.101.64.0/18 1;
    108.162.192.0/18 1;
    190.93.240.0/20 1;
    188.114.96.0/20 1;
    197.234.240.0/22 1;
    198.41.128.0/17 1;
    162.158.0.0/15 1;
    104.16.0.0/13 1;
    104.24.0.0/14 1;
    172.64.0.0/13 1;
    131.0.72.0/22 1;
}
EOF
```

```bash
sudo tee data/nginx/custom/server_proxy.conf > /dev/null <<'EOF'
real_ip_header CF-Connecting-IP;
if ($came_through_cloudflare = 0) { return 444; }
EOF
docker exec npm nginx -t && docker restart npm
```

✅ **Check:** the last lines are `test is successful` and `npm`.

**Or use a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/).** A small program on your server calls Cloudflare, so no port has to be open at all. It also works when your provider shares one address between homes. Point the tunnel at NPM (`https://192.168.0.10:443`) and not straight at your apps, or there is no log to spot attackers in. Then skip the rest of this step, and test 2 in [step 10](#10-test-that-everything-works).

---

## 7. Cloudflare encryption: Full (strict)

*5 minutes. This encrypts both halves of the journey: from the visitor to Cloudflare, and from Cloudflare to you.*

In Cloudflare, open your domain:

1. Go to **SSL/TLS › Overview** and select **Configure**. Under **Encryption mode** choose **Full (strict)**, then select **Save**.
2. Go to **SSL/TLS › Edge Certificates**. Turn on **Always Use HTTPS**, and set **Minimum TLS Version** to **TLS 1.2**.

**Strict** means Cloudflare also checks your certificate, so nobody can pretend to be your server. Leave **HSTS** off for now: browsers remember it for months, which makes a mistake hard to undo.

✅ **Check:** turn off Wi-Fi on your phone and open `https://app.example.com`. Your app appears, with a padlock. 🎉

**An error page with a number?** Look it up in [step 13](#13-when-something-doesnt-work).

---

## 8. Install fail2ban

*15 minutes. fail2ban reads NPM's log and bans attackers.*

### 8.1 Start it

```bash
cd ~/docker/fail2ban
nano docker-compose.yml
```

Paste this, and change `Etc/UTC` to your time zone:

```yaml
services:
  fail2ban:
    image: lscr.io/linuxserver/fail2ban:latest
    container_name: fail2ban
    restart: unless-stopped
    network_mode: host         # so it can set firewall rules on your server
    cap_add:
      - NET_ADMIN
      - NET_RAW
    environment:
      - PUID=1000              # your user: run "id" if you're not sure it's 1000
      - PGID=1000
      - TZ=Etc/UTC
    volumes:
      - ./config:/config
      - ./run:/var/run/fail2ban                    # the dashboard talks to fail2ban through this
      - ../npm/data/logs:/remotelogs/npm:ro        # NPM's log, read-only
      - ../crowdsec/bans:/remotelogs/crowdsec:ro   # stays empty unless you add CrowdSec
```

```bash
docker compose up -d
```

### 8.2 Say what an attack looks like

A **filter** describes what fail2ban should look for in the log. You need two.

**Wrong passwords** (`npm-auth`): requests that got the answer 401 (wrong password) or 403 (not allowed).

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/filter.d/npm-auth.local > /dev/null <<'EOF'
[Definition]
failregex = ^[^"]* (?:401|403) - [A-Z]+ \S+ \S+ "[^"]*" \[Client <HOST>\]
ignoreregex =
EOF
```

**Snooping** (`npm-scan`): requests for files no real visitor asks for, such as `/.env` or `/wp-login.php`.

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/filter.d/npm-scan.local > /dev/null <<'EOF'
[Definition]
failregex = ^[^"]* \d{3} - [A-Z]+ \S+ \S+ "(?:[^"]*/)?(?:\.env|\.git/|\.aws/|\.ssh/|\.ht(?:access|passwd)|\.DS_Store|wp-login\.php|wp-config|xmlrpc\.php|phpmyadmin|phpMyAdmin|vendor/phpunit|cgi-bin/)[^"]*" \[Client <HOST>\]
ignoreregex =
EOF
```

Do you run WordPress? Then `wp-login.php` and `xmlrpc.php` are real pages: delete `|wp-login\.php|wp-config|xmlrpc\.php` from that long line first.

### 8.3 Say what to do about it

A **jail** connects a filter to a log and says how long to ban. Paste this as it is:

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/jail.local > /dev/null <<'EOF'
[DEFAULT]
banaction = iptables-multiport
banaction_allports = iptables-allports
# Never banned: your home network and your home's internet address
ignoreip = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 203.0.113.45

# 5 failures within 10 minutes = banned for a day
maxretry = 5
findtime = 10m
bantime  = 1d
# Whoever comes back is banned for longer each time, up to 5 weeks
bantime.increment = true
bantime.maxtime   = 5w

[npm-auth]
enabled  = true
filter   = npm-auth
logpath  = /remotelogs/npm/proxy-host-*_access.log
port     = http,https
chain    = DOCKER-USER

# One request for a secret file is enough: banned for a week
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

Then open it and change `203.0.113.45` to your home's internet address, so a typing mistake at home never locks you out:

```bash
sudo nano ~/docker/fail2ban/config/fail2ban/jail.local
```

Restart fail2ban so it reads the new files, and ask it for its jails:

```bash
docker restart fail2ban && sleep 10 && docker exec fail2ban fail2ban-client status
```

✅ **Check:** the last line says `Jail list: npm-auth, npm-scan`.

**"Failed to access socket"?** Run `docker logs --tail 30 fail2ban` and look for the line that says `ERROR`:

- `Have not found any log file`: NPM has no app yet. Do [step 5.3](#53-add-your-first-app) first.
- Anything else: something went missing while pasting. Paste the three blocks of 8.2 and 8.3 again.

---

## 9. Install the dashboard

*15 minutes. The dashboard shows every attacker and copies each ban to Cloudflare.*

### 9.1 Make a token for the dashboard

This is a second Cloudflare token, which may read your firewall events and change your block rules.

1. In Cloudflare, go to the same place as in [step 4.3](#43-make-a-dns-token): profile icon › **Settings** › **User settings** › **API credentials › API tokens**. Select **Create token**.
2. Name it `fail2ban-dashboard`.
3. Under **Policies**, select **Start from scratch › Start with a Zone policy**, and choose **your domain**.
4. Set these three permissions and leave all others alone:

   | Permission | Level | So the dashboard can |
   | --- | --- | --- |
   | **Analytics** | Read | show what Cloudflare blocked |
   | **Firewall Services** | Edit | add and remove block rules |
   | **Zone WAF** | Read | list your own firewall rules |

5. Leave **Token expiration** at **No expiration** and select **Continue to summary**. It should list `Analytics: Read`, `Firewall Services: Edit` and `Zone WAF: Read` for your domain.
6. Select **Create token** and copy it into your notes.

### 9.2 Fill in the settings

Make a password for the dashboard and put it in your notes. This prints a good one:

```bash
openssl rand -hex 16
```

Download the dashboard's compose file and start its settings file:

```bash
cd ~/docker/fail2ban-dashboard
curl -fsSLO https://raw.githubusercontent.com/dean1850/fail2ban-dashboard/main/docker-compose.yml
nano .env
```

Paste this and change the five values in the middle:

```ini
# Where to find fail2ban and NPM: already right if you followed this guide
FAIL2BAN_LOG_DIR=../fail2ban/config/log/fail2ban
FAIL2BAN_RUN_DIR=../fail2ban/run
NPM_LOG_DIR=../npm/data/logs

# Yours to fill in
TZ=Etc/UTC
DASHBOARD_PASSWORD=paste-the-dashboard-password-here
CF_API_TOKEN=paste-the-dashboard-token-here
CF_ZONE_IDS=paste-your-zone-id-here
IGNORE_IPS=203.0.113.45

# Copy every ban to Cloudflare, and take it away when the ban ends
CF_BLOCK=auto
```

- **`TZ`** must be the same time zone as fail2ban's.
- **`IGNORE_IPS`** is your home's internet address. The dashboard never blocks it at Cloudflare.
- Choose a password of letters and numbers. Signs such as `$` and `#` mean something else in this file.

Everything else has a sensible default. [.env.example](../.env.example) lists every setting, for example `HOME_LAT` and `HOME_LON`, which draw a line from each attacker to your town on the map.

### 9.3 Start it

```bash
chmod 600 .env
docker compose up -d
```

Open `http://192.168.0.10:8070` on a device at home. Log in as `admin`, with the password you made. Give it a minute the first time: it downloads the databases that turn addresses into countries.

✅ **Check** the lights at the top. Point at one, or tap it, for the details:

![The top of the dashboard: a light for each part, and the figures for the last 24 hours](images/header.webp)

| Light | Should say |
| --- | --- |
| **LOG** | `fail2ban.log` and its size |
| **SOCKET** | `2 jails` |
| **GEO** | Location databases loaded |
| **NPM** | The number of access logs. After about 50 visits from the internet, also **visitor IPs look right** |
| **CF** | `1 zone(s)`: Cloudflare answers |
| **EDGE** | `auto · 0 IPs blocked in 1 zone · block` |

Green is good. **CROWDSEC** stays grey unless you do step 11.

**A light is amber?** Its text says what's wrong. For **CF** and **EDGE** it's nearly always a permission missing from the token. You can add it to the same token in Cloudflare; nothing changes in `.env`.

Keep the dashboard at home: don't forward port 8070. To open it from elsewhere, see [putting it behind Nginx Proxy Manager](DEPLOYMENT.md#putting-it-behind-nginx-proxy-manager). The [user guide](USER-GUIDE.md) explains every screen.

---

## 10. Test that everything works

*5 minutes. Take your phone and **turn off Wi-Fi**, so it comes from the internet like a stranger.*

1. **Your app works.** Open `https://app.example.com`.

   ✅ It loads, with a padlock.

2. **Nobody can go around Cloudflare.** Open `https://203.0.113.45`, your home's internet address.

   ✅ The browser keeps trying for a while and gives up, because nobody answers.

   An error **straight away**, about a secure connection or `ERR_SSL`, means that your server did answer a stranger: check [step 6](#6-set-up-your-router-only-cloudflare-may-connect). (Does NPM do the checking, because your router can't? Then it's what you should see.)

3. **An attacker gets banned.** Play one yourself: open `https://app.example.com/.env`.

   ✅ Within seconds the dashboard shows a ban in `npm-scan`. The address and the network are your phone's, not Cloudflare's: that's proof that step 5.1 works.

   ✅ Click it: the card says **⊘ BLOCKED AT CLOUDFLARE**, like this one:

   <img src="images/blocked.webp" width="420" alt="The card of a banned address: where it is, the company it belongs to, what it did and who blocks it">

   ✅ Reload the page on your phone: Cloudflare turns you away with an error page of its own. (Your app still opens? Some mobile networks give your phone a new address all the time. The block is on the old one.)

4. **And unbanned.** Press **UNBAN** on that card.

   ✅ Seconds later your phone can open the app again, and the rule at Cloudflare is gone.

All as described? Then you're done. From here on it looks after itself. 🎉

---

## 11. Optional: add CrowdSec

*15 minutes. A second guard that knows many more kinds of attack, and gets a shared list of known attackers.*

fail2ban looks for the two things you told it about. [CrowdSec](https://www.crowdsec.net) recognises dozens more, and everyone who runs it warns the others about the addresses they catch. Here it hands every address it catches to fail2ban, so there is still one place that bans, and one **UNBAN** button that undoes it.

In return CrowdSec shares with its network which addresses attacked you, when and how. You can turn that off with `DISABLE_ONLINE_API: "true"` under `environment:`, and then you don't get the shared list either.

### 11.1 Start it

Make one more password, for the dashboard's CrowdSec login:

```bash
openssl rand -hex 16
```

```bash
cd ~/docker/crowdsec
nano docker-compose.yml
```

Paste this. Change `Etc/UTC` and the password, and leave the rest:

```yaml
services:
  crowdsec:
    image: crowdsecurity/crowdsec:latest
    container_name: crowdsec
    restart: unless-stopped
    environment:
      TZ: "Etc/UTC"
      COLLECTIONS: "crowdsecurity/nginx-proxy-manager"
      AGENT_USERNAME: "fail2ban-dashboard"
      AGENT_PASSWORD: "paste-the-crowdsec-password-here"
    volumes:
      - ./config:/etc/crowdsec
      - ./data:/var/lib/crowdsec/data
      - ./bans:/bans                         # what it catches, for fail2ban to read
      - ../npm/data/logs:/remotelogs/npm:ro  # NPM's log, read-only
    configs:
      - source: logs
        target: /etc/crowdsec/acquis.d/npm.yaml
      - source: settings
        target: /etc/crowdsec/config.yaml.local
      - source: profile
        target: /etc/crowdsec/profiles.yaml.local
      - source: handoff
        target: /etc/crowdsec/notifications/fail2ban.yaml

configs:
  # Which logs to read
  logs:
    content: |
      filenames:
        - /remotelogs/npm/proxy-host-*_access.log
      labels:
        type: nginx-proxy-manager
  settings:
    content: |
      plugin_config:
        user: root
        group: root
  # What to do with an attacker: ban for 4 hours, and tell fail2ban
  profile:
    content: |
      name: tell_fail2ban
      filters:
        - Alert.Remediation == true && Alert.GetScope() == "Ip"
      decisions:
        - type: ban
          duration: 4h
      notifications:
        - fail2ban
      on_success: break
  # How to tell it: one line per ban in bans/bans.log
  handoff:
    content: |
      type: file
      name: fail2ban
      log_level: info
      log_path: /bans/bans.log
      format: |-
        {{ range . }}{{ range .Decisions }}{{ now | date "2006-01-02T15:04:05Z07:00" }} crowdsec ban {{ .Value }} reason {{ .Scenario }}
        {{ end }}{{ end }}
      rotate:
        enabled: true
        max_size: 5
        max_files: 3
        max_age: 90
        compress: false
```

```bash
docker compose up -d
```

✅ **Check:** wait a minute, open your app once, then run this. It lists your app's log, with a number under **Lines read**:

```bash
docker exec crowdsec cscli metrics show acquisition
```

**"Additional property content is not allowed"?** Your Docker is too old for this file. Update it: `docker compose version` should say 2.23.1 or higher.

### 11.2 Tell it who you are

So CrowdSec never bans your own home, give it your home's internet address:

```bash
docker exec crowdsec cscli allowlists create home -d "My own addresses"
```

```bash
docker exec crowdsec cscli allowlists add home 203.0.113.45
```

### 11.3 Let fail2ban read what it catches

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/filter.d/crowdsec-handoff.local > /dev/null <<'EOF'
[Definition]
failregex = ^\s*crowdsec ban <HOST> reason \S+
ignoreregex =
datepattern = ^%%Y-%%m-%%dT%%H:%%M:%%S%%z
EOF
```

```bash
sudo tee ~/docker/fail2ban/config/fail2ban/jail.d/crowdsec.local > /dev/null <<'EOF'
[crowdsec]
enabled  = true
filter   = crowdsec-handoff
logpath  = /remotelogs/crowdsec/bans.log
port     = http,https
chain    = DOCKER-USER
maxretry = 1
bantime  = 4h
EOF
```

```bash
docker exec fail2ban fail2ban-client reload
```

✅ **Check:** ban a test address in CrowdSec, and see fail2ban pick it up. `198.51.100.77` belongs to nobody, so you can't hurt anyone:

```bash
docker exec crowdsec cscli decisions add --ip 198.51.100.77 --duration 4h --reason test
```

```bash
sleep 5 && docker exec fail2ban fail2ban-client status crowdsec
```

The last line shows `198.51.100.77`.

### 11.4 Show it in the dashboard

The first line below turns on three lines in the dashboard's compose file that connect it to CrowdSec's network:

```bash
cd ~/docker/fail2ban-dashboard
sed -i 's/^#//' docker-compose.yml
nano .env
```

Add these at the end, with your CrowdSec password:

```ini
CROWDSEC_USER=fail2ban-dashboard
CROWDSEC_PASSWORD=paste-the-crowdsec-password-here
CROWDSEC_NETWORK=crowdsec_default
```

```bash
docker compose up -d
```

✅ **Check:** the **CROWDSEC** light is green. The test address is on the **THREATS** tab: open it and press **UNBAN**, which clears it in fail2ban and CrowdSec together.

### 11.5 Optional: pass fail2ban's bans on to CrowdSec

So far it goes one way: CrowdSec tells fail2ban what it catches. With one more line, CrowdSec also hears about every address that fail2ban bans.

**Do you need it?** Only if something blocks for CrowdSec, such as its blocker ("bouncer") for Nginx Proxy Manager, or a second server that uses the same CrowdSec. With just what this guide sets up you can skip it: Cloudflare already turns away everyone fail2ban bans.

```bash
cd ~/docker/fail2ban-dashboard
nano .env
```

Add this at the end:

```ini
CROWDSEC_SEND_BANS=true
```

Then get the newest dashboard, because this needs version 2.3.0 or later, and restart it:

```bash
docker compose pull && docker compose up -d
```

That's all. There is nothing to change in CrowdSec or fail2ban.

✅ **Check:** point at the **CROWDSEC** light. Its text now also counts the **bans from fail2ban** (0 is fine if nobody is banned right now). To see it happen, attack yourself from your phone once more, as in [step 10](#10-test-that-everything-works). On the card of your phone's address, **CrowdSec** says **has fail2ban's ban too**.

- **Unbanning** stays the same: **UNBAN** lifts it everywhere.
- **Never passed on:** your home's address and anything else in `IGNORE_IPS` or on the allowlist from [step 11.2](#112-tell-it-who-you-are), private addresses, Cloudflare's, and what CrowdSec caught itself.
- **Who sees them:** only your own CrowdSec. It doesn't share these bans with its network, unless you link it to CrowdSec's online console.
- **Changed your mind?** Set the line to `false` and run `docker compose up -d`. The dashboard takes its bans out of CrowdSec again.

The [deployment guide](DEPLOYMENT.md#passing-fail2bans-bans-on-to-crowdsec) has the details.

---

## 12. Looking after it

### Where everything is

| What | Open it at home | Its folder |
| --- | --- | --- |
| The dashboard | `http://192.168.0.10:8070` | `~/docker/fail2ban-dashboard`, settings in `.env` |
| Nginx Proxy Manager | `http://192.168.0.10:81` | `~/docker/npm` |
| fail2ban | | `~/docker/fail2ban`, rules in `config/fail2ban/jail.local` |
| CrowdSec | | `~/docker/crowdsec` |
| The address updater | | `~/docker/ddns` |

After a change to a `docker-compose.yml` or `.env`, run `docker compose up -d` in that folder.

### Keep it safe

- **Use a long, different password for every app you put online**, and two-factor login where the app has it. This setup stops people who keep guessing. It can't save a password that's easy to guess.
- **Only put online what you need online.** For everything else, use it at home or over a VPN.
- **Update once a month**, as below. Old programs have known holes, and that's what attackers look for.

### Add another app

1. In NPM, add a proxy host as in [step 5.3](#53-add-your-first-app), with the same certificate. Nothing to do at Cloudflare or on the router: the star already covers it.
2. Tell fail2ban to look for the new app's log. It only does that when it starts or when you ask:

   ```bash
   docker exec fail2ban fail2ban-client reload
   ```

✅ **Check:** this lists one log for each app:

```bash
docker exec fail2ban fail2ban-client get npm-auth logpath
```

### Update everything

Once a month or so. This updates every part that you installed, then removes the old versions:

```bash
for part in npm ddns fail2ban crowdsec fail2ban-dashboard; do
  cd ~/docker/$part 2>/dev/null && [ -f docker-compose.yml ] || continue
  docker compose pull && docker compose up -d
done
docker image prune -f
```

(In Dockhand or Portainer, use the update button of each stack instead.)

And the server itself:

```bash
sudo apt update && sudo apt upgrade -y
```

### Back it up

Everything is in the `docker` folder: settings, certificates and history. This puts it all in one file:

```bash
docker stop fail2ban-dashboard
sudo tar czf ~/docker-backup-$(date +%F).tar.gz -C ~ docker
docker start fail2ban-dashboard
```

It may say `socket ignored` or `file changed as we read it`. That's fine. Copy the file to another computer, and keep it private: your passwords and tokens are in it.

To restore it on a new server, do [step 3](#3-install-docker), put the file in your home folder, unpack it there with `sudo tar xzf` followed by its name, and run `docker compose up -d` in each folder.

### When your home gets a new address

The program from [step 4.4](#44-if-your-homes-address-changes) tells Cloudflare. Three places keep your old address as "never ban", so change it there too:

- `ignoreip` in `~/docker/fail2ban/config/fail2ban/jail.local`, then `docker exec fail2ban fail2ban-client reload`
- `IGNORE_IPS` in `~/docker/fail2ban-dashboard/.env`, then `docker compose up -d` in that folder
- CrowdSec, if you use it: `docker exec crowdsec cscli allowlists add home` followed by the new address

### When Cloudflare gets a new range

It's rare. If Cloudflare ever adds one at [cloudflare.com/ips](https://www.cloudflare.com/ips/), add it to your router too.

---

## 13. When something doesn't work

Start with these. The first shows what's running, the second the last messages of one part (here NPM):

```bash
docker ps
```

```bash
docker logs --tail 50 npm
```

**Your app doesn't open**

| You see | What to do |
| --- | --- |
| The browser can't find the site | Your domain isn't active at Cloudflare yet, or a record is missing: see [step 4](#4-put-your-domain-on-cloudflare) |
| Cloudflare **error 1000** or **1002** | The address in the `A` record can't be right. It needs your home's internet address, not `192.168.0.10` |
| Cloudflare **error 521** or **522** | Cloudflare can't reach your home. Check that NPM is running, that port 443 goes to your server, the Cloudflare rule in [step 6](#6-set-up-your-router-only-cloudflare-may-connect), and that the `A` record has your current address |
| Cloudflare **error 525** | NPM doesn't know this name, or the app has no certificate there. Check **Domain Names** and the **SSL** tab |
| Cloudflare **error 526** | The certificate has expired or doesn't cover the name. `*.example.com` covers `app.example.com`, but not `a.b.example.com` |
| **502 Bad Gateway** | NPM can't reach the app. Is it running? Are the address and port in NPM right? |
| **400 Bad Request** | The app doesn't trust NPM yet. Look for "trusted proxies" in its documentation |
| **Too many redirects** | Cloudflare's encryption mode isn't **Full (strict)**: see [step 7](#7-cloudflare-encryption-full-strict) |
| **Access denied** or **Sorry, you have been blocked** | You're banned. Press **UNBAN** in the dashboard, from home |
| NPM never starts, and its log says `Address family not supported` | Your server has no IPv6. Add `DISABLE_IPV6: "true"` under `environment:` in NPM's compose file and run `docker compose up -d` |

**Attackers aren't banned**

| You see | What to do |
| --- | --- |
| The **NPM** light says many clients are Cloudflare's | NPM isn't logging the visitor's address. Check that `~/docker/npm/data/nginx/custom/server_proxy.conf` has the line from [step 5.1](#51-start-it), and restart NPM. Still the same? Run `docker logs npm` and look for `IP Ranges`: NPM downloads Cloudflare's list when it starts, and something may be blocking that download |
| fail2ban keeps restarting, or `Failed to access socket` | `docker logs --tail 30 fail2ban` names the cause. `banaction` in the message: add the two `banaction` lines from [step 8.3](#83-say-what-to-do-about-it) |
| A new app's visitors are never banned | fail2ban doesn't know its log yet: see [Add another app](#add-another-app) |
| fail2ban's log shows `iptables` errors | fail2ban can't add its ban to your server's own firewall. The block at Cloudflare works all the same, and here that's the one that counts |
| A ban shows up but isn't blocked at Cloudflare | Open the address in the dashboard. Its **Cloudflare** section says why, for example because it's in `IGNORE_IPS` |

**The dashboard**

| You see | What to do |
| --- | --- |
| It doesn't open | `docker logs fail2ban-dashboard` says why. `Set FAIL2BAN_LOG_DIR in .env` means that `.env` isn't in the same folder, or is empty |
| The **CF** or **EDGE** light is amber | Point at it for Cloudflare's answer. Usually a permission is missing from the token: see [step 9.1](#91-make-a-token-for-the-dashboard) |
| The **CROWDSEC** light is amber | Point at it. `AGENT_PASSWORD` in CrowdSec's file and `CROWDSEC_PASSWORD` in `.env` must be the same |
| Times are hours off | `TZ` isn't the same in fail2ban and the dashboard |

More in the [deployment guide's troubleshooting](DEPLOYMENT.md#troubleshooting). Still stuck? [Open an issue](https://github.com/dean1850/fail2ban-dashboard/issues) and say which step you're at and what you see. Leave out your domain, addresses, tokens and passwords.

---

## 14. Common questions

<details>
<summary><b>Is the provider in the list the attacker's, or Cloudflare's?</b></summary>

The attacker's: the company that owns the address the attack came from. Your router only ever sees Cloudflare, but Cloudflare tells NPM who the visitor is. See [Whose address do you see?](#whose-address-do-you-see)

</details>

<details>
<summary><b>Why are Google, Microsoft and Amazon attacking me?</b></summary>

They aren't. They rent out servers, and one of their customers is up to something, or had a server broken into. Banning that one address is fine. On its card in the dashboard, **COPY REPORT** writes a report you can send to [AbuseIPDB](https://www.abuseipdb.com).

</details>

<details>
<summary><b>One of the banned addresses belongs to Cloudflare. Is something wrong?</b></summary>

If the dashboard shows no warning, no. Cloudflare also runs a VPN (WARP) and carries part of Apple's iCloud Private Relay, and people who use those come out of addresses that Cloudflare owns, often starting with `104.28.`. They aren't in [the ranges Cloudflare connects to you from](#cloudflares-ip-ranges): it's a visitor who happens to use such a service, and banning them is fine.

</details>

<details>
<summary><b>I banned myself, or my family. Why?</b></summary>

Usually an app or a phone that still has an old password and keeps trying it. Fix the password there, then press **UNBAN**. Away from home your phone has a different address each time, so it can't be on the "never ban" list.

If an app answers 401 or 403 in normal use, you get banned without doing anything wrong. The **Requests** section of your address's card shows which page it is. Raise `maxretry` under `[npm-auth]` in `jail.local`, then run `docker exec fail2ban fail2ban-client reload`.

</details>

<details>
<summary><b>Can people still find my home's address?</b></summary>

Visitors only ever see Cloudflare's. It can still slip out through a grey-cloud DNS record, an old record from before you used Cloudflare, or email sent from your home. That's why the router turns away everyone who isn't Cloudflare.

</details>

<details>
<summary><b>Do I need both fail2ban and CrowdSec?</b></summary>

No. fail2ban alone does the job. CrowdSec adds more attack patterns and the shared list. If you only want one, take fail2ban: the dashboard is built around it.

</details>

<details>
<summary><b>When fail2ban bans someone, does CrowdSec know?</b></summary>

Only if you turn that on, with one line: see [step 11.5](#115-optional-pass-fail2bans-bans-on-to-crowdsec). Without it the news travels one way: CrowdSec tells fail2ban what it catches.

</details>

<details>
<summary><b>Can I watch Jellyfin or Plex this way?</b></summary>

It works, but Cloudflare's [terms](https://www.cloudflare.com/service-specific-terms-application-services/) say that video and other large files need one of its paid services, and it may limit your account. At home, use the app's home address. For watching elsewhere, a VPN to your home such as WireGuard is the safer choice.

</details>

<details>
<summary><b>What does the dashboard send to others?</b></summary>

It downloads location databases from DB-IP, looks up the names of attacking addresses in DNS, and talks to your own Cloudflare account. Nothing goes to the author of this project, and your browser loads nothing from other websites.

</details>

<details>
<summary><b>Can I use it without Cloudflare?</b></summary>

Yes. The dashboard only needs fail2ban. Without Cloudflare in front, visitors connect to your server directly, so fail2ban's own firewall ban is enough. See the [deployment guide](DEPLOYMENT.md).

</details>

---

## Already using fail2ban's own Cloudflare action?

Then you don't need `CF_BLOCK`. This moved to the deployment guide: [fail2ban's own Cloudflare action](DEPLOYMENT.md#fail2bans-own-cloudflare-action).
