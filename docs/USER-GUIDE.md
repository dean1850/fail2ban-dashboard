# User guide

How to use the dashboard once it's running. To install it, see the [setup guide](SETUP-GUIDE.md) (from scratch) or the [deployment guide](DEPLOYMENT.md) (fail2ban already runs). The screenshots come from demo mode, so the addresses are from the documentation ranges and the domains are `example.com`.

- [How the systems work together](#how-the-systems-work-together)
- [Signing in](#signing-in)
- [The header](#the-header)
- [Map](#map)
- [IP card](#ip-card)
- [What the network tells you](#what-the-network-tells-you)
- [Banning and unbanning](#banning-and-unbanning)
- [Threats](#threats)
- [Analytics](#analytics)
- [Live updates](#live-updates)
- [On a phone](#on-a-phone)
- [Colours](#colours)
- [Tips](#tips)

## How the systems work together

The **?** button in the header opens this overview in the dashboard, with what is connected on your server.

![The How it works window: Cloudflare, Nginx Proxy Manager, CrowdSec, fail2ban and the dashboard as numbered steps](images/how-it-works.webp)

```mermaid
flowchart LR
    V[Visitor] --> CF[Cloudflare<br/>turns away IPs with a block rule]
    CF --> NPM[Nginx Proxy Manager<br/>can refuse IPs on the blocklist]
    NPM --> APPS[Your apps]
    NPM -. logs .-> CS[CrowdSec<br/>spots attack patterns]
    NPM -. logs .-> F2B[fail2ban<br/>bans]
    CS -. catches .-> F2B
    F2B -. adds and removes rules .-> CF
```

1. **Cloudflare** is the front door. An IP with a block rule is turned away before it reaches your server.
2. **Nginx Proxy Manager** passes everyone else to the right app and logs each request.
3. **CrowdSec** reads the logs and spots attack patterns. It also downloads a community blocklist of known attackers, which your proxy can refuse with a 403.
4. **fail2ban** does the banning: from the logs, and from CrowdSec's catches if you gave it a jail for them. It blocks the IP in the firewall and, if set up, at Cloudflare, and takes both away when the ban ends.
5. **This dashboard** reads all of them. It only changes something when you press a button, or if you turned on `CF_BLOCK` (copies bans to Cloudflare) or `CROWDSEC_SEND_BANS` (passes them on to CrowdSec).

| You want to know | Look at |
| --- | --- |
| Who is attacking me? | **MAP**, or **THREATS › IPs** |
| What did CrowdSec catch? | **THREATS › ALERTS** |
| What is blocked at Cloudflare? | **THREATS › CLOUDFLARE** |
| Is everything running? | The lights in the header, and **ANALYTICS › CROWDSEC** |
| I blocked someone by mistake | Open the IP and press **UNBAN** |
| I want to report an attacker | Open the IP and press **COPY REPORT** |

## Signing in

![Login screen with username, password and a "Remember me" box](images/login.webp)

When `DASHBOARD_PASSWORD` is set, the dashboard opens on a login screen. The username is `admin` unless `DASHBOARD_USER` says otherwise.

- **Remember me** keeps you signed in for 30 days. Without it the session lasts `SESSION_HOURS` (12 by default) and ends when the browser closes.
- After 5 wrong passwords in 15 minutes from one address, that address has to wait.
- Sign out from the menu under your username at the top right. Changing the password signs everyone out.

Without a password there's no login screen, and the dashboard is read-only: it shows everything but can't ban or unban.

## The header

![The header with source lights, LIVE indicator, clock, time range buttons and the figures for the last 24 hours](images/header.webp)

From left to right:

- **Source lights.** One per data source: **LOG** (fail2ban's log), **SOCKET** (fail2ban's control socket), **GEO** (location databases), **NPM** (Nginx Proxy Manager logs), **CROWDSEC**, **CF** (Cloudflare events), **EDGE** (blocking banned IPs at Cloudflare) and **DNS** (reverse DNS). Green works, amber has a problem, grey is turned off. Hover over or tap a light for the details, such as the number of jails or the error.
- **LIVE**, **POLLING** or **OFFLINE**: how the page gets updates, see [Live updates](#live-updates).
- **Clock**, in your browser's time.
- **Time range**: 1 hour, 24 hours, 7, 30 or 90 days, a year, or everything. It applies to every tab, and the browser remembers your choice.
- **?** explains [how the systems work together](#how-the-systems-work-together).
- **Your username** with the sign-out menu, when a login is set.

Below the header, the figures for the chosen range:

| Figure | What it counts |
| --- | --- |
| **Active bans** | IPs banned right now, whatever the range. The box glows red while there are any |
| **Bans** | Bans fail2ban made in the range. Escalations and bans restored after a restart don't count again |
| **Failed attempts** | Matches fail2ban found (its `Found` lines) |
| **Unique IPs** | Different addresses that did anything in the range |
| **Countries** | Countries those addresses come from |
| **Cloudflare events** | Blocks and challenges at Cloudflare's edge, when Cloudflare is connected |
| **CrowdSec alerts** | Attacks CrowdSec caught on this server, when CrowdSec is connected |
| **Blocklist hits** | Requests refused with a 403 while the visitor was on CrowdSec's community blocklist |
| **Edge blocks** | IPs blocked at Cloudflare right now, when [blocking at Cloudflare](DEPLOYMENT.md#blocking-banned-ips-at-cloudflare) is on |

The arrow and percentage compare with the period of the same length just before (the previous 24 hours, for example). The small line is the trend across the range.

Yellow bars above the figures are warnings, for example that some banned addresses belong to Cloudflare. Close one with **×**; it comes back after a reload if the problem is still there.

## Map

![World map with banned IPs as red dots, arcs to home, the live feed and top countries](images/map.webp)

Every attacking IP in the time range is a dot where it's located:

- **Red:** banned at least once. **Amber:** failed attempts but never banned. **Violet:** only blocked or challenged at Cloudflare's edge.
- A **pulsing ring** marks an IP that is banned right now.
- **Size** grows with activity: bans, failures and edge events.
- A **number** in a dot is a cluster of nearby IPs. Zoom in and clusters split up.
- **Arcs** run from each actively banned IP to your home location, if you set `HOME_LAT` and `HOME_LON`.
- **Countries** are tinted by how many bans they sent. Hover over a country for its counts.

**Moving around:** scroll or pinch to zoom, drag to pan, or use the **+**, **−** and **⌖** (reset) buttons at the top right.

**Layers:** the buttons at the top left show or hide **Bans**, **Attempts** and **Edge** dots. **Active only** shows just the IPs banned right now.

**Details:** hover over a dot for a summary: location, network, counts and when it was last seen. Click it to open its [IP card](#ip-card). Clicking a cluster lists the IPs in it, active bans first:

![Zoomed map with a cluster opened, listing three IPs with their status](images/map-cluster.webp)

On the right:

- **Live feed:** the latest bans, unbans and escalations, newest first. New ones slide in as they happen. Click a row to open that IP.
- **Top countries:** the countries with the most bans in the range, with how many IPs each.

## IP card

Click an IP anywhere (a dot, the live feed, a table row) and its card slides in from the right.

![The IP card: who it is, where it is blocked, the ban buttons and the closed detail sections](images/card.webp)

At the top: the country's flag, the address with a **copy** button, and its status. **BANNED** comes with a countdown to the ban's end, **PERMANENT BAN** has none, and **NOT BANNED** means no current ban. **⊘ BLOCKED AT CLOUDFLARE** means Cloudflare turns the address away before its requests reach you. A **☁ CLOUDFLARE IP** badge warns that the address is Cloudflare's, not a real visitor's.

The top of the card is the summary:

- **Who and what:** place, [network](#what-the-network-tells-you), reverse DNS name, the kinds of attack and how much it did.
- **Blocked by:** whether fail2ban, CrowdSec and Cloudflare block it right now, and for how long. **has fail2ban's ban too** means the dashboard [passed the ban on to CrowdSec](DEPLOYMENT.md#passing-fail2bans-bans-on-to-crowdsec).
- **BAN** blocks the IP in fail2ban and at Cloudflare in one go. It picks a jail that also blocks at Cloudflare, and the confirmation says for how long and lets you choose another jail.
- **BAN PERMANENTLY** does the same with no end: the IP stays blocked until you press **UNBAN**.
- **UNBAN** lifts the ban everywhere. **CLEAR** (when only CrowdSec lists the IP) lifts it there. Both ask first.
- **COPY REPORT** opens a short text for [AbuseIPDB](https://www.abuseipdb.com)'s report form with the categories to tick. It covers the last 7 days in UTC. Your domains, private addresses and `IGNORE_IPS` are masked, and query strings and long codes in paths are left out. Reports are public, so read it before you paste it.

![The report window with text to copy and the categories to tick](images/report.webp)

Everything else is in sections that open with a click. The browser remembers which ones you leave open.

- **CrowdSec:** each alert with the requests that set it off, and whether the IP is on the community blocklist or an allowlist.
- **Requests** (with NPM's logs connected): host, method, path and status code, plus top paths, hosts, user agents and status codes.
- **Timeline:** every event for this IP, newest first.
- **Jails:** each jail the IP hit, with its counts, an **UNBAN** button for a single jail, and activity over the last 30 days.
- **Cloudflare:** the rule for this IP and who made it, block and unblock buttons (with [blocking at Cloudflare](DEPLOYMENT.md#blocking-banned-ips-at-cloudflare) on), and what Cloudflare did with its requests.
- **Location & network:** coordinates, network number, first and last seen, and the remaining counts.
- **Lookup:** open the address on AbuseIPDB, Shodan, VirusTotal or ipinfo in a new tab.

![The card with its CrowdSec and Requests sections open](images/card-requests.webp)

Close the card with **✕**, the **Esc** key, or a click outside it. The address is part of the page's URL (`#map?ip=203.0.113.3`), so you can bookmark a card or send the link to someone who has access.

## What the network tells you

The network, next to the place, is the provider that owns the address. It's the attacker's own provider, even if your router only lets Cloudflare in: Cloudflare passes the visitor's address along, and your logs record that one ([more about this](SETUP-GUIDE.md#whose-address-do-you-see)).

| The network is | It's usually |
| --- | --- |
| **A hosting company**, such as Google Cloud, Microsoft, DigitalOcean or OVH, or one you have never heard of | A server that someone rented, or broke into. The company isn't attacking you, but it can act on a report: use **COPY REPORT** |
| **A home or mobile provider** | An infected computer or camera, or a real person. Check that it isn't you or your family before you ban it for good |
| **Cloudflare**, without the **☁ CLOUDFLARE IP** badge | Someone using Cloudflare's VPN (WARP) or Apple's iCloud Private Relay. Many people share such an address |
| **Cloudflare**, with the badge | Cloudflare itself. Your logs record Cloudflare instead of the visitor: see [how to fix it](DEPLOYMENT.md#behind-cloudflare-log-the-visitors-address-not-cloudflares) |

It says where an attack came from on the internet, not who is behind it.

## Banning and unbanning

The ban and unban buttons appear when the dashboard has a login set and fail2ban's socket shared (see the [deployment guide](DEPLOYMENT.md#fail2bans-socket-live-bans-and-the-unban-button)). Each asks you to confirm first:

![Confirmation dialog for unbanning an IP everywhere](images/unban.webp)

- **UNBAN** next to a jail (in the card's **Jails** section) does what `fail2ban-client set <jail> unbanip <ip>` does.
- **UNBAN** at the top of the card does what `fail2ban-client unban <ip>` does, and lifts CrowdSec's decision on the IP too. The Cloudflare rule goes when fail2ban's Cloudflare action, or the dashboard's, removes it.
- **BAN** does what `fail2ban-client set <jail> banip <ip>` does, with that jail's usual ban time. The Cloudflare rule comes from the jail's own Cloudflare action, or from `CF_BLOCK=auto`. With neither, the ban is in fail2ban only and the confirmation says so.
- **BAN PERMANENTLY** uses a jail whose bans never end (`bantime = -1`) if there is one that fits. Otherwise fail2ban can't make a single ban permanent, so the dashboard remembers the IP and bans it again within seconds each time the ban runs out. That needs the dashboard running. Lift such a ban with **UNBAN** in the dashboard: after `fail2ban-client unban` it would come back.

The change goes straight to fail2ban, so it also shows in fail2ban's own log, and the dashboard picks it up from there. A green message confirms it worked, a red one shows fail2ban's error.

Unbanning doesn't stop fail2ban banning the IP again if it keeps failing. To never ban an address, add it to `ignoreip` in fail2ban's `jail.local`.

### Blocking at Cloudflare

With [blocking at Cloudflare](DEPLOYMENT.md#blocking-banned-ips-at-cloudflare) on and a login set, the card's **Cloudflare** section has buttons too:

- **BLOCK AT CLOUDFLARE** adds an IP Access Rule for the address in each zone (or on the account). A block made by hand stays until you remove it, even after fail2ban's ban ends. On an IP that is already blocked because of a ban, the button reads **KEEP BLOCKED AFTER THE BAN**.
- **REMOVE CLOUDFLARE BLOCK** removes a block made by hand. If fail2ban still bans the address and `CF_BLOCK=auto`, Cloudflare keeps blocking it until the ban ends; unban it to lift both.

With `CF_BLOCK=auto`, unbanning an IP also lifts its Cloudflare block within seconds, and a ban that simply runs out is lifted about a minute and a half after it ends.

## Threats

The **THREATS** tab lists everything in the time range, filtered any way you like.

![Threat list showing IPs banned right now for brute force, with filters above](images/threats.webp)

**IPs** shows one row per address: whether it's banned now (red dot), where it is, its network, the services and attack types involved, its bans, failures and edge events, when it was last seen and when its ban ends. Tags next to the address: **⊘ EDGE** means Cloudflare is blocking it right now, **LISTED** that it's on CrowdSec's community blocklist, and **CF** that it's one of Cloudflare's own addresses.

**ALERTS** (with CrowdSec connected) shows what CrowdSec caught: the rule that was broken, the IP, the site and the result. **BANNED** counts down to the end of CrowdSec's decision, and **RECORDED ONLY** means CrowdSec noted it without banning.

![Alert list with the rule each IP broke, the site and the result](images/threats-alerts.webp)

**CLOUDFLARE** lists the IP access rules in your zones, who made each, and your custom rules underneath. **LEFTOVER** rules come first: fail2ban no longer bans that IP, but its rule is still there. **REMOVE** deletes a rule at Cloudflare after asking.

![Cloudflare's IP access rules, with who made each and its status](images/threats-cloudflare.webp)

**EVENTS** shows one row per thing that happened: bans, unbans, escalations, restored bans and failed attempts, with the ban's length and end where there is one.

![Event list filtered to Jellyfin bans and escalations](images/threats-events.webp)

Filters (they combine):

- **Search**: part of an IP, reverse DNS name, city, country, network owner or jail.
- **Country**: pick one or more, with a search box. Chosen countries show as chips; click one to remove it.
- **Service** and **Jail**: with counts for the current range.
- **Status** (IPs): all, banned now (**Active**) or no longer banned (**Expired**).
- **Kind** (IPs): IPs that were **Banned**, IPs with only failed **Attempts**, or IPs only seen at Cloudflare's **Edge**.
- **Attack type**: chips such as Brute force, Web scanning or Bad bots, with counts. Pick several to see any of them.
- **Action** (events): Ban, Unban, Increase, Restore, Repeal, Found.
- **✕ Clear filters** resets them all.

Click a column heading to sort by it, and again to reverse the order. The list loads 100 rows at a time; **LOAD MORE** fetches the next 100. Click a row to open its IP card.

**CSV** downloads the current view, filters and all, as a spreadsheet file (up to 1,000 rows).

The filters are part of the page's URL, so a filtered view can be bookmarked or shared, for example `#threats?status=active&type=Brute+force`.

## Analytics

The **ANALYTICS** tab sums up the time range in charts, in four sections: **OVERVIEW**, **ATTACKERS**, **CROWDSEC** and **REQUESTS**. **EXPORT ALL (CSV)** saves everything from all of them in one spreadsheet file, with complete lists rather than just the top entries. Hover over any chart for exact numbers, and click an IP in the tables to open its card.

![The OVERVIEW section: totals and activity over time](images/analytics.webp)

- **Overview:** totals for the range, including escalations and, with NPM connected, HTTP errors.
- **Activity over time:** bans as bars, failed attempts and Cloudflare events as lines.
- **Top countries** and **Top networks (ASN):** switch between **BANS**, **FAILS** and **IPS** at the top right of the panel.
- **Attack types**, **Services** and **Jails:** where the attacks went.
- **Weekday × hour:** when attacks happen, in the dashboard's time zone (`TZ`). Brighter is busier.
- **New vs returning attackers:** IPs seen for the first time against IPs that came back.
- **Repeat offenders:** IPs banned twice or more, most bans first. **Top IPs:** the most active addresses, counting bans, failures and edge events.
- With CrowdSec connected: **CrowdSec** (engine, blocklist updates, allowlist), **What CrowdSec caught**, **Targeted sites**, **Stopped by the community blocklist**, **Community blocklist by reason** and **Logs CrowdSec reads**.
- With NPM connected: **Top probed paths**, **Top user agents** and **HTTP status**.
- With Cloudflare connected: **Cloudflare actions** and **Cloudflare sources** (which rule blocked them).

![The CROWDSEC section: engine, what it caught, targeted sites and what the blocklist stopped](images/analytics-more.webp)

## Live updates

The page doesn't need reloading. When fail2ban bans someone:

- a message pops up at the bottom right with the IP, its country, the service and the ban's length,
- on the map tab, a ring pulses at the attacker's location and a light runs along the arc to your home,
- the live feed, the figures and any open card update.

**LIVE** in the header means updates arrive the moment they happen. **POLLING** means something between you and the dashboard (usually a proxy) blocks the live stream, so the page asks for news every `REFRESH_SECONDS` instead. **OFFLINE** means it can't reach the dashboard at all.

Updates pause while the browser tab is hidden and catch up when you come back.

## On a phone

The layout adapts to small screens: the figures stack in three columns, the live feed moves under the map, and the IP card takes the full screen.

![Three phone screens: the header and figures, the CrowdSec alerts, and an IP card](images/phone.webp)

## Colours

| Colour | Means |
| --- | --- |
| Red | Bans, banned IPs, the active-ban countdown |
| Amber | Failed attempts, escalated bans |
| Violet | Cloudflare edge events |
| Cyan | Your home location, neutral figures |
| Green | Unbans, working sources, figures that went down |

## Tips

- **Esc** closes the IP card or a dialog. **Tab** and **Enter** move through and open rows in the lists.
- Set your operating system's "reduce motion" option to turn off the animations.
- **Escalations** (`Increase Ban`) come from fail2ban's `bantime.increment` setting, which lengthens bans for repeat offenders.
- A service name or attack type looks wrong? They come from the jail's name and can be corrected with `JAIL_LABELS`, see the [deployment guide](DEPLOYMENT.md#map-location-and-names).
