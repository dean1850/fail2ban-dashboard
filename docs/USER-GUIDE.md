# User guide

How to use the dashboard once it's running. To install it, see the [deployment guide](DEPLOYMENT.md). The screenshots come from demo mode, so the addresses are from the documentation ranges and the domains are `example.com`.

- [Signing in](#signing-in)
- [The header](#the-header)
- [Map](#map)
- [IP card](#ip-card)
- [Banning and unbanning](#banning-and-unbanning)
- [Threats](#threats)
- [Analytics](#analytics)
- [Live updates](#live-updates)
- [On a phone](#on-a-phone)
- [Colours](#colours)
- [Tips](#tips)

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

- **Source lights.** One per data source: **LOG** (fail2ban's log), **SOCKET** (fail2ban's control socket), **GEO** (location databases), **NPM** (Nginx Proxy Manager logs), **CF** (Cloudflare events), **EDGE** (blocking banned IPs at Cloudflare) and **DNS** (reverse DNS). Green works, amber has a problem, grey is turned off. Hover over or tap a light for the details, such as the number of jails or the error.
- **LIVE**, **POLLING** or **OFFLINE**: how the page gets updates, see [Live updates](#live-updates).
- **Clock**, in your browser's time.
- **Time range**: 1 hour, 24 hours, 7, 30 or 90 days, a year, or everything. It applies to every tab, and the browser remembers your choice.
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

![The IP card: flag, address, ban countdown, location, network, stats and the jails it hit](images/card.webp)

At the top: the country's flag, the address with a **copy** button, and its status. **BANNED** comes with a countdown to the ban's end, **PERMANENT BAN** has none, and **NOT BANNED** means no current ban. **⊘ BLOCKED AT CLOUDFLARE** means Cloudflare turns the address away before its requests reach you. A **☁ CLOUDFLARE IP** badge warns that the address is Cloudflare's, not a real visitor's.

Then, from top to bottom:

- **Location:** country, region, city, continent, coordinates, network (ASN) and its owner, and the reverse DNS name.
- **Stats:** bans, failures, escalations (bans fail2ban lengthened for repeat offenders), unbans, Cloudflare events and HTTP requests over all the history the dashboard keeps, with when it was first and last seen.
- **Jails:** each jail the IP hit, with its service and attack type, its counts and when it last fired. Jails holding a ban right now show the countdown and an **UNBAN** button. **UNBAN EVERYWHERE** lifts every ban at once.
- **Ban this IP:** pick a jail and ban it by hand.
- **Cloudflare block** (with [blocking at Cloudflare](DEPLOYMENT.md#blocking-banned-ips-at-cloudflare) on): whether Cloudflare blocks the address, in how many zones and since when, and why: it follows a fail2ban ban, it was blocked by hand, or it is never blocked (a private, `IGNORE_IPS` or Cloudflare address). A rule Cloudflare already had for the address is labelled with who made it (fail2ban's own Cloudflare action, or you) and is never removed from the dashboard. Without blocking at Cloudflare, a banned IP's card says whether fail2ban's own Cloudflare action copies the ban, and whether unbanning removes it there too, or points out that the ban is in your server's firewall only.
- **Activity:** bans and failures over time.
- **Timeline:** every event for this IP, newest first: bans, unbans, escalations, failed attempts, HTTP requests, Cloudflare events, and blocks added and lifted at Cloudflare.
- **Nginx Proxy Manager** (with NPM's logs connected): the requests it sent, with host, method, path and status code, plus its top paths, hosts, user agents and status codes.
- **Cloudflare edge** (with Cloudflare connected): what Cloudflare did with its requests and which rule fired.
- **Lookup:** open the address on AbuseIPDB, Shodan, VirusTotal or ipinfo in a new tab.

![The lower part of the card: user agents and status codes, Cloudflare edge events and lookup links](images/card-requests.webp)

Close the card with **✕**, the **Esc** key, or a click outside it. The address is part of the page's URL (`#map?ip=203.0.113.3`), so you can bookmark a card or send the link to someone who has access.

## Banning and unbanning

The ban and unban buttons appear when the dashboard has a login set and fail2ban's socket shared (see the [deployment guide](DEPLOYMENT.md#fail2bans-socket-live-bans-and-the-unban-button)). Each asks you to confirm first:

![Confirmation dialog: Remove ban on 198.51.100.158 in jail npm-docker?](images/unban.webp)

- **UNBAN** next to a jail does what `fail2ban-client set <jail> unbanip <ip>` does.
- **UNBAN EVERYWHERE** does what `fail2ban-client unban <ip>` does.
- **BAN** under **Ban this IP** does what `fail2ban-client set <jail> banip <ip>` does, with that jail's usual ban time.

The change goes straight to fail2ban, so it also shows in fail2ban's own log, and the dashboard picks it up from there. A green message confirms it worked, a red one shows fail2ban's error.

Unbanning doesn't stop fail2ban banning the IP again if it keeps failing. To never ban an address, add it to `ignoreip` in fail2ban's `jail.local`.

### Blocking at Cloudflare

With [blocking at Cloudflare](DEPLOYMENT.md#blocking-banned-ips-at-cloudflare) on and a login set, the card's **Cloudflare block** section has buttons too:

- **BLOCK AT CLOUDFLARE** adds an IP Access Rule for the address in each zone (or on the account). A block made by hand stays until you remove it, even after fail2ban's ban ends. On an IP that is already blocked because of a ban, the button reads **KEEP BLOCKED AFTER THE BAN**.
- **REMOVE CLOUDFLARE BLOCK** removes a block made by hand. If fail2ban still bans the address and `CF_BLOCK=auto`, Cloudflare keeps blocking it until the ban ends; unban it to lift both.

With `CF_BLOCK=auto`, unbanning an IP also lifts its Cloudflare block within seconds, and a ban that simply runs out is lifted about a minute and a half after it ends.

## Threats

The **THREATS** tab lists everything in the time range, filtered any way you like.

![Threat list showing IPs banned right now for brute force, with filters above](images/threats.webp)

**IPs** shows one row per address: whether it's banned now (red dot), where it is, its network, the services and attack types involved, its bans, failures and edge events, when it was last seen and when its ban ends. A **CF** tag next to the address marks one of Cloudflare's own addresses, and **⊘ EDGE** one that Cloudflare is blocking right now.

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

**⭳ CSV** downloads the current view, filters and all, as a spreadsheet file (up to 1,000 rows).

The filters are part of the page's URL, so a filtered view can be bookmarked or shared, for example `#threats?status=active&type=Brute+force`.

## Analytics

The **ANALYTICS** tab sums up the time range in charts. Hover over any chart for exact numbers, and click an IP in the tables to open its card.

![Analytics: totals, activity over time, top countries, attack types and services](images/analytics.webp)

- **Overview:** totals for the range, including escalations and, with NPM connected, HTTP errors.
- **Activity over time:** bans as bars, failed attempts and Cloudflare events as lines.
- **Top countries** and **Top networks (ASN):** switch between **BANS**, **FAILS** and **IPS** at the top right of the panel.
- **Attack types**, **Services** and **Jails:** where the attacks went.
- **Weekday × hour:** when attacks happen, in the dashboard's time zone (`TZ`). Brighter is busier.
- **New vs returning attackers:** IPs seen for the first time against IPs that came back.
- **Repeat offenders:** IPs banned twice or more, most bans first. **Top IPs:** the most active addresses, counting bans, failures and edge events.
- With NPM connected: **Top probed paths**, **Top user agents** and **HTTP status**.
- With Cloudflare connected: **Cloudflare actions** and **Cloudflare sources** (which rule blocked them).

![Analytics, further down: the weekday and hour heatmap, new versus returning attackers, repeat offenders and top IPs](images/analytics-more.webp)

## Live updates

The page doesn't need reloading. When fail2ban bans someone:

- a message pops up at the bottom right with the IP, its country, the service and the ban's length,
- on the map tab, a ring pulses at the attacker's location and a light runs along the arc to your home,
- the live feed, the figures and any open card update.

**LIVE** in the header means updates arrive the moment they happen. **POLLING** means something between you and the dashboard (usually a proxy) blocks the live stream, so the page asks for news every `REFRESH_SECONDS` instead. **OFFLINE** means it can't reach the dashboard at all.

Updates pause while the browser tab is hidden and catch up when you come back.

## On a phone

The layout adapts to small screens: the figures stack in two columns, the live feed moves under the map, and the IP card takes the full screen.

![Three phone screens: the header and figures, the map with the live feed, and an IP card](images/phone.webp)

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
