# API reference

Every endpoint returns JSON. Times are **Unix epoch seconds (UTC)** in fields named `ts`, `t`, `since`, `until`, `first_seen`, `last_seen`, `ban_end`, `now`; the browser formats them in its own time zone.

When a login is configured (`DASHBOARD_PASSWORD` set), every `/api/*` route except `/api/session`, `/api/login` and `/api/health` answers `401 {"detail": "Not authenticated"}` without a valid session cookie.

State-changing requests (`POST`) must send the header `X-Requested-With: fetch` (CSRF guard) and a JSON body.

## Common query parameter

`range` — one of `1h`, `24h`, `7d`, `30d`, `90d`, `1y`, `all`. Default `24h`. Responses echo `range` and `since` (epoch start of the window, `0` for `all`).

---

## `GET /api/health`
`{"ok": true, "version": "2.0.0"}`

## `GET /api/session`
```json
{
  "auth_enabled": true,
  "authenticated": false,
  "user": null,
  "can_control": false,
  "version": "2.0.0"
}
```
`can_write` is true when a login is set and used: it allows removing Cloudflare rules and clearing CrowdSec.
`can_control` is true only when logged in **and** the fail2ban socket is reachable. The UI hides Ban/Unban controls otherwise.

## `POST /api/login`
Body `{"username": "admin", "password": "…", "remember": true}`.
- `200 {"ok": true}` and sets an HttpOnly cookie `f2bd_session`.
- `401 {"detail": "Invalid username or password"}`
- `429 {"detail": "Too many failed attempts. Try again in 14 min."}`

## `POST /api/logout`
`200 {"ok": true}` and clears the cookie.

---

## `GET /api/summary?range=24h`
Header KPIs, data-source health and sparklines.
```json
{
  "now": 1797500000,
  "range": "24h",
  "since": 1797413600,
  "seq": 42,
  "refresh_seconds": 10,
  "kpis": {
    "active_bans": 3,
    "bans": 8,            "bans_prev": 5,
    "failures": 247,      "failures_prev": 180,
    "unique_ips": 32,     "unique_ips_prev": 20,
    "countries": 9,
    "repeat_offenders": 2,
    "escalations": 3,
    "cf_events": 120,     "cf_events_prev": 90,
    "edge_blocked": 3
  },
  "spark": {
    "bucket": 3600,
    "start": 1797413600,
    "bans":      [0, 1, 0, 2, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0],
    "failures":  [5, 8, 3, 20, 4, 2, 9, 1, 0, 6, 7, 12, 3, 9, 30, 14, 2, 8, 22, 40, 10, 9, 8, 15],
    "cf_events": [2, 4, 1, 9, 5, 2, 3, 6, 4, 1, 0, 3, 8, 2, 7, 5, 9, 3, 6, 11, 14, 8, 5, 12]
  },
  "sources": {
    "log":        {"enabled": true,  "ok": true,  "detail": "fail2ban.log · 1.2 MB · 14,203 lines", "last": 1797499990},
    "socket":     {"enabled": true,  "ok": true,  "detail": "5 jails · v1.1.0"},
    "geoip":      {"enabled": true,  "ok": true,  "detail": "DB-IP City Lite 2026-12"},
    "npm":        {"enabled": true,  "ok": true,  "detail": "9 access logs"},
    "cloudflare": {"enabled": false, "ok": false, "detail": "Not configured"},
    "edge":       {"enabled": true,  "ok": true,  "detail": "auto · 3 IPs blocked in 2 zones · block"},
    "crowdsec":   {"enabled": true,  "ok": true,  "detail": "v1.8.3 · 2 active decisions · 12,480 on the community list", "sends_bans": false},
    "rdns":       {"enabled": true,  "ok": true,  "detail": "412 cached"}
  },
  "warnings": [
    "2 banned IPs belong to Cloudflare. Your apps are logging Cloudflare's address instead of the visitor's."
  ],
  "jails": ["jellyfin", "npm-docker", "sshd"],
  "home": {"lat": 51.51, "lon": -0.13, "label": "HOME"}
}
```
- `spark` arrays always have the same length; bucket `i` starts at `start + i*bucket`.
- `home` is `null` when `HOME_LAT`/`HOME_LON` are not set.
- `kpis` also has `cs_alerts`, `cs_stopped` (each with `_prev`), `cs_listed` and `cf_rules`; `spark` has `cs_alerts` and `cs_stopped`.
- `kpis.edge_blocked` (IPs blocked at Cloudflare now) is `null` when `CF_BLOCK` is off.
- A source with `enabled: false` should render as a dim/off status light; `enabled && !ok` as a warning (amber/red).

## `GET /api/map?range=7d`
One point per IP seen in the window that has a location.
```json
{
  "range": "7d",
  "since": 1796895200,
  "home": {"lat": 51.51, "lon": -0.13, "label": "HOME"},
  "points": [
    {
      "ip": "203.0.113.24",
      "lat": 39.04, "lon": -77.49,
      "cc": "US", "country": "United States", "city": "Ashburn",
      "asn": 14618, "as_org": "Amazon.com, Inc.",
      "kind": "ban",
      "active": true,
      "bans": 3, "failures": 12, "cf_events": 0,
      "first_seen": 1796900000, "last_seen": 1797499000,
      "jails": ["sshd"], "services": ["SSH"], "attack_types": ["Brute force"]
    }
  ],
  "countries": [
    {"cc": "US", "country": "United States", "ips": 7, "bans": 5, "failures": 40, "cf_events": 3}
  ],
  "unlocated": 2
}
```
- `kind`: `"ban"` = banned at least once in the window (draw **red**); `"attempt"` = only failed attempts, never banned in the window (orange); `"edge"` = only seen in Cloudflare events (violet).
- `active`: currently banned right now (draw a stronger pulse).
- At most 3,000 points, most recent first.

## `GET /api/ips`
Filterable list of IPs with facet counts. Parameters (all optional):

| Param | Values |
|---|---|
| `range` | see above |
| `country` | comma-separated ISO codes, e.g. `US,CN`. `--` means unknown country |
| `attack_type` | comma-separated attack type names |
| `service` | comma-separated service names |
| `jail` | comma-separated jail names |
| `status` | `active`, `inactive`, `all` (default) |
| `kind` | `ban`, `attempt`, `edge`, `all` (default) |
| `q` | substring match on IP, rDNS, city, country, ASN org |
| `sort` | `last_seen` (default), `first_seen`, `bans`, `failures`, `cf_events`, `ip`, `country` |
| `order` | `desc` (default), `asc` |
| `limit` | default 100, max 1000 |
| `offset` | default 0 |

```json
{
  "range": "7d",
  "since": 1796895200,
  "total": 57,
  "items": [
    {
      "ip": "203.0.113.24",
      "cc": "US", "country": "United States", "city": "Ashburn",
      "asn": 14618, "as_org": "Amazon.com, Inc.",
      "rdns": "ec2-203-0-113-24.compute-1.amazonaws.com",
      "kind": "ban",
      "active": true,
      "ban_end": 1797514000,
      "permanent": false,
      "bans": 3, "failures": 12, "escalations": 2, "cf_events": 0,
      "first_seen": 1796900000, "last_seen": 1797499000,
      "jails": ["sshd"], "services": ["SSH"], "attack_types": ["Brute force"],
      "is_cloudflare": false,
      "edge_blocked": true
    }
  ],
  "facets": {
    "countries":    [{"cc": "US", "country": "United States", "count": 12}],
    "attack_types": [{"name": "Brute force", "count": 20}],
    "services":     [{"name": "SSH", "count": 20}],
    "jails":        [{"name": "sshd", "count": 20}],
    "status":       {"active": 3, "inactive": 54},
    "kinds":        {"ban": 30, "attempt": 25, "edge": 2}
  }
}
```
Each facet is counted with every **other** filter applied (classic faceted search), so the counts show what selecting that value would give.
`edge_blocked` is true while the IP is blocked at Cloudflare (always false with `CF_BLOCK` off).

## `GET /api/events`
Raw event feed, newest first.

| Param | Values |
|---|---|
| `range`, `country`, `attack_type`, `service`, `jail`, `status`, `q` | as `/api/ips` |
| `action` | comma-separated from `ban`, `unban`, `increase`, `restore`, `repeal`, `found`. Default: everything except `found` |
| `ip` | exact IP |
| `limit` | default 200, max 1000 |
| `offset` | default 0 |

```json
{
  "range": "24h",
  "since": 1797413600,
  "total": 512,
  "items": [
    {
      "id": "e123",
      "ts": 1797499000,
      "action": "Increase Ban",
      "jail": "sshd",
      "service": "SSH",
      "attack_type": "Brute force",
      "ip": "203.0.113.24",
      "cc": "US", "country": "United States", "city": "Ashburn",
      "lat": 39.04, "lon": -77.49,
      "count": 3,
      "duration": "4h",
      "ban_end": 1797513400
    }
  ],
  "facets": { "countries": [], "attack_types": [], "services": [], "jails": [], "status": {}, "kinds": {} }
}
```
`facets` is the same as in `/api/ips`, for the filter chips. `action` is one of `Ban`, `Unban`, `Increase Ban`, `Restore Ban`, `Repeal Ban`, `Found` (a failed attempt). `count`, `duration`, `ban_end`, `lat`, `lon` may be `null`.

## `GET /api/ip/{ip}`
Everything known about one IP (the info card). `404` if the IP has never been seen.
```json
{
  "ip": "203.0.113.24",
  "version": 4,
  "is_private": false,
  "is_cloudflare": false,
  "geo": {
    "cc": "US", "country": "United States", "region": "Virginia", "city": "Ashburn",
    "continent": "North America", "lat": 39.04, "lon": -77.49
  },
  "asn": 14618,
  "as_org": "Amazon.com, Inc.",
  "rdns": "ec2-203-0-113-24.compute-1.amazonaws.com",
  "rdns_status": "ok",
  "active": true,
  "bans_active": [
    {"jail": "sshd", "since": 1797499000, "until": 1797513400, "permanent": false, "source": "socket"}
  ],
  "stats": {
    "bans": 3, "failures": 12, "escalations": 2, "unbans": 2,
    "cf_events": 0, "http_requests": 40,
    "first_seen": 1796900000, "last_seen": 1797499000
  },
  "jails": [
    {"jail": "sshd", "service": "SSH", "attack_type": "Brute force", "bans": 3, "failures": 12, "last": 1797499000}
  ],
  "activity": {"bucket": 86400, "start": 1796895200, "bans": [0,1,0,0,1,0,1], "failures": [2,4,0,0,3,0,3]},
  "timeline": [
    {"ts": 1797499000, "type": "increase", "jail": "sshd", "detail": "Ban extended to 4h (3rd ban)"},
    {"ts": 1797499000, "type": "ban",      "jail": "sshd", "detail": null},
    {"ts": 1797498990, "type": "found",    "jail": "sshd", "detail": null},
    {"ts": 1797498980, "type": "http",     "jail": null,   "detail": "POST jellyfin.example.com/Users/AuthenticateByName → 401"},
    {"ts": 1797498970, "type": "cf",       "jail": null,   "detail": "block · firewallCustom · /wp-login.php"}
  ],
  "http": {
    "total": 40,
    "recent": [
      {"ts": 1797498980, "host": "jellyfin.example.com", "method": "POST", "path": "/Users/AuthenticateByName", "status": 401, "ua": "python-requests/2.31"}
    ],
    "top_paths":   [{"path": "/wp-login.php", "count": 10}],
    "hosts":       [{"host": "jellyfin.example.com", "count": 30}],
    "user_agents": [{"ua": "python-requests/2.31", "count": 38}],
    "statuses":    [{"status": 401, "count": 30}, {"status": 404, "count": 10}]
  },
  "cloudflare": {
    "total": 5,
    "recent": [
      {"ts": 1797498970, "action": "block", "source": "firewallCustom", "host": "ha.example.com", "method": "GET", "path": "/wp-login.php", "ua": "Mozilla/5.0 …", "ray": "8f1a2b3c4d5e6f70", "rule_id": "abc123", "country": "US"}
    ],
    "actions": [{"action": "block", "count": 4}, {"action": "managed_challenge", "count": 1}]
  },
  "links": {
    "abuseipdb":  "https://www.abuseipdb.com/check/203.0.113.24",
    "shodan":     "https://www.shodan.io/host/203.0.113.24",
    "virustotal": "https://www.virustotal.com/gui/ip-address/203.0.113.24",
    "ipinfo":     "https://ipinfo.io/203.0.113.24"
  },
  "edge": {
    "enabled": true, "policy": "auto", "mode": "block", "scope": "zone", "scopes_total": 2,
    "blocked": true, "scopes": 2, "since": 1797499005, "rule_mode": "block",
    "manual": false, "auto_jail": "sshd", "wanted": true, "pending": false, "removing": false,
    "allowed_by_rule": false, "foreign": false, "foreign_note": null, "ineligible": null, "error": null,
    "can_control": true, "cloudflare_events": true, "f2b_action_jails": [], "f2b_action_unban": null
  },
  "can_control": true,
  "jails_available": ["jellyfin", "npm-docker", "sshd"]
}
```
- `timeline`: newest first, at most 200 entries. `type` is one of `ban`, `unban`, `increase`, `restore`, `repeal`, `found`, `http`, `cf`, `edge-block`, `edge-unblock`.
- `edge`: blocking at Cloudflare. With `CF_BLOCK` off it is only `{"enabled": false, "cloudflare_events": <bool>, "f2b_action_jails": [...], "f2b_action_unban": ...}`. `f2b_action_jails` lists the jails holding this IP whose fail2ban configuration runs fail2ban's own Cloudflare action (`cloudflare-token` or `cloudflare`), which copies the ban to Cloudflare by itself. `f2b_action_unban` says what unbanning does to that copy (the worst across those jails, see `cloudflare_unban` in [`/api/jails`](#get-apijails)), or is `null` when no such jail holds the IP. `manual` means blocked by hand; `auto_jail` is the banning jail whose ban is copied; `ineligible` says why the address is never blocked (Cloudflare's own, private, `IGNORE_IPS`); `foreign` means Cloudflare already had a rule for it that the dashboard didn't make, and `foreign_note` says whose (`Made by fail2ban's own Cloudflare action (jail sshd)` or `A rule you made in Cloudflare`); `error` is Cloudflare's last refusal; `can_control` means the buttons may be used.
- `rdns_status`: `ok`, `pending`, `none` (no PTR record), `disabled`.
- `http` and `cloudflare` are `null` when that source is not configured.
- `geo` may be `null` (private address or no GeoIP database).

- `crowdsec` is `null` when CrowdSec isn't configured, otherwise `{"alerts": [...], "total", "active_until", "listing": {"reason", "origin", "until"} | null, "stopped", "allowlists": [names], "sent": [{"jail", "since", "until"}]}`. `sent` lists fail2ban's bans on the IP that were passed on to CrowdSec (`CROWDSEC_SEND_BANS`); these aren't among `alerts`. `cf_rule` is the Cloudflare IP access rule for the address (an item of [`/api/cf-rules`](#get-apicf-rules)) or `null`.

## `GET /api/ip/{ip}/report`
The last 7 days of one IP as text for AbuseIPDB: `{"text": "…", "categories": [{"id": 21, "name": "Web App Attack"}]}`. Site names, private addresses and `IGNORE_IPS` are masked. `404` when there is nothing to report.

## `GET /api/alerts`
CrowdSec's alerts. Parameters: `range`, `q`, `scenario` (full name), `state` (`all`, `active`, `ended`, `recorded`), `country`, `limit`, `offset`.
```json
{
  "range": "24h", "since": 1797413600, "total": 1,
  "items": [
    {"id": 7, "ts": 1797499000, "ip": "203.0.113.24", "scope": "Ip", "value": "203.0.113.24", "cc": "US", "country": "United States",
     "scenario": "crowdsecurity/http-probing", "attack_type": "Web scanning", "message": "…", "events": 11, "target": "app.example.com",
     "origin": "crowdsec", "until": 1797513400, "state": "active",
     "requests": [{"ts": 1797498990, "method": "GET", "host": "app.example.com", "path": "/.env", "status": "403", "ua": "curl/8"}]}
  ],
  "facets": {"scenarios": [{"name": "crowdsecurity/http-probing", "count": 1}], "countries": [{"cc": "US", "country": "United States", "count": 1}]}
}
```
`state` is `active`, `ended`, `recorded` (no decision was made) or `simulated`.

## `GET /api/cf-rules`
Cloudflare's IP access rules and custom rules.
```json
{
  "enabled": true, "checked": 1797499000, "error": null, "zones": 1, "leftovers": 1,
  "items": [
    {"id": "…", "zone": "example.com", "target": "ip", "value": "203.0.113.24", "ip": "203.0.113.24", "mode": "block",
     "note": "Fail2Ban npm-401", "made_by": "fail2ban", "jail": "npm-401", "manual": false, "created": 1797400000,
     "banned": false, "leftover": true, "removable": true, "cc": "US", "country": "United States"}
  ],
  "custom": [{"id": "…", "zone": "example.com", "name": "…", "action": "block", "expression": "…", "enabled": true}],
  "custom_checked": 1797499000, "custom_error": null
}
```
`made_by` is `fail2ban`, `dashboard` or `you`. The two lists are read separately, because each needs a permission of its own: `error` and `custom_error` say why one can't be read, and `checked` and `custom_checked` are `null` until it has been asked for.

## `GET /api/analytics?range=30d`
```json
{
  "range": "30d",
  "since": 1794908000,
  "bucket": 86400,
  "tz": "Europe/London",
  "totals": {"bans": 210, "failures": 5400, "unique_ips": 330, "countries": 41, "cf_events": 900, "http_errors": 3100, "escalations": 30},
  "timeline": [
    {"t": 1794908000, "bans": 7, "failures": 180, "cf_events": 30, "unique_ips": 12}
  ],
  "new_vs_returning": [
    {"t": 1794908000, "new": 5, "returning": 2}
  ],
  "by_country":     [{"cc": "CN", "country": "China", "ips": 50, "bans": 60, "failures": 900}],
  "by_attack_type": [{"name": "Brute force", "ips": 120, "bans": 90, "failures": 3000}],
  "by_service":     [{"name": "SSH", "ips": 120, "bans": 90, "failures": 3000}],
  "by_jail":        [{"name": "sshd", "ips": 120, "bans": 90, "failures": 3000}],
  "by_asn":         [{"asn": 4134, "as_org": "Chinanet", "ips": 20, "bans": 25, "failures": 400}],
  "heatmap": {"cells": [[0, 0, 4], [0, 1, 9]], "max": 40},
  "top_ips":          [{"ip": "203.0.113.24", "cc": "US", "country": "United States", "bans": 3, "failures": 120, "last_seen": 1797499000}],
  "repeat_offenders": [{"ip": "203.0.113.24", "cc": "US", "country": "United States", "bans": 3, "first_seen": 1796900000, "last_seen": 1797499000}],
  "top_paths":        [{"path": "/wp-login.php", "count": 300, "ips": 40}],
  "top_user_agents":  [{"ua": "zgrab/0.x", "count": 120}],
  "http_status":      [{"status": 404, "count": 2500}],
  "cf_actions":       [{"action": "block", "count": 600}],
  "cf_sources":       [{"source": "firewallCustom", "count": 500}]
}
```
- `bucket` is 300 s for `1h`, 3600 s for `24h`, 21600 s for `7d`, and 86400 s for longer ranges. `timeline` and `new_vs_returning` have one entry per bucket, empty buckets included.
- `heatmap.cells` are `[weekday, hour, count]`, with weekday `0` = Monday, counted in the server's time zone `tz`. `count` is bans plus failed attempts.
- `crowdsec` (or `null`): `engine`, `alerts`, `active`, `listed`, `stopped`, `allowlists`, `scenarios`, `targets`, `stopped_ips` and `list_reasons`. `timeline` entries also have `cs_alerts` and `cs_stopped`.
- With `full=true` the lists below are complete.
- Lists are capped at 15 entries (top_paths/top_user_agents at 20). The `top_paths`, `top_user_agents`, `http_status`, `cf_*` lists are empty when the source is off.

## `GET /api/jails`
```json
{
  "source": "socket",
  "jails": [
    {"name": "sshd", "service": "SSH", "attack_type": "Brute force", "bantime": 600,
     "currently_banned": 2, "total_banned": 10, "currently_failed": 1, "total_failed": 40,
     "actions": ["iptables-multiport", "cloudflare-token"], "cloudflare_unban": {"cloudflare-token": "fixed"}}
  ]
}
```
`actions` are the names of the jail's fail2ban actions. `cloudflare_unban` covers the ones with `cloudflare` in their name: how each lifts a ban, judged from its unban command. `fixed`: it looks the rule up with a filter (fail2ban 1.1.1, the LinuxServer.io image, or the setup guide's file). `unfiltered`: fail2ban 1.1.0's lookup, which can delete another address's rule. `off`: it does nothing, so the rule stays at Cloudflare. `unknown`: the command couldn't be read or isn't recognised. The command itself is never returned, because it holds the Cloudflare token. With `source: "log"` (no socket), the counters, `actions` and `cloudflare_unban`, everything other than `name`, `service` and `attack_type`, are `null`.

## `POST /api/ip/{ip}/unban`
Body `{"jail": "sshd"}`, or `{"jail": null}` to unban from every jail.
`200 {"ok": true, "message": "Unbanned 203.0.113.24 from sshd"}`.
CrowdSec's decision on the IP is deleted too, unless a CrowdSec jail still holds it; `crowdsec_cleared` is how many.
Errors: `400` bad IP or jail, `403` not allowed (no login or not logged in), `503` socket unavailable.

## `POST /api/ban`
Body `{"ip": "203.0.113.24", "jail": "sshd"}` → `200 {"ok": true, "jail": "sshd", "cloudflare": false, "message": "Banned 203.0.113.24 in sshd"}`. Without `jail` it uses the first of the IP card's `ban_options` (`[{"jail", "bantime", "cloudflare"}]`), which prefers jails that also block at Cloudflare. With `"permanent": true` the ban stays until it is lifted through the API, and `jail` defaults to the card's `ban_forever`. Same errors as unban.

## `POST /api/ip/{ip}/cf-block`
Blocks the IP at Cloudflare by hand until it is unblocked by hand. No body.
`200 {"ok": true, "blocked": 2, "scopes": 2, "error": null, "message": "Blocked 203.0.113.24 at Cloudflare in 2 of 2 zones"}`.
Errors: `400` bad IP, or an address that is never blocked; `403` no login or not logged in; `502` Cloudflare refused; `503` `CF_BLOCK` is off.

## `POST /api/ip/{ip}/cf-unblock`
Removes a block made by hand. If fail2ban still bans the IP and `CF_BLOCK=auto`, the block stays until the ban ends: `200 {"ok": true, "removed": 0, "kept": true, "jail": "sshd", "message": "…"}`. Otherwise `200 {"ok": true, "removed": 2, "kept": false, …}`. Same errors as `cf-block`.

## `POST /api/ip/{ip}/cs-clear`
Deletes CrowdSec's decisions on the IP. No body. `200 {"ok": true, "count": 1, "message": "…"}`. Errors: `403` no login, `502` CrowdSec refused, `503` not configured.

## `POST /api/cf-rules/{id}/remove`
Deletes one listed Cloudflare IP access rule. No body. `200 {"ok": true, "message": "…"}`. Errors: `403` no login, `404` no such rule, `502` Cloudflare refused.

## `GET /api/stream` (Server-Sent Events)
- On connect: `event: hello` with `{"seq": 42}`.
- When new data is ingested: `event: update` with
  ```json
  {"seq": 43, "new": {"bans": 1, "unbans": 0, "failures": 3, "cf_events": 0, "http": 5},
   "latest": [ /* up to 20 new f2b events, same shape as /api/events items, newest first */ ]}
  ```
- A `: ping` comment every 15 s keeps proxies from closing the stream.
- If the stream errors, the client falls back to polling `/api/summary` every `refresh_seconds` and reconnects with backoff.
