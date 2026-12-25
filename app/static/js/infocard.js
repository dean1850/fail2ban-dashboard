// Right-side info card (drawer) for a single IP.
import { get, post } from './api.js';
import { patchHash, emit, state } from './state.js';
import { h, $, flag, fmtNum, fmtTime, agoEl, cdEl, plural, scenarioEl, copyText } from './util.js';
import { toast, confirmDialog } from './toast.js';
import { miniActivity, C } from './charts.js';
import { alertState, madeBy, removeRule, MODE_NAMES } from './rules.js';

let cur = null, seq = 0, lastFocus = null;
export const isOpen = () => !!cur;
export const currentIp = () => cur;

const drawer = () => $('#drawer');
const TL = { ban: ['■', 'ban'], unban: ['□', 'ok'], increase: ['▲', 'inc'], restore: ['↺', 'ban'], repeal: ['✕', 'ok'], found: ['!', 'fail'], http: ['⇄', 'http'], cf: ['☁', 'edge'], alert: ['◆', 'ok'], 'edge-block': ['⊘', 'edge'], 'edge-unblock': ['○', 'ok'] };
const TL_LABEL = { 'edge-block': 'CF BLOCK', 'edge-unblock': 'CF UNBLOCK', alert: 'CROWDSEC' };

export async function openIp(ip, { updateHash = true } = {}) {
  if (!ip) return;
  if (cur !== ip) lastFocus = document.activeElement;
  cur = ip;
  if (updateHash) patchHash({ ip }, false);
  const d = drawer();
  d.classList.add('open'); $('#backdrop').classList.add('open'); d.setAttribute('aria-hidden', 'false');
  document.body.classList.add('no-scroll');
  d.replaceChildren(shell(ip, h('div', { class: 'skeleton' }, h('i'), h('i'), h('i'), h('i'))));
  await load();
}
export function closeCard({ updateHash = true } = {}) {
  if (!cur) return;
  cur = null; seq++;
  const d = drawer();
  d.classList.remove('open'); $('#backdrop').classList.remove('open'); d.setAttribute('aria-hidden', 'true');
  document.body.classList.remove('no-scroll');
  if (updateHash) patchHash({ ip: null }, false);
  lastFocus?.focus?.();
}
export const refreshCard = () => (cur ? load() : null);

function shell(ip, body, d) {
  return h('div', { class: 'dr-in' },
    h('div', { class: 'dr-head' },
      h('span', { class: 'bigflag' }, flag(d?.geo?.cc)),
      h('div', { class: 'dr-id' },
        h('div', { class: 'dr-ip mono' }, ip, h('button', { class: 'btn icon sm', title: 'Copy IP', 'aria-label': 'Copy IP', onclick: (e) => copy(ip, e.currentTarget) }, '⧉')),
        d ? statusLine(d) : null),
      h('button', { class: 'btn icon', 'aria-label': 'Close', onclick: () => closeCard() }, '✕')),
    h('div', { class: 'dr-body' }, body));
}
async function copy(text, btn) {
  if (await copyText(text)) { btn.textContent = '✔'; setTimeout(() => (btn.textContent = '⧉'), 1200); }
}

function statusLine(d) {
  const act = (d.bans_active || []);
  const perm = act.some((b) => b.permanent);
  const until = Math.max(0, ...act.filter((b) => !b.permanent).map((b) => b.until || 0));
  const badges = [];
  if (d.active && perm) badges.push(h('span', { class: 'badge ban big' }, 'PERMANENT BAN'));
  else if (d.active && until) badges.push(h('span', { class: 'badge ban big' }, 'BANNED · ', cdEl(until)));
  else if (d.active) badges.push(h('span', { class: 'badge ban big' }, 'BANNED'));
  else badges.push(h('span', { class: 'badge off big' }, 'NOT BANNED'));
  if (d.edge?.blocked) badges.push(h('span', { class: 'badge edge big', title: "Cloudflare refuses this IP's requests before they reach your server" }, '⊘ BLOCKED AT CLOUDFLARE'));
  if (d.is_cloudflare) badges.push(h('span', { class: 'badge edge big', title: 'This is a Cloudflare address, not a real visitor. Banning it blocks every visitor behind that edge node.' }, '☁ CLOUDFLARE IP'));
  return h('div', { class: 'dr-badges' }, badges);
}

async function load() {
  const my = ++seq, ip = cur;
  try {
    const d = await get('api/ip/' + encodeURIComponent(ip));
    if (my !== seq) return;
    drawer().replaceChildren(shell(ip, body(d), d));
  } catch (e) {
    if (my !== seq) return;
    const msg = e.status === 404 ? 'This IP has never been seen by the dashboard.' : 'Could not load details: ' + e.message;
    drawer().replaceChildren(shell(ip, h('div', { class: 'empty' }, h('span', { class: 'empty-ico' }, '◌'), msg)));
  }
}

const kv = (k, v) => h('div', { class: 'kv' }, h('span', null, k), h('b', null, v ?? '–'));

// Details stay closed until clicked; the choice is remembered, and survives live refreshes of the card.
const openSects = new Set((() => { try { return JSON.parse(localStorage.getItem('f2b_card') || '[]'); } catch { return []; } })());
function sect(id, title, count, build) {
  const host = h('div', { class: 'fold-b' });
  const fill = () => { if (!host.childNodes.length) host.append(...[build()].flat(Infinity).filter(Boolean)); };
  const el = h('details', { class: 'dr-sec fold', open: openSects.has(id) }, h('summary', { class: 'dr-t' }, title, count != null ? h('b', { class: 'mono' }, count) : null), host);
  el.addEventListener('toggle', () => {
    if (el.open) { openSects.add(id); fill(); } else openSects.delete(id);
    localStorage.setItem('f2b_card', JSON.stringify([...openSects]));
  });
  if (el.open) fill();
  return el;
}

function body(d) {
  const g = d.geo || {}, s = d.stats || {}, cs = d.crowdsec;
  const out = [];
  if (d.is_cloudflare) out.push(h('div', { class: 'callout warn' }, '⚠ This IP belongs to Cloudflare. Your apps are logging the proxy address instead of the real visitor. Banning it would block everyone using that edge node.'));
  if (d.is_private) out.push(h('div', { class: 'callout' }, 'Private / local address.'));
  out.push(summary(d), blockedBy(d), actions(d));
  if (cs?.total || cs?.listing || cs?.allowlists?.length) out.push(sect('crowdsec', 'CROWDSEC', fmtNum(cs.total), () => crowdsecSection(cs)));
  if (d.http) out.push(sect('http', 'REQUESTS', fmtNum(d.http.total), () => httpSection(d.http)));
  out.push(sect('timeline', 'TIMELINE', fmtNum(d.timeline?.length || 0), () => timeline(d.timeline)));
  out.push(sect('jails', 'JAILS', fmtNum(d.jails?.length || 0), () => [jailsSection(d),
    h('div', { class: 'act-host' }, ((host) => { setTimeout(() => miniActivity(host, d.activity)); return host; })(h('div', { class: 'act-host' }))),
    h('div', { class: 'legend inline' }, h('span', null, h('i', { style: { background: C.ban } }), 'bans'), h('span', null, h('i', { style: { background: C.fail } }), 'failures'), h('span', { class: 'dim' }, 'last 30 days'))]));
  if (d.edge?.enabled || d.cf_rule || d.cloudflare) out.push(sect('cloudflare', 'CLOUDFLARE', d.cloudflare ? fmtNum(d.cloudflare.total) : null, () => [
    d.cf_rule ? ruleSection(d) : null, d.edge?.enabled ? edgeSection(d) : null, d.cloudflare ? cfSection(d.cloudflare) : null]));
  const rd = d.rdns ? d.rdns : ({ pending: 'lookup pending…', none: 'no PTR record', disabled: 'disabled' }[d.rdns_status] || '–');
  out.push(sect('location', 'LOCATION & NETWORK', null, () => h('div', { class: 'kvs' },
    kv('Country', g.country ? [flag(g.cc), ' ', g.country] : '–'), kv('Region', g.region), kv('City', g.city), kv('Continent', g.continent),
    kv('Coordinates', g.lat != null ? h('span', { class: 'mono' }, `${(+g.lat).toFixed(2)}, ${(+g.lon).toFixed(2)}`) : '–'),
    kv('ASN', d.asn ? h('span', { class: 'mono' }, 'AS' + d.asn) : '–'), kv('Organisation', d.as_org),
    kv('Reverse DNS', h('span', { class: 'mono wrap' }, rd, d.rdns && d.rdns_status && d.rdns_status !== 'ok' ? ` (${d.rdns_status})` : '')),
    kv('First seen', s.first_seen ? fmtTime(s.first_seen) : '–'), kv('Last seen', s.last_seen ? fmtTime(s.last_seen) : '–'),
    kv('Unbans', fmtNum(s.unbans)), kv('Longer bans', fmtNum(s.escalations)))));
  const L = d.links || {};
  const names = { abuseipdb: 'AbuseIPDB', shodan: 'Shodan', virustotal: 'VirusTotal', ipinfo: 'ipinfo' };
  out.push(h('div', { class: 'links' }, Object.keys(names).filter((k) => typeof L[k] === 'string' && L[k].startsWith('https://')).map((k) =>
    h('a', { class: 'btn ghost sm', href: L[k], target: '_blank', rel: 'noopener noreferrer' }, names[k], ' ↗'))));
  return out;
}

/* ---- the part that's always open: who, what, and where it is blocked ---- */
function summary(d) {
  const g = d.geo || {}, s = d.stats || {};
  const types = [...new Set([...(d.crowdsec?.alerts || []).map((a) => a.attack_type), ...(d.jails || []).map((j) => j.attack_type)])].filter((t) => t && t !== 'Other');
  const did = [s.http_requests ? plural(s.http_requests, 'request') : null, plural(s.failures, 'failure'), plural(s.bans, 'ban'), s.cf_events ? plural(s.cf_events, 'Cloudflare event') : null].filter(Boolean);
  return h('section', { class: 'dr-sum' },
    h('div', { class: 'who' }, [g.city, g.country].filter(Boolean).join(', ') || 'Unknown location', d.as_org ? h('span', { class: 'dim' }, ` · ${d.as_org}`) : null),
    d.rdns ? h('div', { class: 'dim mono wrap' }, d.rdns) : null,
    h('div', { class: 'did' }, types.slice(0, 4).map((t) => h('span', { class: 'pill cy' }, t)), did.join(' · ')),
    s.last_seen ? h('div', { class: 'dim' }, 'Last seen ', agoEl(s.last_seen)) : null);
}

function blockedBy(d) {
  const act = d.bans_active || [], cs = d.crowdsec, rule = d.cf_rule, e = d.edge || {};
  const row = (name, on, text, btn) => h('div', { class: 'bl-row' + (on ? ' on' : '') }, h('i', { class: 'dot ' + (on ? 'on' : '') }), h('b', null, name), h('span', { class: 'bl-t' }, text), btn);
  const rows = [row('fail2ban', act.length > 0, act.length ? act.map((b, i) => [i ? ', ' : '', b.jail, ' ', b.permanent ? 'permanently' : b.until ? cdEl(b.until) : '']) : 'not banned')];
  if (cs) {
    const parts = [];
    if (cs.active_until) parts.push(['banned ', cdEl(cs.active_until)]);
    if (cs.listing) parts.push(['on the community blocklist', cs.listing.reason ? ` (${cs.listing.reason})` : '']);
    if (cs.sent?.length) parts.push(act.length ? "has fail2ban's ban too" : "fail2ban's ban is being lifted");
    if (cs.allowlists?.length) parts.push('on an allowlist');
    // UNBAN clears CrowdSec too; without a fail2ban ban it needs its own button
    const btn = parts.length && !act.length && (cs.active_until || cs.listing) && state.session?.can_write ? h('button', { class: 'btn sm danger-o', onclick: () => doClear(d) }, 'CLEAR') : null;
    rows.push(row('CrowdSec', !!(cs.active_until || cs.listing || cs.sent?.length), parts.length ? parts.map((p, i) => [i ? ' · ' : '', p]) : 'no active decision', btn));
  }
  if (rule || e.enabled || e.cloudflare_events) {
    const on = rule ? rule.mode !== 'whitelist' : !!e.blocked;
    const text = rule ? `${MODE_NAMES[rule.mode] || rule.mode} rule${rule.leftover ? ', left over from an ended ban' : ''}` : e.blocked ? 'blocked' : e.pending ? 'adding the block…' : act.length && e.f2b_action_jails?.length ? 'rule is being added by fail2ban' : 'no rule';
    rows.push(row('Cloudflare', on, text));
  }
  const notes = [];
  if (act.length && { off: 1, unfiltered: 1 }[e.f2b_action_unban]) notes.push(e.f2b_action_unban === 'off' ? "fail2ban's Cloudflare action has its unban switched off, so unbanning leaves the rule at Cloudflare." : "fail2ban's Cloudflare action is version 1.1.0's, whose unban can delete the wrong rule: see the deployment guide.");
  if (act.length && !e.enabled && !rule && e.cloudflare_events && !e.f2b_action_jails?.length) notes.push("This ban is only in your server's firewall, which visitors coming through Cloudflare bypass. Set CF_BLOCK=auto to block them there too.");
  return h('section', { class: 'dr-sum' }, h('h3', { class: 'dr-t' }, 'BLOCKED BY'), h('div', { class: 'bl' }, rows), notes.map((n) => h('div', { class: 'callout' }, n)));
}

function actions(d) {
  return h('div', { class: 'dr-act' },
    canBan(d) ? h('button', { class: 'btn danger', onclick: () => doBan(d) }, 'BAN') : null,
    d.can_control && d.ban_forever && !d.bans_active?.some((b) => b.permanent) ? h('button', { class: 'btn danger', onclick: () => doBanForever(d) }, 'BAN PERMANENTLY') : null,
    d.can_control && d.bans_active?.length ? h('button', { class: 'btn danger-o', onclick: () => doUnban(d.ip, null) }, 'UNBAN') : null,
    h('button', { class: 'btn', onclick: () => showReport(d) }, 'COPY REPORT'));
}

async function showReport(d) {
  let r;
  try { r = await get(`api/ip/${encodeURIComponent(d.ip)}/report`); } catch (e) { return toast(e.message, { kind: 'info', title: 'No report' }); }
  const box = h('textarea', { class: 'report mono', readonly: true, rows: 14, 'aria-label': 'Report text' });
  box.value = r.text;
  await confirmDialog({ title: 'Report to AbuseIPDB', confirmText: 'Copy text', cancelText: 'Close',
    body: [box, h('div', { class: 'dim' }, 'Tick these categories: ', h('b', null, r.categories.map((c) => c.name).join(', '))),
      h('div', { class: 'dim' }, 'Your domains and addresses are masked. Reports are public, so have a quick look before you paste. ',
        h('a', { href: 'https://www.abuseipdb.com/report?ip=' + encodeURIComponent(d.ip), target: '_blank', rel: 'noopener noreferrer' }, 'Open the report form ↗'))],
    onConfirm: async (btn) => {
      if (await copyText(r.text)) { btn.textContent = 'Copied ✔'; setTimeout(() => (btn.textContent = 'Copy text'), 1500); } else { box.select(); btn.textContent = 'Press Ctrl+C'; }
    } });
}

async function doClear(d) {
  const ok = await confirmDialog({ title: 'Clear in CrowdSec', body: ['Lift CrowdSec\'s block on ', h('b', { class: 'mono' }, d.ip), '?', d.crowdsec.listing ? h('p', null, 'It is on the community blocklist, so a later update of that list can block it again.') : null], confirmText: 'Clear', danger: true });
  if (!ok) return;
  try { const r = await post(`api/ip/${encodeURIComponent(d.ip)}/cs-clear`, {}); toast(r.message, { kind: 'ok' }); after(); } catch (e) { toast(e.message, { kind: 'err', title: 'Clear failed' }); }
}

function crowdsecSection(cs) {
  const kids = [];
  if (cs.listing) kids.push(h('div', { class: 'dim' }, 'On the community blocklist', cs.listing.reason ? ` for ${cs.listing.reason}` : '', cs.stopped ? ` · ${plural(cs.stopped, 'request')} stopped` : ''));
  else if (cs.stopped) kids.push(h('div', { class: 'dim' }, `${plural(cs.stopped, 'request')} stopped by the community blocklist`));
  if (cs.allowlists?.length) kids.push(h('div', { class: 'dim' }, 'Allowlist: ' + cs.allowlists.join(', ')));
  for (const a of cs.alerts) {
    kids.push(h('div', { class: 'al' }, h('div', { class: 'al-h' }, h('b', null, scenarioEl(a.scenario)), alertState(a), h('span', { class: 'dim tl-t' }, agoEl(a.ts))),
      h('div', { class: 'dim' }, `${plural(a.events, 'event')}${a.target ? ' on ' + a.target : ''}`),
      a.requests.length ? h('div', { class: 'mono al-r' }, a.requests.slice(0, 12).map((r) => h('div', { class: 'wrap' }, `${r.method || ''} ${r.path || '/'} `, h('span', { class: 'st ' + sCls(r.status) }, r.status || ''))),
        a.requests.length > 12 ? h('div', { class: 'dim' }, `+${a.requests.length - 12} more`) : null) : null));
  }
  return kids;
}

function ruleSection(d) {
  const r = d.cf_rule;
  return h('div', { class: 'bl-rule' }, h('div', null, h('span', { class: 'badge edge' }, (MODE_NAMES[r.mode] || r.mode).toUpperCase()), ' ', madeBy(r), r.created ? [' · added ', agoEl(r.created)] : null),
    r.note ? h('div', { class: 'dim mono wrap' }, r.note) : null,
    r.removable && state.session?.can_write ? h('button', { class: 'btn sm danger-o', onclick: async () => { if (await removeRule(r)) after(); } }, 'REMOVE RULE') : null);
}

function jailsSection(d) {
  const act = new Map((d.bans_active || []).map((b) => [b.jail, b]));
  const rows = (d.jails || []).slice();
  for (const j of act.keys()) if (!rows.some((r) => r.jail === j)) rows.push({ jail: j });
  const ctl = d.can_control;
  const list = rows.map((r) => {
    const a = act.get(r.jail);
    return h('div', { class: 'jail-row' + (a ? ' active' : '') },
      h('div', null, h('b', null, r.jail), ' ', h('small', null, [r.service, r.attack_type].filter(Boolean).join(' · ')),
        h('div', { class: 'dim mono' }, `${plural(r.bans, 'ban')} · ${plural(r.failures, 'failure')}`, r.last ? [' · ', agoEl(r.last)] : null)),
      a ? h('div', { class: 'jail-act' }, a.permanent ? h('span', { class: 'badge ban' }, 'PERMANENT') : h('span', { class: 'badge ban' }, cdEl(a.until)),
        ctl ? h('button', { class: 'btn sm danger-o', onclick: () => doUnban(d.ip, r.jail) }, 'UNBAN') : null) : null);
  });
  return list.length ? list : h('div', { class: 'dim' }, 'No jail activity recorded.');
}

function edgeSection(d) {
  const e = d.edge;
  const where = e.scope === 'account' ? 'the account' : `${e.scopes} of ${plural(e.scopes_total, 'zone')}`;
  const st = [];
  if (e.blocked) st.push(h('span', { class: 'badge edge' }, (MODE_NAMES[e.rule_mode] || e.rule_mode || 'BLOCK').toUpperCase()), h('span', null, 'in ', where, e.since ? [' · since ', agoEl(e.since)] : null));
  else if (e.allowed_by_rule) st.push(h('span', { class: 'badge off' }, 'ALLOWED'), h('span', { class: 'dim' }, 'An allow rule you made in Cloudflare covers this IP; it is left alone.'));
  else if (e.pending) st.push(h('span', { class: 'badge off' }, 'PENDING'), h('span', { class: 'dim' }, 'Adding the block at Cloudflare…'));
  else st.push(h('span', { class: 'badge off' }, 'NOT BLOCKED'));
  let why = null;
  if (e.ineligible) why = `Never blocked at Cloudflare: this is ${e.ineligible}.`;
  else if (e.manual) why = 'Blocked by hand: stays until you remove it.';
  else if (e.auto_jail && e.blocked) why = `Follows the fail2ban ban in ${e.auto_jail}: lifted when that ban ends.`;
  else if (e.removing) why = 'The ban has ended; the block is lifted within a couple of minutes.';
  else if (e.policy === 'auto' && d.active && !e.auto_jail) why = 'Its jails are not in CF_BLOCK_JAILS, so the ban is not copied to Cloudflare.';
  else if (e.policy === 'manual') why = 'CF_BLOCK=manual: only IPs you block here are blocked at Cloudflare.';
  const kids = [h('div', { class: 'edge-st' }, st)];
  if (why) kids.push(h('div', { class: 'dim' }, why));
  if (e.foreign) {
    const n = e.foreign_note ? ` (${e.foreign_note.charAt(0).toLowerCase()}${e.foreign_note.slice(1)})` : '';
    kids.push(h('div', { class: 'dim' }, `Cloudflare already had a rule for this IP that the dashboard did not make${n}; it is never removed from here.`));
  }
  if (e.error) kids.push(h('div', { class: 'callout warn' }, 'Cloudflare refused: ', e.error));
  if (e.can_control && !e.ineligible) {
    const act = [];
    if (!e.manual) act.push(h('button', { class: 'btn edge-b', onclick: () => doEdge(d, true) }, e.blocked ? 'KEEP BLOCKED AFTER THE BAN' : 'BLOCK AT CLOUDFLARE'));
    if (e.manual) act.push(h('button', { class: 'btn danger-o', onclick: () => doEdge(d, false) }, 'REMOVE CLOUDFLARE BLOCK'));
    kids.push(h('div', { class: 'edge-act' }, act));
  }
  return h('div', { class: 'bl-rule' }, kids);
}
async function doEdge(d, block) {
  const body = block
    ? ['Block ', h('b', { class: 'mono' }, d.ip), " at Cloudflare's edge? It stays blocked until you remove it here, even after any fail2ban ban ends."]
    : ['Remove the manual Cloudflare block on ', h('b', { class: 'mono' }, d.ip), '?'];
  const ok = await confirmDialog({ title: block ? 'Block at Cloudflare' : 'Remove Cloudflare block', body, confirmText: block ? 'Block' : 'Remove', danger: true });
  if (!ok) return;
  try {
    const r = await post(`api/ip/${encodeURIComponent(d.ip)}/${block ? 'cf-block' : 'cf-unblock'}`, {});
    toast(r.message || 'Done', { kind: r.kept ? 'info' : 'ok' }); after();
  } catch (e) { toast(e.message, { kind: 'err', title: block ? 'Block failed' : 'Remove failed' }); }
}

// Offered while something is still missing: no ban at all, or a ban that Cloudflare doesn't know about.
function canBan(d) {
  const opts = d.ban_options || [], act = (d.bans_active || []).map((b) => b.jail);
  if (!d.can_control || !opts.length) return false;
  const atCf = !!d.cf_rule || !!d.edge?.blocked || opts.some((o) => o.cloudflare && act.includes(o.jail));
  return !act.length || (opts[0].cloudflare && !atCf);
}
const span = (s) => (s % 86400 === 0 ? plural(s / 86400, 'day') : s % 3600 === 0 ? plural(s / 3600, 'hour') : plural(Math.round(s / 60), 'minute'));
const lasts = (o) => (o.bantime == null ? "for the jail's usual time" : o.bantime < 0 ? 'until you unban it' : `for ${span(o.bantime)}, or longer for a repeat offender`);
const banWarning = (d) => (d.is_cloudflare ? h('p', { class: 'warn-t' }, 'Warning: this is a Cloudflare IP. Banning it can block many visitors.') : d.is_private ? h('p', { class: 'warn-t' }, 'Warning: this is an address on your own network.') : null);
async function doBanForever(d) {
  const o = d.ban_forever;
  const ok = await confirmDialog({ title: 'Ban permanently', body: ['Ban ', h('b', { class: 'mono' }, d.ip), ' for good?', h('p', { class: 'dim' }, `${o.cloudflare ? 'Blocks it in fail2ban and at Cloudflare' : 'Blocks it in fail2ban only: no jail has a Cloudflare action'}, until you press UNBAN.`), banWarning(d)], confirmText: 'Ban permanently', danger: true });
  if (!ok) return;
  try { const r = await post('api/ban', { ip: d.ip, permanent: true }); toast(r.message, { kind: 'ok' }); after(); } catch (e) { toast(e.message, { kind: 'err', title: 'Ban failed' }); }
}
async function doBan(d) {
  const opts = d.ban_options, note = h('p', { class: 'dim' });
  const sel = h('select', { 'aria-label': 'Jail', onchange: () => show() }, opts.map((o) => h('option', { value: o.jail }, o.jail + (o.cloudflare ? ' (+ Cloudflare)' : ''))));
  const show = () => { const o = opts.find((x) => x.jail === sel.value); note.textContent = `${o.cloudflare ? 'Blocks it in fail2ban and at Cloudflare' : 'Blocks it in fail2ban only: this jail has no Cloudflare action'}, ${lasts(o)}.`; };
  show();
  const ok = await confirmDialog({ title: 'Ban IP', body: ['Ban ', h('b', { class: 'mono' }, d.ip), '?', note, h('div', { class: 'ban-ctl' }, h('span', { class: 'dim' }, 'Jail'), sel),
    banWarning(d)], confirmText: 'Ban', danger: true });
  if (!ok) return;
  try { const r = await post('api/ban', { ip: d.ip, jail: sel.value }); toast(r.message || 'Banned', { kind: 'ok' }); after(); } catch (e) { toast(e.message, { kind: 'err', title: 'Ban failed' }); }
}
async function doUnban(ip, jail) {
  const ok = await confirmDialog({ title: jail ? 'Unban IP' : 'Unban everywhere', body: ['Remove ban on ', h('b', { class: 'mono' }, ip), jail ? [' in jail ', h('b', null, jail)] : [' everywhere: fail2ban, Cloudflare', state.summary?.sources?.crowdsec?.enabled ? ' and CrowdSec' : ''], '?'], confirmText: 'Unban', danger: true });
  if (!ok) return;
  try { const r = await post(`api/ip/${encodeURIComponent(ip)}/unban`, { jail }); toast(r.message || 'Unbanned', { kind: 'ok' }); after(); } catch (e) { toast(e.message, { kind: 'err', title: 'Unban failed' }); }
}
function after() { refreshCard(); emit('data-changed'); }

function timeline(tl) {
  if (!tl?.length) return h('div', { class: 'dim' }, 'No events.');
  return h('ul', { class: 'tl' }, tl.slice(0, 80).map((e, i) => {
    const [ic, cls] = TL[e.type] || ['•', ''];
    return h('li', { style: { '--i': Math.min(i, 14) } }, h('span', { class: 'tl-i ' + cls }, ic),
      h('div', null, h('b', null, TL_LABEL[e.type] || (e.type || '').toUpperCase()), e.jail ? h('span', { class: 'pill' }, e.jail) : null, e.detail ? h('div', { class: 'dim wrap' }, e.detail) : null),
      h('span', { class: 'dim mono tl-t', title: fmtTime(e.ts) }, agoEl(e.ts)));
  }));
}

const tbl = (head, rows) => h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl mini' }, h('thead', null, h('tr', null, head.map((x) => h('th', null, x)))), h('tbody', null, rows)));
const sCls = (s) => (s >= 500 ? 'st5' : s >= 400 ? 'st4' : s >= 300 ? 'st3' : 'st2');
function httpSection(x) {
  const bars = (arr, key, lab) => (arr || []).length ? h('div', { class: 'mini-list' }, arr.slice(0, 6).map((r) => h('div', null, h('span', { class: 'mono wrap' }, lab ? lab(r) : r[key]), h('b', { class: 'mono' }, fmtNum(r.count))))) : h('div', { class: 'dim' }, '–');
  return [tbl(['Time', 'Host', 'Req', 'St'], (x.recent || []).slice(0, 15).map((r) => h('tr', null, h('td', { class: 'mono nw' }, agoEl(r.ts)), h('td', { class: 'wrap' }, r.host || '–'),
      h('td', { class: 'mono wrap' }, `${r.method || ''} ${r.path || ''}`), h('td', null, h('span', { class: 'st ' + sCls(r.status) }, r.status ?? '–'))))),
    h('div', { class: 'cols2' }, h('div', null, h('h4', null, 'Top paths'), bars(x.top_paths, 'path')), h('div', null, h('h4', null, 'Hosts'), bars(x.hosts, 'host'))),
    h('div', { class: 'cols2' }, h('div', null, h('h4', null, 'User agents'), bars(x.user_agents, 'ua')), h('div', null, h('h4', null, 'Status codes'), bars(x.statuses, 'status', (r) => h('span', { class: 'st ' + sCls(r.status) }, r.status))))];
}
function cfSection(x) {
  if (!x.total) return h('div', { class: 'dim' }, 'No Cloudflare events for this IP.');
  return [h('div', { class: 'legend inline' }, (x.actions || []).map((a) => h('span', null, h('i', { style: { background: C.edge } }), `${a.action} `, h('b', { class: 'mono' }, fmtNum(a.count))))),
    tbl(['Time', 'Action', 'Source', 'Request'], (x.recent || []).slice(0, 12).map((r) => h('tr', null, h('td', { class: 'mono nw' }, agoEl(r.ts)), h('td', null, h('span', { class: 'pill edge' }, r.action || '–')),
      h('td', { class: 'wrap' }, r.source || '–'), h('td', { class: 'mono wrap' }, `${r.method || ''} ${r.host || ''}${r.path || ''}`))))];
}

export function initCard() {
  $('#backdrop').addEventListener('click', () => closeCard());
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && cur && $('#modal').hidden) closeCard(); });
}
