// Right-side info card (drawer) for a single IP.
import { get, post } from './api.js';
import { patchHash, emit } from './state.js';
import { h, $, flag, fmtNum, fmtTime, agoEl, cdEl, ago, plural } from './util.js';
import { toast, confirmDialog } from './toast.js';
import { miniActivity, C } from './charts.js';

let cur = null, seq = 0, lastFocus = null;
export const isOpen = () => !!cur;
export const currentIp = () => cur;

const drawer = () => $('#drawer');
const TL = { ban: ['■', 'ban'], unban: ['□', 'ok'], increase: ['▲', 'inc'], restore: ['↺', 'ban'], repeal: ['✕', 'ok'], found: ['!', 'fail'], http: ['⇄', 'http'], cf: ['☁', 'edge'], 'edge-block': ['⊘', 'edge'], 'edge-unblock': ['○', 'ok'] };
const TL_LABEL = { 'edge-block': 'CF BLOCK', 'edge-unblock': 'CF UNBLOCK' };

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
function copy(text, btn) {
  const done = () => { btn.textContent = '✔'; setTimeout(() => (btn.textContent = '⧉'), 1200); };
  if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  else fallbackCopy(text, done);
}
function fallbackCopy(text, done) {
  const t = h('textarea', { style: { position: 'fixed', opacity: 0 } }); t.value = text; document.body.append(t); t.select();
  try { document.execCommand('copy'); done(); } catch { /* ignore */ } t.remove();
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
const sect = (title, ...kids) => h('section', { class: 'dr-sec' }, h('h3', { class: 'dr-t' }, title), ...kids);

function body(d) {
  const g = d.geo || {};
  const out = [];
  if (d.is_cloudflare) out.push(h('div', { class: 'callout warn' }, '⚠ This IP belongs to Cloudflare. Your apps are logging the proxy address instead of the real visitor. Banning it would block everyone using that edge node.'));
  if (d.is_private) out.push(h('div', { class: 'callout' }, 'Private / local address.'));
  const rd = d.rdns ? d.rdns : ({ pending: 'lookup pending…', none: 'no PTR record', disabled: 'disabled' }[d.rdns_status] || '–');
  out.push(sect('LOCATION', h('div', { class: 'kvs' },
    kv('Country', g.country ? [flag(g.cc), ' ', g.country] : '–'), kv('Region', g.region), kv('City', g.city), kv('Continent', g.continent),
    kv('Coordinates', g.lat != null ? h('span', { class: 'mono' }, `${(+g.lat).toFixed(2)}, ${(+g.lon).toFixed(2)}`) : '–'),
    kv('ASN', d.asn ? h('span', { class: 'mono' }, 'AS' + d.asn) : '–'), kv('Organisation', d.as_org),
    kv('Reverse DNS', h('span', { class: 'mono wrap' }, rd, d.rdns && d.rdns_status && d.rdns_status !== 'ok' ? ` (${d.rdns_status})` : '')))));
  const s = d.stats || {};
  out.push(sect('STATS', h('div', { class: 'stat-grid' },
    ...[['Bans', s.bans, C.ban], ['Failures', s.failures, C.fail], ['Escalations', s.escalations, null], ['Unbans', s.unbans, C.ok],
      ['CF events', s.cf_events, C.edge], ['HTTP req', s.http_requests, null]].map(([l, v, c]) => h('div', { class: 'stat' }, h('b', { class: 'mono', style: c ? { color: c } : null }, fmtNum(v)), h('span', null, l)))),
    h('div', { class: 'kvs two' }, kv('First seen', s.first_seen ? [fmtTime(s.first_seen), ' ', h('small', null, '(', agoEl(s.first_seen), ')')] : '–'), kv('Last seen', s.last_seen ? [fmtTime(s.last_seen), ' ', h('small', null, '(', agoEl(s.last_seen), ')')] : '–'))));
  out.push(jailsSection(d));
  if (d.can_control && d.jails_available?.length) out.push(banControl(d));
  if (d.edge?.enabled) out.push(edgeSection(d));
  else if (d.active && d.edge?.f2b_action_jails?.length) {
    const unban = {
      fixed: ' Unbanning removes it there too.',
      off: ' Its unban is switched off, so unbanning leaves the rule at Cloudflare.',
      unfiltered: " Its unban is fail2ban 1.1.0's, which can delete the wrong rule at Cloudflare: see the setup guide.",
    }[d.edge.f2b_action_unban] || '';
    out.push(h('div', { class: 'callout' }, `fail2ban's own Cloudflare action in ${d.edge.f2b_action_jails.join(', ')} copies this ban to Cloudflare, so requests through Cloudflare's proxy are stopped there.${unban}`));
  }
  else if (d.active && d.edge?.cloudflare_events) out.push(h('div', { class: 'callout' }, "This ban is in your server's firewall only. Requests that come through Cloudflare's proxy arrive from Cloudflare's addresses, so they still reach your server. Set CF_BLOCK=auto to block banned IPs at Cloudflare too."));
  out.push(sect('ACTIVITY', h('div', { class: 'act-chart', ref: null }, ((host) => { setTimeout(() => miniActivity(host, d.activity)); return host; })(h('div', { class: 'act-host' }))),
    h('div', { class: 'legend inline' }, h('span', null, h('i', { style: { background: C.ban } }), 'bans'), h('span', null, h('i', { style: { background: C.fail } }), 'failures'))));
  out.push(sect('TIMELINE', timeline(d.timeline)));
  if (d.http) out.push(httpSection(d.http));
  if (d.cloudflare) out.push(cfSection(d.cloudflare));
  const L = d.links || {};
  const names = { abuseipdb: 'AbuseIPDB', shodan: 'Shodan', virustotal: 'VirusTotal', ipinfo: 'ipinfo' };
  out.push(sect('LOOKUP', h('div', { class: 'links' }, Object.keys(names).filter((k) => typeof L[k] === 'string' && L[k].startsWith('https://')).map((k) =>
    h('a', { class: 'btn ghost', href: L[k], target: '_blank', rel: 'noopener noreferrer' }, names[k], ' ↗')))));
  return out;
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
  const anyActive = act.size > 0;
  return sect('JAILS', list.length ? list : h('div', { class: 'dim' }, 'No jail activity recorded.'),
    ctl && anyActive ? h('button', { class: 'btn danger-o', onclick: () => doUnban(d.ip, null) }, 'UNBAN EVERYWHERE') : null);
}

const MODE_NAMES = { block: 'Block', managed_challenge: 'Managed challenge', js_challenge: 'JS challenge', challenge: 'Challenge', whitelist: 'Allow' };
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
  return sect('CLOUDFLARE BLOCK', ...kids);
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

function banControl(d) {
  const sel = h('select', { 'aria-label': 'Jail' }, d.jails_available.map((j) => h('option', { value: j }, j)));
  return sect('BAN THIS IP', h('div', { class: 'ban-ctl' }, sel, h('button', { class: 'btn danger', onclick: async () => {
    const jail = sel.value;
    const ok = await confirmDialog({ title: 'Ban IP', body: [`Ban `, h('b', { class: 'mono' }, d.ip), ' in jail ', h('b', null, jail), '?', d.is_cloudflare ? h('p', { class: 'warn-t' }, 'Warning: this is a Cloudflare IP.') : null], confirmText: 'Ban', danger: true });
    if (!ok) return;
    try { const r = await post('api/ban', { ip: d.ip, jail }); toast(r.message || 'Banned', { kind: 'ok' }); after(); } catch (e) { toast(e.message, { kind: 'err', title: 'Ban failed' }); }
  } }, 'BAN')));
}
async function doUnban(ip, jail) {
  const ok = await confirmDialog({ title: jail ? 'Unban IP' : 'Unban everywhere', body: ['Remove ban on ', h('b', { class: 'mono' }, ip), jail ? [' in jail ', h('b', null, jail)] : ' from every jail', '?'], confirmText: 'Unban', danger: true });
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
  return sect(`NGINX PROXY MANAGER · ${fmtNum(x.total)} requests`,
    tbl(['Time', 'Host', 'Req', 'St'], (x.recent || []).slice(0, 15).map((r) => h('tr', null, h('td', { class: 'mono nw' }, agoEl(r.ts)), h('td', { class: 'wrap' }, r.host || '–'),
      h('td', { class: 'mono wrap' }, `${r.method || ''} ${r.path || ''}`), h('td', null, h('span', { class: 'st ' + sCls(r.status) }, r.status ?? '–'))))),
    h('div', { class: 'cols2' }, h('div', null, h('h4', null, 'Top paths'), bars(x.top_paths, 'path')), h('div', null, h('h4', null, 'Hosts'), bars(x.hosts, 'host'))),
    h('div', { class: 'cols2' }, h('div', null, h('h4', null, 'User agents'), bars(x.user_agents, 'ua')), h('div', null, h('h4', null, 'Status codes'), bars(x.statuses, 'status', (r) => h('span', { class: 'st ' + sCls(r.status) }, r.status)))));
}
function cfSection(x) {
  return sect(`CLOUDFLARE EDGE · ${fmtNum(x.total)} events`,
    h('div', { class: 'legend inline' }, (x.actions || []).map((a) => h('span', null, h('i', { style: { background: C.edge } }), `${a.action} `, h('b', { class: 'mono' }, fmtNum(a.count))))),
    tbl(['Time', 'Action', 'Source', 'Request'], (x.recent || []).slice(0, 12).map((r) => h('tr', null, h('td', { class: 'mono nw' }, agoEl(r.ts)), h('td', null, h('span', { class: 'pill edge' }, r.action || '–')),
      h('td', { class: 'wrap' }, r.source || '–'), h('td', { class: 'mono wrap' }, `${r.method || ''} ${r.host || ''}${r.path || ''}`)))));
}

export function initCard() {
  $('#backdrop').addEventListener('click', () => closeCard());
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && cur && $('#modal').hidden) closeCard(); });
}
