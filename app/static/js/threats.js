// THREATS tab: filterable IP and event tables with faceted filters, hash-persisted state.
import { get } from './api.js';
import { state, parseHash, patchHash, sourceOn } from './state.js';
import { h, $, flag, fmtNum, plural, agoEl, cdEl, fmtTime, ACTION_CLASS, debounce, csvCell, downloadText, ipLink } from './util.js';
import { C } from './charts.js';
import { openIp } from './infocard.js';
import { toast } from './toast.js';
import { alertHead, alertRow, drawCloudflare } from './rules.js';

const ACTIONS = [['ban', 'Ban'], ['unban', 'Unban'], ['increase', 'Increase'], ['restore', 'Restore'], ['repeal', 'Repeal'], ['found', 'Found']];
const F = { view: 'ips', country: [], type: [], service: '', jail: '', status: 'all', kind: 'all', action: [], scenario: '', state: 'all', q: '', sort: 'last_seen', order: 'desc' };
const VIEWS = { ips: ['api/ips', 'IPs'], events: ['api/events', 'events'], alerts: ['api/alerts', 'alerts'], cloudflare: ['api/cf-rules', 'rules'] };
let facets = null, items = [], total = 0, offset = 0, seq = 0, built = false, loading = false, ccNames = new Map();
const PAGE = 100;

/* ---- hash <-> state ---- */
function fromHash() {
  const p = parseHash().params;
  const list = (k) => (p.get(k) ? p.get(k).split(',').filter(Boolean) : []);
  F.view = VIEWS[p.get('view')] ? p.get('view') : 'ips';
  F.scenario = p.get('scenario') || ''; F.state = ['active', 'ended', 'recorded'].includes(p.get('state')) ? p.get('state') : 'all';
  F.country = list('country'); F.type = list('type'); F.action = list('action');
  F.service = p.get('service') || ''; F.jail = p.get('jail') || '';
  F.status = ['active', 'inactive'].includes(p.get('status')) ? p.get('status') : 'all';
  F.kind = ['ban', 'attempt', 'edge'].includes(p.get('kind')) ? p.get('kind') : 'all';
  F.q = p.get('q') || ''; F.sort = p.get('sort') || 'last_seen'; F.order = p.get('order') === 'asc' ? 'asc' : 'desc';
}
function toHash() {
  const d = {};
  d.view = F.view !== 'ips' ? F.view : null;
  d.scenario = F.scenario || null; d.state = F.state !== 'all' ? F.state : null;
  d.country = F.country.join(',') || null; d.type = F.type.join(',') || null; d.action = F.action.join(',') || null;
  d.service = F.service || null; d.jail = F.jail || null; d.status = F.status !== 'all' ? F.status : null; d.kind = F.kind !== 'all' ? F.kind : null;
  d.q = F.q || null; d.sort = F.sort !== 'last_seen' ? F.sort : null; d.order = F.order !== 'desc' ? F.order : null;
  return d;
}
function sync() { patchHash(toHash(), true); }

function query(extra = {}) {
  if (F.view === 'alerts') return { range: state.range, country: F.country.join(','), scenario: F.scenario, state: F.state, q: F.q, ...extra };
  const q = { range: state.range, country: F.country.join(','), attack_type: F.type.join(','), service: F.service, jail: F.jail, q: F.q };
  if (F.view === 'ips') Object.assign(q, { status: F.status, kind: F.kind, sort: F.sort, order: F.order });
  else q.action = F.action.join(',');
  return { ...q, ...extra };
}

/* ---- data ---- */
export async function refresh(more = false) {
  if (!built) build();
  const my = ++seq;
  if (!more) offset = 0;
  showViews();
  const limit = more ? PAGE : Math.max(PAGE, items.length || PAGE);
  loading = true;
  try {
    if (F.view === 'cloudflare') {
      const d = await get('api/cf-rules');
      if (my !== seq) return;
      items = d.items || []; total = items.length;
      drawFilters(); $('#th-total').textContent = d.checked ? plural(total, 'rule') : ''; $('#th-more').hidden = true;
      return drawCloudflare($('#th-table'), d, F.q, () => refresh());
    }
    const d = await get(VIEWS[F.view][0], query({ limit: more ? PAGE : Math.min(1000, limit), offset: more ? items.length : 0 }));
    if (my !== seq) return;
    items = more ? items.concat(d.items || []) : (d.items || []);
    total = d.total ?? items.length;
    if (d.facets) { facets = d.facets; (facets.countries || []).forEach((c) => ccNames.set(c.cc, c.country)); drawFilters(); }
    else if (!facets) drawFilters();
    drawTable(more);
  } catch (e) {
    if (e.status !== 401) toast(e.message, { kind: 'err', title: 'Could not load list' });
  } finally { loading = false; }
}

/* ---- UI ---- */
let ccOpen = false, searchEl = null;
function build() {
  built = true;
  fromHash();
  $('#th-view').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-v]'); if (!b || b.dataset.v === F.view) return;
    F.view = b.dataset.v; items = []; facets = null; F.q = ''; sync(); setView(); refresh();
  });
  $('#th-more').addEventListener('click', () => refresh(true));
  $('#th-csv').addEventListener('click', exportCsv);
  document.addEventListener('click', (e) => { if (ccOpen && !e.target.closest('.ms')) { ccOpen = false; drawFilters(); } });
  setView();
}
export function reloadFromHash() { const v = F.view; fromHash(); if (v !== F.view) { items = []; facets = null; } if (built) { setView(); drawFilters(); refresh(); } }
function setView() {
  $('#th-view').querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === F.view));
  drawFilters();
}
// ALERTS and CLOUDFLARE only appear once their source is connected
function showViews() {
  const on = { alerts: sourceOn('crowdsec'), cloudflare: sourceOn('cloudflare') || state.summary?.kpis?.cf_rules != null };
  $('#th-view').querySelectorAll('button').forEach((b) => { if (b.dataset.v in on) b.hidden = !on[b.dataset.v] && F.view !== b.dataset.v; });
}
function change() { sync(); items = []; refresh(); }
const toggleIn = (arr, v) => (arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v]);

function chip(label, count, on, fn, color) {
  return h('button', { class: 'chip' + (on ? ' on' : ''), type: 'button', 'aria-pressed': on, style: color ? { '--c': color } : null, onclick: fn }, label, count != null ? h('b', { class: 'mono' }, fmtNum(count)) : null);
}
function seg(opts, val, fn) {
  return h('div', { class: 'seg sm', role: 'group' }, opts.map(([v, l]) => h('button', { type: 'button', class: v === val ? 'on' : '', onclick: () => fn(v) }, l)));
}
function select(label, list, val, fn) {
  const names = [...new Set([...(list || []).map((x) => x.name), ...(val ? [val] : [])])];
  const cnt = new Map((list || []).map((x) => [x.name, x.count]));
  return h('label', { class: 'sel' }, h('span', null, label), h('select', { onchange: (e) => fn(e.target.value) },
    h('option', { value: '' }, 'All'), names.map((n) => h('option', { value: n, selected: n === val }, cnt.has(n) ? `${n} (${cnt.get(n)})` : n))));
}

function countryMulti() {
  const list = facets?.countries || [];
  const box = h('div', { class: 'ms' });
  const head = h('button', { class: 'btn ghost ms-btn', type: 'button', 'aria-expanded': ccOpen, onclick: (e) => { e.stopPropagation(); ccOpen = !ccOpen; drawFilters(); if (ccOpen) setTimeout(() => $('.ms-search input')?.focus(), 0); } }, 'Country ▾');
  box.append(head);
  if (ccOpen) {
    const ul = h('ul', { class: 'ms-list' });
    const input = h('input', { type: 'search', placeholder: 'Search countries…', 'aria-label': 'Search countries', oninput: () => fill() });
    const fill = () => {
      const q = input.value.toLowerCase();
      ul.replaceChildren(...list.filter((c) => !q || (c.country || '').toLowerCase().includes(q) || c.cc.toLowerCase().includes(q)).map((c) =>
        h('li', null, h('button', { type: 'button', class: F.country.includes(c.cc) ? 'on' : '', onclick: (e) => { e.stopPropagation(); F.country = toggleIn(F.country, c.cc); change(); } },
          h('i', { class: 'cb' }, F.country.includes(c.cc) ? '✔' : ''), flag(c.cc), h('span', null, c.country || c.cc), h('b', { class: 'mono' }, fmtNum(c.count))))));
      if (!ul.children.length) ul.append(h('li', { class: 'dim pad' }, 'No match'));
    };
    fill();
    box.append(h('div', { class: 'ms-pop', onclick: (e) => e.stopPropagation() }, h('div', { class: 'ms-search' }, input), ul));
  }
  return box;
}

function drawFilters() {
  const host = $('#th-filters');
  const ips = F.view === 'ips', evs = F.view === 'events', als = F.view === 'alerts';
  const typeChips = (facets?.attack_types || []).map((t) => chip(t.name, t.count, F.type.includes(t.name), () => { F.type = toggleIn(F.type, t.name); change(); }, C.cyan));
  if (ips || evs) F.type.filter((t) => !(facets?.attack_types || []).some((x) => x.name === t)).forEach((t) => typeChips.push(chip(t, 0, true, () => { F.type = toggleIn(F.type, t); change(); })));
  const active = F.country.length || F.type.length || F.service || F.jail || F.q || (ips ? F.status !== 'all' || F.kind !== 'all' : evs ? F.action.length : als && (F.scenario || F.state !== 'all'));
  const focusSearch = document.activeElement === searchEl;
  if (!searchEl) searchEl = h('input', { type: 'search', class: 'search', 'aria-label': 'Search', oninput: debounce((e) => { F.q = e.target.value.trim(); sync(); items = []; refresh(); }, 250) });
  searchEl.placeholder = { alerts: 'Search IP, scenario, site…', cloudflare: 'Search IP, note, country…' }[F.view] || 'Search IP, host, city, ASN…';
  if (document.activeElement !== searchEl) searchEl.value = F.q;
  const search = searchEl;
  const row1 = h('div', { class: 'f-row' }, search, F.view === 'cloudflare' ? null : countryMulti(),
    ips || evs ? [select('Service', facets?.services, F.service, (v) => { F.service = v; change(); }), select('Jail', facets?.jails, F.jail, (v) => { F.jail = v; change(); })] : null,
    als ? select('Scenario', facets?.scenarios, F.scenario, (v) => { F.scenario = v; change(); }) : null,
    als ? h('div', { class: 'f-grp' }, h('span', null, 'Result'), seg([['all', 'All'], ['active', 'Banned now'], ['ended', 'Ended'], ['recorded', 'Recorded only']], F.state, (v) => { F.state = v; change(); })) : null,
    ips ? h('div', { class: 'f-grp' }, h('span', null, 'Status'), seg([['all', 'All'], ['active', 'Active'], ['inactive', 'Expired']], F.status, (v) => { F.status = v; change(); })) : null,
    ips ? h('div', { class: 'f-grp' }, h('span', null, 'Kind'), seg([['all', 'All'], ['ban', 'Banned'], ['attempt', 'Attempts'], ...(sourceOn('cloudflare') ? [['edge', 'Edge']] : [])], F.kind, (v) => { F.kind = v; change(); })) : null,
    active ? h('button', { class: 'btn ghost', type: 'button', onclick: () => { Object.assign(F, { country: [], type: [], service: '', jail: '', q: '', status: 'all', kind: 'all', action: [], scenario: '', state: 'all' }); change(); } }, '✕ Clear filters') : null);
  const row2 = h('div', { class: 'f-row chips' },
    ...F.country.map((cc) => h('button', { class: 'chip on rm', type: 'button', title: 'Remove', onclick: () => { F.country = toggleIn(F.country, cc); change(); } }, flag(cc), ccNames.get(cc) || cc, ' ✕')),
    typeChips.length ? h('span', { class: 'f-lab' }, 'ATTACK TYPE') : null, ...typeChips,
    evs ? [h('span', { class: 'f-lab' }, 'ACTION'), ...ACTIONS.map(([v, l]) => chip(l, null, F.action.includes(v), () => { F.action = toggleIn(F.action, v); change(); }, C.ban))] : null);
  host.replaceChildren(row1, row2);
  if (focusSearch) search.focus();
}

const SORTS = { ip: 'ip', country: 'country', bans: 'bans', failures: 'failures', last_seen: 'last_seen', cf_events: 'cf_events', first_seen: 'first_seen' };
function th(label, key) {
  if (!key) return h('th', null, label);
  const on = F.sort === key;
  return h('th', { class: 'sortable' + (on ? ' on' : ''), 'aria-sort': on ? (F.order === 'asc' ? 'ascending' : 'descending') : 'none' },
    h('button', { type: 'button', onclick: () => { if (F.sort === key) F.order = F.order === 'desc' ? 'asc' : 'desc'; else { F.sort = key; F.order = key === 'ip' || key === 'country' ? 'asc' : 'desc'; } change(); } }, label, h('i', null, on ? (F.order === 'asc' ? '▲' : '▼') : '')));
}
const pills = (arr, cls) => h('span', { class: 'pills' }, (arr || []).slice(0, 3).map((x) => h('span', { class: 'pill ' + (cls || '') }, x)), (arr || []).length > 3 ? h('span', { class: 'pill dim' }, '+' + (arr.length - 3)) : null);
const where = (r) => h('span', { class: 'where' }, flag(r.cc), r.country && r.cc !== '--' ? r.country : h('span', { class: 'dim' }, 'Unknown'));

function drawTable(appended) {
  const t = $('#th-table');
  const ips = F.view === 'ips', als = F.view === 'alerts';
  $('#th-total').textContent = `${fmtNum(total)} ${VIEWS[F.view][1]}`;
  $('#th-more').hidden = items.length >= total;
  $('#th-more').textContent = `LOAD MORE (${fmtNum(total - items.length)})`;
  const cf = sourceOn('cloudflare');
  const head = als ? alertHead() : ips
    ? h('tr', null, th('', null), th('Country', 'country'), th('IP', 'ip'), th('City'), th('AS org'), th('Service / type'), th('Bans', 'bans'), th('Fails', 'failures'), cf ? th('Edge', 'cf_events') : null, th('Last seen', 'last_seen'), th('Ban expiry'))
    : h('tr', null, th('Time'), th('Action'), th('IP'), th('Country'), th('Service'), th('Attack type'), th('Detail'));
  const start = appended ? (t.tBodies[0]?.children.length || 0) : 0;
  const mkRow = als ? (r, i) => alertRow(r, Math.min(i - start, 16)) : ips ? (r, i) => h('tr', { class: 'row-anim', style: { '--i': Math.min(i - start, 16) }, tabindex: 0, onclick: () => openIp(r.ip), onkeydown: (e) => e.key === 'Enter' && openIp(r.ip) },
    h('td', null, h('span', { class: 'dot ' + (r.active ? 'on' : r.kind === 'ban' ? 'was' : ''), title: r.active ? 'Banned now' : r.kind })),
    h('td', null, where(r)), h('td', null, h('span', { class: 'mono ip' }, r.ip), r.is_cloudflare ? h('span', { class: 'pill edge', title: 'Cloudflare IP' }, 'CF') : null, r.edge_blocked ? h('span', { class: 'pill edge-on', title: "Blocked at Cloudflare's edge" }, '⊘ EDGE') : null, r.listed ? h('span', { class: 'pill listed', title: "On CrowdSec's community blocklist" }, 'LISTED') : null), h('td', { class: 'wrap' }, r.city || '–'), h('td', { class: 'wrap org' }, r.as_org || '–'),
    h('td', null, pills(r.services), pills(r.attack_types, 'cy')), h('td', { class: 'num mono', style: r.bans ? { color: C.ban } : null }, fmtNum(r.bans)), h('td', { class: 'num mono', style: { color: C.fail } }, fmtNum(r.failures)),
    cf ? h('td', { class: 'num mono', style: { color: C.edge } }, fmtNum(r.cf_events)) : null,
    h('td', { class: 'nw' }, agoEl(r.last_seen)), h('td', { class: 'nw' }, r.active ? (r.permanent ? h('span', { class: 'badge ban' }, 'PERMANENT') : cdEl(r.ban_end)) : '–'))
    : (r, i) => h('tr', { class: 'row-anim', style: { '--i': Math.min(i - start, 16) }, tabindex: 0, onclick: () => openIp(r.ip), onkeydown: (e) => e.key === 'Enter' && openIp(r.ip) },
      h('td', { class: 'nw mono' }, agoEl(r.ts)), h('td', null, h('span', { class: 'badge ' + (ACTION_CLASS[r.action] || '') }, (r.action || '?').toUpperCase())),
      h('td', null, h('span', { class: 'mono ip' }, r.ip)), h('td', null, where(r)), h('td', null, r.service || r.jail || '–'), h('td', null, r.attack_type ? h('span', { class: 'pill cy' }, r.attack_type) : '–'),
      h('td', { class: 'dim wrap' }, [r.duration ? `duration ${r.duration}` : null, r.ban_end ? `until ${fmtTime(r.ban_end)}` : null, r.count != null ? `#${r.count}` : null].filter(Boolean).join(' · ') || '–'));
  if (!appended) {
    t.replaceChildren(h('thead', null, head), h('tbody'));
  } else t.tHead.replaceChildren(head);
  const body = t.tBodies[0];
  if (!items.length) { body.replaceChildren(h('tr', null, h('td', { colspan: 12, class: 'empty-cell' }, h('div', { class: 'empty' }, h('span', { class: 'empty-ico' }, '◌'), 'Nothing matches these filters.')))); return; }
  const frag = document.createDocumentFragment();
  items.slice(start).forEach((r, j) => frag.append(mkRow(r, start + j)));
  body.append(frag);
}

async function exportCsv() {
  const btn = $('#th-csv'); btn.disabled = true;
  try {
    const d = await get(VIEWS[F.view][0], query({ limit: 1000, offset: 0 }));
    const rows = d.items || [];
    const cols = F.view === 'alerts' ? ['ts', 'scenario', 'attack_type', 'ip', 'value', 'cc', 'country', 'target', 'events', 'state', 'until', 'message']
      : F.view === 'cloudflare' ? ['value', 'mode', 'made_by', 'jail', 'zone', 'note', 'created', 'banned', 'leftover'] : F.view === 'ips'
      ? ['ip', 'cc', 'country', 'city', 'as_org', 'asn', 'rdns', 'kind', 'active', 'ban_end', 'bans', 'failures', 'escalations', 'cf_events', 'first_seen', 'last_seen', 'jails', 'services', 'attack_types']
      : ['id', 'ts', 'action', 'jail', 'service', 'attack_type', 'ip', 'cc', 'country', 'city', 'count', 'duration', 'ban_end'];
    const iso = (k, v) => (['ts', 'ban_end', 'first_seen', 'last_seen', 'until', 'created'].includes(k) && v ? new Date(v * 1000).toISOString() : v);
    const csv = [cols.join(','), ...rows.map((r) => cols.map((c) => csvCell(iso(c, r[c]))).join(','))].join('\r\n');
    downloadText(`threat-grid-${F.view}-${state.range}.csv`, csv);
    toast(`Exported ${rows.length} rows${(d.total || 0) > rows.length ? ` (of ${d.total})` : ''}`, { kind: 'ok' });
  } catch (e) { toast(e.message, { kind: 'err', title: 'Export failed' }); } finally { btn.disabled = false; }
}
