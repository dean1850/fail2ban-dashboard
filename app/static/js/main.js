// Boot, router, header/KPIs, refresh loop and live stream.
import { openGuide } from './guide.js';
import { polyfillCountryFlagEmojis } from '../vendor/flag-polyfill.mjs';
import { get, post, onUnauth, createStream } from './api.js';
import { state, bus, on, emit, RANGES, parseHash, writeHash, patchHash, sourceOn } from './state.js';
import { h, svgEl, $, $$, flag, fmtNum, countUp, startTicker, pct, plural, isBanAction, reduced } from './util.js';
import { sparkline, C, hideTip } from './charts.js';
import { toast } from './toast.js';
import { showLogin } from './login.js';
import { LOGO } from './logo.js';
import { openIp, closeCard, refreshCard, initCard, currentIp } from './infocard.js';
import * as map from './map.js';
import * as threats from './threats.js';
import * as analytics from './analytics.js';

try { polyfillCountryFlagEmojis('Twemoji Country Flags', 'vendor/fonts/TwemojiCountryFlags.woff2'); } catch { /* flags fall back to system font */ }

const TABS = { map, threats, analytics };
const dirty = { map: true, threats: true, analytics: true };
let stream = null, started = false, lastRefresh = 0, refreshT = null, kpiBuilt = false;
const dismissed = new Set();

/* ---------- boot ---------- */
async function boot() {
  $('#logo').innerHTML = LOGO;
  onUnauth(() => { if (state.session?.auth_enabled) goLogin(); });
  document.addEventListener('visibilitychange', () => {
    document.body.classList.toggle('paused', document.hidden);
    if (!document.hidden && started) requestRefresh(true);
  });
  try { state.session = await get('api/session'); }
  catch { state.session = { auth_enabled: false, authenticated: true, can_control: false, version: '' }; toast('Cannot reach the API', { kind: 'err' }); }
  if (state.session.auth_enabled && !state.session.authenticated) return goLogin();
  start();
}
function goLogin() {
  stream?.stop(); stream = null; started = false;
  closeCard({ updateHash: false });
  showLogin(async () => { state.session = await get('api/session'); start(); });
}

async function start() {
  $('#login').hidden = true; $('#app').hidden = false;
  if (started) return;
  started = true;
  const s = state.session;
  $('#foot-ver').textContent = s.version ? 'v' + s.version : 'v–';
  $('#user').hidden = !(s.auth_enabled && s.authenticated);
  $('#user-name').textContent = s.user || 'user';
  buildRange(); startTicker(); initCard(); wireUser();
  try { await map.init(); } catch (e) { console.warn('map init', e); }
  try { await loadSummary(); } catch (e) { if (e.status !== 401) toast('Could not load summary: ' + e.message, { kind: 'err' }); }
  route(true);
  stream = createStream({
    onStatus: setLive, poll: () => requestRefresh(true), pollSeconds: () => state.summary?.refresh_seconds,
    onUpdate: onStreamUpdate,
  });
}

/* ---------- header ---------- */
function buildRange() {
  const box = $('#range');
  box.replaceChildren(...RANGES.map((r) => h('button', { type: 'button', 'data-r': r, class: r === state.range ? 'on' : '', onclick: () => setRange(r) }, r.toUpperCase())));
}
function setRange(r) {
  if (r === state.range) return;
  state.range = r; localStorage.setItem('f2b_range', r);
  $$('#range button').forEach((b) => b.classList.toggle('on', b.dataset.r === r));
  Object.keys(dirty).forEach((k) => (dirty[k] = true));
  requestRefresh(true);
}
function wireUser() {
  $('#guide-btn').onclick = openGuide;
  const btn = $('#user-btn'), menu = $('#user-menu');
  btn.onclick = (e) => { e.stopPropagation(); menu.hidden = !menu.hidden; btn.setAttribute('aria-expanded', !menu.hidden); };
  document.addEventListener('click', () => { menu.hidden = true; });
  $('#logout-btn').onclick = async () => { try { await post('api/logout'); } catch { /* ignore */ } location.hash = '#map'; goLogin(); };
}
function setLive(st) {
  const el = $('#live');
  el.dataset.state = st;
  $('b', el).textContent = st === 'live' ? 'LIVE' : st === 'polling' ? 'POLLING' : 'OFFLINE';
}

const SRC = [['log', 'LOG'], ['socket', 'SOCKET'], ['geoip', 'GEO'], ['npm', 'NPM'], ['crowdsec', 'CROWDSEC'], ['cloudflare', 'CF'], ['edge', 'EDGE'], ['rdns', 'DNS']];
function drawLights(sources) {
  $('#lights').replaceChildren(...SRC.map(([k, l]) => {
    const s = sources?.[k];
    const st = !s ? 'off' : !s.enabled ? 'off' : s.ok ? 'ok' : 'warn';
    const detail = s?.detail || (s ? '' : 'unknown');
    return h('span', { class: 'light ' + st, tabindex: 0, 'data-tip': `${l}: ${!s?.enabled ? 'disabled' : s.ok ? 'OK' : 'problem'}${detail ? ' · ' + detail : ''}`, 'aria-label': `${l} ${st}` }, h('i'), l);
  }));
}
function drawWarnings(list) {
  const box = $('#warnings');
  box.replaceChildren(...(list || []).filter((w) => !dismissed.has(w)).map((w) => h('div', { class: 'warn-bar', role: 'alert' }, h('span', { class: 'wi' }, '⚠'), h('span', null, w),
    h('button', { class: 'tx', 'aria-label': 'Dismiss', onclick: (e) => { dismissed.add(w); e.currentTarget.parentElement.remove(); } }, '×'))));
}

/* ---------- KPIs ---------- */
const KPIS = [
  { id: 'active_bans', label: 'Active bans', spark: 'bans', color: C.ban, alarm: true },
  { id: 'bans', label: 'Bans', prev: 'bans_prev', spark: 'bans', color: C.ban },
  { id: 'failures', label: 'Failed attempts', prev: 'failures_prev', spark: 'failures', color: C.fail },
  { id: 'unique_ips', label: 'Unique IPs', prev: 'unique_ips_prev', color: C.cyan },
  { id: 'countries', label: 'Countries', color: C.cyan },
  { id: 'cf_events', label: 'Cloudflare events', prev: 'cf_events_prev', spark: 'cf_events', color: C.edge, src: 'cloudflare', note: (k) => (k.cf_rules != null ? `${plural(k.cf_rules, 'IP access rule')} in Cloudflare` : '') },
  { id: 'cs_alerts', label: 'CrowdSec alerts', prev: 'cs_alerts_prev', spark: 'cs_alerts', color: C.ok, src: 'crowdsec' },
  { id: 'cs_stopped', label: 'Blocklist hits', prev: 'cs_stopped_prev', spark: 'cs_stopped', color: C.ok, src: 'crowdsec', note: (k) => `Requests refused because the visitor is one of ${fmtNum(k.cs_listed)} IPs on CrowdSec's community blocklist` },
  { id: 'edge_blocked', label: 'Edge blocks', color: C.edge, src: 'edge' },
];
function drawKpis(s) {
  const box = $('#kpis');
  if (!kpiBuilt) {
    box.replaceChildren(...KPIS.map((k, i) => h('div', { class: 'panel kpi', id: 'kpi-' + k.id, style: { '--c': k.color, '--i': i } },
      h('span', { class: 'kpi-l' }, k.label), h('b', { class: 'kpi-v' }, '–'), h('span', { class: 'kpi-d mono' }), svgEl('svg', { class: 'kpi-s', 'aria-hidden': 'true' }))));
    kpiBuilt = true;
  }
  const kp = s.kpis || {};
  for (const k of KPIS) {
    const el = $('#kpi-' + k.id);
    el.hidden = !!k.src && !sourceOn(k.src);
    countUp($('.kpi-v', el), kp[k.id]);
    if (k.alarm) el.classList.toggle('alarm', (kp[k.id] || 0) > 0);
    const d = $('.kpi-d', el);
    const p = k.prev ? pct(kp[k.id], kp[k.prev]) : null;
    if (p == null || !isFinite(p)) { d.textContent = k.prev && kp[k.prev] === 0 && kp[k.id] > 0 ? '▲ new' : ''; d.className = 'kpi-d mono' + (d.textContent ? ' up' : ''); }
    else { d.textContent = `${p > 0 ? '▲' : p < 0 ? '▼' : '■'} ${Math.abs(p).toFixed(0)}%`; d.className = 'kpi-d mono ' + (p > 0 ? 'up' : p < 0 ? 'down' : ''); d.title = `vs previous period (${fmtNum(kp[k.prev])})`; }
    if (k.note) el.title = k.note(kp);
    const sv = $('svg', el);
    if (k.spark && s.spark?.[k.spark]) { sv.style.display = ''; sparkline(sv, s.spark[k.spark], k.color); } else sv.style.display = 'none';
  }
}

async function loadSummary() {
  const s = await get('api/summary', { range: state.range });
  state.summary = s;
  drawLights(s.sources); drawWarnings(s.warnings); drawKpis(s);
  return s;
}

/* ---------- router ---------- */
function setTab(tab, push = true) {
  if (!TABS[tab]) tab = 'map';
  const { params } = parseHash();
  state.tab = tab;
  if (push) { const np = new URLSearchParams(); const ip = params.get('ip'); if (ip) np.set('ip', ip); if (tab === 'threats') { /* threats restores its own filters */ } writeHash(tab, tab === 'threats' ? params : np, false); }
  $$('#tabs button').forEach((b) => { const on = b.dataset.tab === tab; b.classList.toggle('on', on); b.setAttribute('aria-selected', on); });
  $$('.tab').forEach((t) => t.classList.toggle('on', t.id === 'tab-' + tab));
  hideTip();
  if (tab === 'map') map.show();
  if (dirty[tab] || tab === 'map') { dirty[tab] = false; TABS[tab].refresh(); }
}
function route(first = false) {
  const { tab, params } = parseHash();
  if (tab === 'threats' && !first) threats.reloadFromHash();
  if (first && tab === 'threats') threats.reloadFromHash();
  if (tab !== state.tab || first) setTab(tab, false);
  const ip = params.get('ip');
  if (ip && ip !== currentIp()) openIp(ip, { updateHash: false });
  else if (!ip && currentIp()) closeCard({ updateHash: false });
}
window.addEventListener('hashchange', () => { if (started) route(); });
$('#tabs').addEventListener('click', (e) => { const b = e.target.closest('button[data-tab]'); if (b) setTab(b.dataset.tab); });

/* ---------- refresh loop ---------- */
function requestRefresh(force = false) {
  if (!started) return;
  const wait = force ? 0 : Math.max(0, 2000 - (Date.now() - lastRefresh));
  if (refreshT) return;
  refreshT = setTimeout(async () => {
    refreshT = null; lastRefresh = Date.now();
    if (document.hidden) return;
    Object.keys(dirty).forEach((k) => (dirty[k] = k !== state.tab));
    try { await loadSummary(); } catch (e) { if (e.status !== 401) setLive('polling'); return; }
    TABS[state.tab].refresh();
    if (state.tab !== 'map') map.refresh();
    refreshCard();
  }, wait);
}
on('data-changed', () => requestRefresh(true));

// One toast per IP and jail: a ban and its "Increase Ban" arrive together
const recentToasts = new Map();
function onStreamUpdate(u) {
  const latest = u?.latest || [];
  const now = Date.now();
  const batch = new Map();
  for (const e of latest) {
    if (!isBanAction(e.action)) continue;
    const key = e.ip + '|' + e.jail;
    if (now - (recentToasts.get(key) || 0) < 15000) continue;
    const prev = batch.get(key);
    if (!prev || (e.action === 'Increase Ban' && e.duration)) batch.set(key, { ...e, action: prev ? 'Ban' : e.action, duration: e.duration || prev?.duration });
  }
  const bans = [...batch.values()];
  bans.forEach((e) => recentToasts.set(e.ip + '|' + e.jail, now));
  if (recentToasts.size > 300) recentToasts.clear();
  map.pushFeed(latest);
  bans.slice(0, 3).forEach((e, i) => {
    const label = e.action === 'Restore Ban' ? 'RESTORED' : 'BAN';
    const extra = e.duration ? ` · ${e.duration}` : '';
    setTimeout(() => {
      toast([flag(e.cc), ` ${e.country && e.cc !== '--' ? e.country : 'Unknown'} · ${e.service || e.jail || ''}${extra}`], { kind: 'ban', title: `${label} ${e.ip}`, icon: '⚠' });
      if (state.tab === 'map') map.flashBan(e);
    }, i * 600);
  });
  if (bans.length > 3) toast(`+${bans.length - 3} more bans`, { kind: 'ban' });
  requestRefresh();
}

boot();
