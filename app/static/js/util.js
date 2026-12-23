// Shared helpers: DOM builder, escaping, formatting, flags, time-ago / countdown ticker.
export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/** "1 ban", "3 bans" */
export const plural = (n, one, many = one + 's') => `${fmtNum(n ?? 0)} ${n === 1 ? one : many}`;

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** Safe element builder. Strings become text nodes (never HTML). */
export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'style' && typeof v === 'object') { for (const [sk, sv] of Object.entries(v)) { if (sk.startsWith('--')) el.style.setProperty(sk, sv); else el.style[sk] = sv; } }
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else el.setAttribute(k, v === true ? '' : v);
    }
  }
  const add = (k) => {
    if (k == null || k === false) return;
    if (Array.isArray(k)) k.forEach(add);
    else el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  };
  kids.forEach(add);
  return el;
}

export function svgEl(tag, attrs = {}) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

export const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
export const hidden = () => document.hidden;

export function flagEmoji(cc) {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return '';
  return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}
export const flag = (cc, extra = '') => h('span', { class: 'flag ' + extra, 'aria-hidden': 'true' }, flagEmoji(cc) || '·');

export const fmtNum = (n) => (n == null || isNaN(n) ? '–' : Number(n).toLocaleString());
export const fmtCompact = (n) => (n == null ? '–' : Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 }).format(n));
export const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '–');
export const fmtShort = (ts) => (ts ? new Date(ts * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '–');

export function ago(ts, now = Date.now() / 1000) {
  if (!ts) return '–';
  const d = Math.max(0, now - ts);
  if (d < 5) return 'just now';
  if (d < 60) return Math.floor(d) + 's ago';
  if (d < 3600) return Math.floor(d / 60) + 'm ago';
  if (d < 86400) return Math.floor(d / 3600) + 'h ago';
  if (d < 86400 * 45) return Math.floor(d / 86400) + 'd ago';
  return new Date(ts * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
export function countdown(until, now = Date.now() / 1000) {
  const d = Math.floor(until - now);
  if (d <= 0) return 'expired';
  const dd = Math.floor(d / 86400), hh = Math.floor((d % 86400) / 3600), mm = Math.floor((d % 3600) / 60), ss = d % 60;
  if (dd) return `${dd}d ${hh}h ${String(mm).padStart(2, '0')}m`;
  if (hh) return `${hh}h ${String(mm).padStart(2, '0')}m ${String(ss).padStart(2, '0')}s`;
  if (mm) return `${mm}m ${String(ss).padStart(2, '0')}s`;
  return `${ss}s`;
}
/** Element whose text re-renders every second without refetching. */
export const agoEl = (ts, cls = '') => h('span', { class: 'ago ' + cls, 'data-ago': ts || '', title: fmtTime(ts) }, ago(ts));
export const cdEl = (until, cls = '') => h('span', { class: 'cd mono ' + cls, 'data-cd': until || '' }, countdown(until));

let tickTimer;
export function startTicker() {
  const tick = () => {
    if (document.hidden) return;
    const now = Date.now() / 1000;
    for (const e of document.querySelectorAll('[data-ago]')) { const t = +e.dataset.ago; if (t) e.textContent = ago(t, now); }
    for (const e of document.querySelectorAll('[data-cd]')) { const t = +e.dataset.cd; if (t) e.textContent = countdown(t, now); }
    const c = document.getElementById('clock');
    if (c) c.textContent = new Date().toLocaleTimeString(undefined, { hour12: false });
  };
  tick();
  clearInterval(tickTimer);
  tickTimer = setInterval(tick, 1000);
  document.addEventListener('visibilitychange', tick);
}

/** Count a number up (or between values) inside el. */
export function countUp(el, to, fmt = fmtNum, dur = 900) {
  const from = el._v ?? 0;
  el._v = to;
  cancelAnimationFrame(el._raf);
  if (to == null || reduced() || document.hidden || from === to) { el.textContent = to == null ? '–' : fmt(to); return; }
  const t0 = performance.now();
  const step = (t) => {
    const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
    el.textContent = fmt(Math.round(from + (to - from) * e));
    if (p < 1) el._raf = requestAnimationFrame(step);
  };
  el._raf = requestAnimationFrame(step);
}

export function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

export function pct(a, b) {
  if (a == null || b == null) return null;
  if (b === 0) return a === 0 ? 0 : null;
  return ((a - b) / b) * 100;
}

/** "crowdsecurity/http-probing" → "http-probing", with the full name as tooltip. */
export const scenarioEl = (s) => h('span', { title: s }, String(s || '–').split('/').pop());

export function copyText(text) {
  const fallback = () => {
    // plain http pages have no clipboard API
    const t = h('textarea', { style: { position: 'fixed', opacity: 0 } }); t.value = text;
    (document.querySelector('#modal:not([hidden]) .modal') || document.body).append(t); t.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { /* reported below */ }
    t.remove();
    return ok;
  };
  return navigator.clipboard?.writeText ? navigator.clipboard.writeText(text).then(() => true, fallback) : Promise.resolve(fallback());
}

export const ACTION_CLASS = { Ban: 'ban', 'Restore Ban': 'ban', 'Increase Ban': 'inc', Unban: 'unban', 'Repeal Ban': 'unban', Found: 'found' };
export const isBanAction = (a) => a === 'Ban' || a === 'Restore Ban' || a === 'Increase Ban';

export function ipLink(ip, onOpen) {
  return h('button', { class: 'iplink mono', type: 'button', onclick: (e) => { e.stopPropagation(); onOpen(ip); } }, ip);
}

export function csvCell(v) {
  if (v == null) return '';
  const s = Array.isArray(v) ? v.join('; ') : String(v);
  // neutralise spreadsheet formula injection
  const safe = typeof v !== 'number' && /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
  return /[",\n\r]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
}
export function downloadText(name, text, type = 'text/csv') {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
