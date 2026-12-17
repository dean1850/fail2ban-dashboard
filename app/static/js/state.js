// Shared app state, tiny event bus and hash router helpers.
export const RANGES = ['1h', '24h', '7d', '30d', '90d', '1y', 'all'];
export const state = {
  range: (() => { const r = localStorage.getItem('f2b_range'); return RANGES.includes(r) ? r : '24h'; })(),
  session: null,
  summary: null,
  tab: 'map',
};
export const bus = new EventTarget();
export const emit = (name, detail) => bus.dispatchEvent(new CustomEvent(name, { detail }));
export const on = (name, fn) => bus.addEventListener(name, (e) => fn(e.detail));

export const sourceOn = (k) => !!state.summary?.sources?.[k]?.enabled;

export function parseHash() {
  const raw = location.hash.slice(1);
  const i = raw.search(/[?&]/);
  const tab = (i < 0 ? raw : raw.slice(0, i)) || 'map';
  return { tab, params: new URLSearchParams(i < 0 ? '' : raw.slice(i + 1)) };
}
export function writeHash(tab, params, replace = true) {
  const s = params.toString();
  const hash = '#' + tab + (s ? '?' + s : '');
  if (hash === location.hash) return;
  history[replace ? 'replaceState' : 'pushState'](null, '', hash);
}
export function patchHash(patch, replace = true) {
  const { tab, params } = parseHash();
  for (const [k, v] of Object.entries(patch)) { if (v == null || v === '') params.delete(k); else params.set(k, v); }
  writeHash(tab, params, replace);
}
