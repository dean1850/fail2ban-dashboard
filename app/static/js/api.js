// Fetch wrapper (relative URLs only), 401 handling and SSE with polling fallback.
export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
let unauthHandler = () => {};
export const onUnauth = (fn) => { unauthHandler = fn; };

function qs(params) {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) if (v != null && v !== '') u.set(k, v);
  const s = u.toString();
  return s ? '?' + s : '';
}
export async function req(path, { method = 'GET', params, body, signal } = {}) {
  const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' }, signal };
  if (method !== 'GET') {
    opts.headers['X-Requested-With'] = 'fetch';
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body ?? {});
  }
  const r = await fetch(path + qs(params), opts);
  let data = null;
  try { data = await r.json(); } catch { /* not json */ }
  if (r.status === 401 && path !== 'api/login') unauthHandler();
  if (!r.ok) {
    let d = data?.detail;
    if (Array.isArray(d)) d = d.map((x) => x?.msg || JSON.stringify(x)).join('; ');
    throw new ApiError(r.status, (typeof d === 'string' && d) || r.statusText || 'Request failed');
  }
  return data;
}
export const get = (path, params, signal) => req(path, { params, signal });
export const post = (path, body) => req(path, { method: 'POST', body });

/**
 * Open the SSE stream. status callback receives 'live' | 'polling' | 'offline'.
 * While not live, `poll()` is called every pollSeconds(). Reconnects with exponential backoff (max 60 s).
 */
export function createStream({ onUpdate, onHello, onStatus, poll, pollSeconds }) {
  let es, backoff = 2000, retryT, pollT, stopped = false;
  const startPoll = () => {
    clearInterval(pollT);
    pollT = setInterval(() => { if (!document.hidden) poll(); }, Math.max(3, pollSeconds() || 10) * 1000);
  };
  const connect = () => {
    if (stopped) return;
    try { es = new EventSource('api/stream'); } catch { fail(); return; }
    es.addEventListener('hello', (e) => {
      backoff = 2000; clearInterval(pollT); onStatus('live');
      try { onHello?.(JSON.parse(e.data)); } catch { /* ignore */ }
    });
    es.addEventListener('update', (e) => {
      backoff = 2000; clearInterval(pollT); onStatus('live');
      try { onUpdate(JSON.parse(e.data)); } catch { /* ignore bad frame */ }
    });
    es.onerror = fail;
  };
  const fail = () => {
    es?.close();
    if (stopped) return;
    onStatus(navigator.onLine ? 'polling' : 'offline');
    startPoll();
    clearTimeout(retryT);
    retryT = setTimeout(connect, backoff);
    backoff = Math.min(60000, backoff * 2);
  };
  connect();
  return { stop() { stopped = true; es?.close(); clearTimeout(retryT); clearInterval(pollT); } };
}
