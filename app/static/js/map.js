// MAP tab: d3 world map, clustered markers, arcs/comets, live feed and top countries.
import { get } from './api.js';
import { state, sourceOn } from './state.js';
import { h, $, flag, flagEmoji, agoEl, fmtNum, fmtTime, reduced, ACTION_CLASS, ipLink, svgEl, plural } from './util.js';
import { C, hbars, attachTip, showTip, hideTip, empty } from './charts.js';
import { openIp } from './infocard.js';

const KIND_COLOR = { ban: C.ban, attempt: C.fail, edge: C.edge };
const KIND_RANK = { ban: 3, attempt: 2, edge: 1 };
const layers = { ban: true, attempt: true, edge: true };
let activeOnly = false;

let svg, root, zoomG, countryG, arcG, dotG, homeG, fxG, proj, path, zoom, W = 0, H = 0, k = 1;
let features = [], numToCc = {}, topo, ready = false, data = null, mapSeq = 0, clusterCell = 0.5;
let countryByCc = new Map();
const feedRows = [];
const pointByIp = new Map();

export async function init() {
  svg = d3.select('#map-svg');
  buildControls();
  try {
    const [t, cc] = await Promise.all([d3.json('data/countries-50m.json'), d3.json('data/countries.json')]);
    for (const [a2, v] of Object.entries(cc)) numToCc[v.num] = a2;
    features = topojson.feature(t, t.objects.countries).features.filter((f) => String(f.id) !== '010');
  } catch (e) { msg('Could not load map data'); }
  const wrap = $('#map-wrap');
  new ResizeObserver(() => { if (wrap.clientWidth > 0) layout(); }).observe(wrap);
  layout();
  document.addEventListener('visibilitychange', () => document.body.classList.toggle('paused', document.hidden));
  loadFeed();
}

function msg(t) { const m = $('#map-msg'); m.hidden = !t; m.textContent = t || ''; }

function buildControls() {
  const L = $('#map-layers');
  const mk = (key, label, color) => h('button', { class: 'tog on', type: 'button', 'aria-pressed': 'true', style: { '--c': color }, onclick: (e) => {
    layers[key] = !layers[key]; e.currentTarget.classList.toggle('on', layers[key]); e.currentTarget.setAttribute('aria-pressed', layers[key]); render(); } }, h('i'), label);
  L.replaceChildren(mk('ban', 'Bans', C.ban), mk('attempt', 'Attempts', C.fail), mk('edge', 'Edge', C.edge),
    h('button', { class: 'tog', type: 'button', 'aria-pressed': 'false', style: { '--c': C.cyan }, onclick: (e) => { activeOnly = !activeOnly; e.currentTarget.classList.toggle('on', activeOnly); e.currentTarget.setAttribute('aria-pressed', activeOnly); render(); } }, h('i'), 'Active only'));
  $('#map-legend').replaceChildren(
    ...[['ban', 'Banned'], ['attempt', 'Failed attempts'], ['edge', 'Cloudflare edge']].map(([kk, l]) => h('span', null, h('i', { style: { background: KIND_COLOR[kk] } }), l)),
    h('span', null, h('i', { class: 'ring' }), 'Active ban'), h('span', null, h('i', { class: 'homei' }), 'Home'));
  $('#z-in').onclick = () => svg.transition().duration(300).call(zoom.scaleBy, 1.7);
  $('#z-out').onclick = () => svg.transition().duration(300).call(zoom.scaleBy, 1 / 1.7);
  $('#z-reset').onclick = () => svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity);
}

function layout() {
  const wrap = $('#map-wrap');
  W = wrap.clientWidth; H = wrap.clientHeight;
  if (!W || !H) return;
  svg.attr('viewBox', `0 0 ${W} ${H}`).attr('width', W).attr('height', H);
  proj = d3.geoNaturalEarth1().fitExtent([[6, 6], [W - 6, H - 6]], { type: 'Sphere' });
  path = d3.geoPath(proj);
  svg.selectAll('*').remove();
  const defs = svg.append('defs');
  const f = defs.append('filter').attr('id', 'glow').attr('x', '-50%').attr('y', '-50%').attr('width', '200%').attr('height', '200%');
  f.append('feGaussianBlur').attr('stdDeviation', 2.2).attr('result', 'b');
  const m = f.append('feMerge'); m.append('feMergeNode').attr('in', 'b'); m.append('feMergeNode').attr('in', 'SourceGraphic');
  svg.append('path').attr('class', 'sphere').attr('d', path({ type: 'Sphere' }));
  zoomG = svg.append('g');
  zoomG.append('path').attr('class', 'graticule').attr('d', path(d3.geoGraticule10()));
  countryG = zoomG.append('g');
  arcG = zoomG.append('g').attr('class', 'arcs');
  dotG = zoomG.append('g').attr('class', 'dots');
  homeG = zoomG.append('g').attr('class', 'home');
  fxG = zoomG.append('g').attr('class', 'fx').style('pointer-events', 'none');
  countryG.selectAll('path').data(features).join('path').attr('class', 'country').attr('d', path)
    .each(function (d) { d3.select(this).attr('data-cc', numToCc[String(d.id).padStart(3, '0')] || ''); });
  countryG.selectAll('path').append('title');
  zoom = d3.zoom().scaleExtent([1, 12]).extent([[0, 0], [W, H]]).translateExtent([[0, 0], [W, H]])
    .on('zoom', (e) => {
      k = e.transform.k; zoomG.attr('transform', e.transform); hidePop();
      dotG.selectAll('g.mk').attr('transform', mkT); homeG.selectAll('g.hm').attr('transform', mkT);
    })
    .on('end', () => { const cell = Math.max(0.4, 2.2 / k); if (Math.abs(cell - clusterCell) / clusterCell > 0.3) { clusterCell = cell; render(); } });
  svg.call(zoom).on('dblclick.zoom', null);
  svg.on('click', hidePop);
  k = 1; ready = true;
  tintCountries();
  render();
}

const mkT = (d) => `translate(${d.x},${d.y}) scale(${1 / k})`;

function tintCountries() {
  if (!countryG) return;
  const cs = data?.countries || [];
  countryByCc = new Map(cs.map((c) => [c.cc, c]));
  const maxB = d3.max(cs, (c) => c.bans) || 0;
  const s = d3.scaleSqrt([0, Math.max(1, maxB)], [0, 1]);
  const col = (t) => d3.interpolateRgb('#0b1426', '#9e1632')(t);
  countryG.selectAll('path.country').each(function () {
    const cc = this.dataset.cc, c = countryByCc.get(cc);
    const v = c ? c.bans : 0;
    d3.select(this).transition().duration(reduced() ? 0 : 700).attr('fill', v > 0 ? col(.25 + .75 * s(v)) : c && c.failures > 0 ? '#14203a' : '#0b1426')
      .attr('stroke', v > 0 ? 'rgba(255,90,120,.65)' : 'rgba(0,229,255,.32)');
    const t = this.querySelector('title'); if (t) t.textContent = c ? `${c.country}: ${plural(c.bans, 'ban')}, ${plural(c.failures, 'failure')}` : '';
  });
}

export async function refresh() {
  const my = ++mapSeq;
  try {
    const d = await get('api/map', { range: state.range });
    if (my !== mapSeq) return;
    data = d; pointByIp.clear();
    (d.points || []).forEach((p) => pointByIp.set(p.ip, p));
    msg('');
    tintCountries(); render(); renderTop(); loadFeed();
  } catch (e) { if (e.status !== 401) msg('Map data unavailable: ' + e.message); }
}
export function show() { layout(); }

function visiblePoints() {
  return (data?.points || []).filter((p) => p.lat != null && p.lon != null && layers[p.kind || 'attempt'] && (!activeOnly || p.active));
}

function cluster(points) {
  const m = new Map();
  for (const p of points) {
    const key = Math.round(p.lat / clusterCell) + ':' + Math.round(p.lon / clusterCell);
    let c = m.get(key);
    if (!c) { c = { key, pts: [], lat: 0, lon: 0 }; m.set(key, c); }
    c.pts.push(p);
  }
  return [...m.values()].map((c) => {
    const n = c.pts.length;
    c.lat = d3.mean(c.pts, (p) => p.lat); c.lon = d3.mean(c.pts, (p) => p.lon);
    const [x, y] = proj([c.lon, c.lat]) || [NaN, NaN];
    c.x = x; c.y = y;
    c.kind = c.pts.reduce((a, p) => (KIND_RANK[p.kind] > KIND_RANK[a] ? p.kind : a), 'edge');
    c.active = c.pts.some((p) => p.active);
    c.w = d3.sum(c.pts, (p) => (p.bans || 0) + (p.failures || 0) + (p.cf_events || 0) * .3);
    c.n = n;
    return c;
  }).filter((c) => isFinite(c.x));
}

function render() {
  if (!ready || !dotG) return;
  const cl = cluster(visiblePoints());
  const rs = d3.scaleSqrt([0, Math.max(4, d3.max(cl, (c) => c.w) || 4)], [3.5, 12]);
  const r = (c) => rs(c.w) + (c.n > 1 ? 2 : 0);
  const sel = dotG.selectAll('g.mk').data(cl, (c) => c.key);
  sel.exit().transition().duration(reduced() ? 0 : 250).style('opacity', 0).remove();
  const en = sel.enter().append('g').attr('class', 'mk').attr('transform', mkT).style('cursor', 'pointer');
  const inner = en.append('g').attr('class', 'mk-in');
  inner.append('circle').attr('class', 'ping');
  inner.append('circle').attr('class', 'halo');
  inner.append('circle').attr('class', 'core');
  inner.append('text').attr('class', 'cnt').attr('text-anchor', 'middle').attr('dy', '0.35em');
  en.on('pointerenter', (e, c) => hover(e, c)).on('pointermove', (e, c) => hover(e, c)).on('pointerleave', hideTip)
    .on('click', (e, c) => { e.stopPropagation(); hideTip(); click(e, c); });
  const all = en.merge(sel).attr('transform', mkT);
  all.style('opacity', 1);
  all.select('.ping').attr('display', (c) => (c.active ? null : 'none')).attr('r', r).attr('stroke', (c) => KIND_COLOR[c.kind]);
  all.select('.halo').attr('r', (c) => r(c) * 2).attr('fill', (c) => KIND_COLOR[c.kind]);
  all.select('.core').attr('fill', (c) => KIND_COLOR[c.kind]).attr('stroke', '#04060d').attr('stroke-width', 1)
    .transition().duration(reduced() ? 0 : 500).attr('r', r);
  all.select('.cnt').text((c) => (c.n > 1 ? (c.n > 99 ? '99+' : c.n) : '')).style('font-size', (c) => Math.max(8, Math.min(11, r(c) * .9)) + 'px');
  renderHome(); renderArcs();
}

function renderHome() {
  const hm = data?.home || state.summary?.home;
  const arr = hm && hm.lat != null ? [{ ...hm, x: proj([hm.lon, hm.lat])[0], y: proj([hm.lon, hm.lat])[1] }] : [];
  const s = homeG.selectAll('g.hm').data(arr);
  s.exit().remove();
  const en = s.enter().append('g').attr('class', 'hm');
  en.append('circle').attr('class', 'ping home-ping').attr('r', 7);
  en.append('circle').attr('class', 'hcore').attr('r', 5).attr('filter', 'url(#glow)');
  en.append('text').attr('class', 'hlabel').attr('x', 10).attr('y', 4);
  en.merge(s).attr('transform', mkT).select('.hlabel').text((d) => d.label || 'HOME');
}

function arcD(a, b) {
  const mx = (a[0] + b[0]) / 2, my = (a[1] + b[1]) / 2, d = Math.hypot(b[0] - a[0], b[1] - a[1]);
  return `M${a[0]},${a[1]}Q${mx},${my - d * 0.32} ${b[0]},${b[1]}`;
}
function renderArcs() {
  const hm = data?.home || state.summary?.home;
  if (!hm || hm.lat == null) { arcG.selectAll('*').remove(); return; }
  const home = proj([hm.lon, hm.lat]);
  const act = visiblePoints().filter((p) => p.active).slice(0, 60).map((p) => ({ ip: p.ip, d: arcD(proj([p.lon, p.lat]), home) }));
  arcG.selectAll('path').data(act, (d) => d.ip).join(
    (e) => e.append('path').attr('class', 'arc').attr('d', (d) => d.d).style('opacity', 0).call((s) => s.transition().duration(reduced() ? 0 : 800).style('opacity', 1)),
    (u) => u.attr('d', (d) => d.d), (x) => x.remove());
}

/** Animate a comet along an arc to home plus a big ping at the origin. */
export function flashBan(ev) {
  if (!ready || document.hidden || reduced()) return;
  const p = pointByIp.get(ev.ip);
  const lat = p?.lat ?? ev.lat, lon = p?.lon ?? ev.lon;
  if (lat == null || lon == null) return;
  const o = proj([lon, lat]); if (!o) return;
  const ping = fxG.append('circle').attr('cx', o[0]).attr('cy', o[1]).attr('r', 2 / k).attr('fill', 'none').attr('stroke', C.ban).attr('stroke-width', 2 / k);
  ping.transition().duration(1600).ease(d3.easeCubicOut).attr('r', 42 / k).attr('stroke-opacity', 0).attr('stroke-width', 0.5 / k).remove();
  const ping2 = fxG.append('circle').attr('cx', o[0]).attr('cy', o[1]).attr('r', 2 / k).attr('fill', C.ban).attr('fill-opacity', .5);
  ping2.transition().duration(900).attr('r', 18 / k).attr('fill-opacity', 0).remove();
  const hm = data?.home || state.summary?.home;
  if (!hm || hm.lat == null) return;
  const home = proj([hm.lon, hm.lat]);
  const pth = fxG.append('path').attr('d', arcD(o, home)).attr('class', 'arc bright').attr('fill', 'none');
  const len = pth.node().getTotalLength(), seg = len * 0.18;
  pth.attr('stroke-dasharray', `${seg} ${len}`).attr('stroke-dashoffset', seg);
  const head = fxG.append('circle').attr('r', 4 / k).attr('fill', '#fff').attr('filter', 'url(#glow)');
  const dur = 1700;
  pth.transition().duration(dur).ease(d3.easeSinInOut).attr('stroke-dashoffset', -len).on('end', () => pth.transition().duration(300).style('opacity', 0).remove());
  head.transition().duration(dur).ease(d3.easeSinInOut).attrTween('transform', () => (t) => { const pt = pth.node().getPointAtLength(Math.min(len, t * len)); return `translate(${pt.x},${pt.y})`; })
    .on('end', () => {
      head.remove();
      const imp = fxG.append('circle').attr('cx', home[0]).attr('cy', home[1]).attr('r', 3 / k).attr('fill', 'none').attr('stroke', C.cyan).attr('stroke-width', 2 / k);
      imp.transition().duration(1000).attr('r', 26 / k).attr('stroke-opacity', 0).remove();
    });
}

function pointTip(p) {
  return h('div', { class: 'mtip' },
    h('div', { class: 'mtip-h' }, flag(p.cc), h('b', { class: 'mono' }, p.ip)),
    h('div', null, [p.city, p.country].filter(Boolean).join(', ') || 'Unknown location'),
    p.as_org ? h('div', { class: 'dim' }, p.as_org) : null,
    h('div', { class: 'mono' }, h('span', { style: { color: C.ban } }, `${plural(p.bans, 'ban')}`), ' · ', h('span', { style: { color: C.fail } }, `${plural(p.failures, 'failure')}`),
      p.cf_events ? [' · ', h('span', { style: { color: C.edge } }, `${fmtNum(p.cf_events)} edge`)] : null),
    h('div', { class: 'dim' }, 'last seen ', agoEl(p.last_seen)));
}
function hover(e, c) {
  if (c.n === 1) return showTip(e.clientX, e.clientY, pointTip(c.pts[0]));
  const top = c.pts.slice().sort((a, b) => (b.bans + b.failures) - (a.bans + a.failures)).slice(0, 4);
  showTip(e.clientX, e.clientY, h('div', { class: 'mtip' }, h('div', { class: 'mtip-h' }, h('b', null, `${c.n} IPs`), ' ', [...new Set(c.pts.map((p) => p.city).filter(Boolean))].slice(0, 2).join(', ')),
    top.map((p) => h('div', { class: 'mono' }, flag(p.cc), ' ', p.ip)), c.n > 4 ? h('div', { class: 'dim' }, `+${c.n - 4} more · click to list`) : null));
}
function hidePop() { const p = $('#map-pop'); if (p) p.hidden = true; }
function click(e, c) {
  if (c.n === 1) return openIp(c.pts[0].ip);
  const pop = $('#map-pop'), wrap = $('#map-wrap').getBoundingClientRect();
  pop.replaceChildren(h('div', { class: 'pop-h' }, `${c.n} IPs here`, h('button', { class: 'tx', 'aria-label': 'Close', onclick: hidePop }, '×')),
    h('ul', null, c.pts.slice().sort((a, b) => (b.active - a.active) || (b.bans - a.bans)).slice(0, 60).map((p) =>
      h('li', null, h('button', { type: 'button', onclick: () => { hidePop(); openIp(p.ip); } }, h('i', { style: { background: KIND_COLOR[p.kind] } }), flag(p.cc), h('span', { class: 'mono' }, p.ip), h('small', null, p.active ? 'ACTIVE' : p.kind))))));
  pop.hidden = false;
  const x = Math.min(wrap.width - 230, Math.max(6, e.clientX - wrap.left + 10)), y = Math.min(wrap.height - 200, Math.max(6, e.clientY - wrap.top + 10));
  pop.style.left = x + 'px'; pop.style.top = y + 'px';
}

/* ---------- side panels ---------- */
function renderTop() {
  const cs = (data?.countries || []).slice().sort((a, b) => (b.bans - a.bans) || (b.failures - a.failures)).slice(0, 8);
  const useBans = cs.some((c) => c.bans > 0);
  hbars($('#top-countries'), cs, { name: (c) => c.country || c.cc, cc: (c) => c.cc, value: (c) => (useBans ? c.bans : c.failures), color: useBans ? C.ban : C.fail,
    sub: (c) => `${plural(c.ips, 'IP')}`, tipFn: (c) => [h('div', { class: 'tip-h' }, c.country), `${plural(c.bans, 'ban')} · ${plural(c.failures, 'failure')} · ${plural(c.ips, 'IP')}`] });
}

async function loadFeed() {
  try {
    const d = await get('api/events', { range: state.range, limit: 30 });
    feedRows.length = 0; feedRows.push(...(d.items || []));
    drawFeed(false);
  } catch { /* handled globally */ }
}
function feedRow(e, fresh) {
  return h('li', { class: 'feed-row' + (fresh ? ' fresh' : ''), tabindex: 0, onclick: () => openIp(e.ip), onkeydown: (ev) => ev.key === 'Enter' && openIp(e.ip) },
    h('span', { class: 'badge ' + (ACTION_CLASS[e.action] || '') }, (e.action || '?').toUpperCase()),
    flag(e.cc), h('span', { class: 'mono ip' }, e.ip), h('span', { class: 'svc' }, e.service || e.jail || ''), agoEl(e.ts));
}
function drawFeed(fresh) {
  const ul = $('#feed');
  if (!feedRows.length) return ul.replaceChildren(h('li', { class: 'empty' }, 'No events in this range'));
  ul.replaceChildren(...feedRows.slice(0, 30).map((e, i) => { const li = feedRow(e, false); li.style.setProperty('--i', Math.min(i, 12)); return li; }));
}
export function pushFeed(events) {
  const ul = $('#feed');
  if (ul.querySelector('li.empty')) ul.replaceChildren();
  const fresh = (events || []).filter((e) => e.action !== 'Found').slice(0, 10).reverse();
  for (const e of fresh) { feedRows.unshift(e); ul.prepend(feedRow(e, true)); }
  while (ul.children.length > 30) ul.lastChild.remove();
  feedRows.length = Math.min(feedRows.length, 30);
}
