// Reusable d3 chart helpers in the neon theme. Every function renders into `host` and is safe to re-call.
import { h, flag, fmtNum, reduced, svgEl } from './util.js';

export const C = {
  ban: '#ff2d55', fail: '#ff9f1c', edge: '#a78bfa', ok: '#2dffb3', cyan: '#00e5ff',
  grid: 'rgba(120,160,220,.12)', axis: 'rgba(150,180,230,.55)',
  cat: ['#00e5ff', '#a78bfa', '#ff9f1c', '#2dffb3', '#ff6b9d', '#5b8def', '#ffd166', '#8795b1'],
};

/* ---------- tooltip ---------- */
let tipEl;
function tip() {
  if (!tipEl) { tipEl = h('div', { class: 'tip', role: 'tooltip' }); tipEl.style.opacity = 0; document.body.append(tipEl); }
  return tipEl;
}
export function showTip(x, y, content) {
  const t = tip();
  t.replaceChildren(...[].concat(content).filter((c) => c != null));
  t.style.opacity = 1;
  const w = t.offsetWidth, hh = t.offsetHeight;
  let left = x + 14, top = y + 14;
  if (left + w > innerWidth - 6) left = x - w - 14;
  if (top + hh > innerHeight - 6) top = y - hh - 14;
  t.style.transform = `translate(${Math.max(4, left)}px,${Math.max(4, top)}px)`;
}
export const hideTip = () => { if (tipEl) tipEl.style.opacity = 0; };
export function attachTip(node, fn) {
  node.addEventListener('pointermove', (e) => { const c = fn(e); if (c) showTip(e.clientX, e.clientY, c); });
  node.addEventListener('pointerleave', hideTip);
  node.addEventListener('pointerdown', (e) => { if (e.pointerType !== 'mouse') { const c = fn(e); if (c) showTip(e.clientX, e.clientY, c); } });
}
export const tipRow = (color, label, value) =>
  h('div', { class: 'tip-row' }, h('i', { style: { background: color } }), h('span', null, label), h('b', { class: 'mono' }, value));

export function empty(host, msg = 'No data in this range') {
  host.replaceChildren(h('div', { class: 'empty' }, h('span', { class: 'empty-ico' }, '◌'), msg));
}

/** Re-run draw() whenever host width changes. Returns nothing; cleans up on host removal. */
export function onResize(host, draw) {
  if (host._ro) host._ro.disconnect();
  let w = host.clientWidth;
  host._ro = new ResizeObserver(() => { if (Math.abs(host.clientWidth - w) > 2 && host.clientWidth > 0) { w = host.clientWidth; draw(false); } });
  host._ro.observe(host);
}

/* ---------- sparkline ---------- */
export function sparkline(svg, values, color) {
  const w = 96, hgt = 28;
  svg.setAttribute('viewBox', `0 0 ${w} ${hgt}`);
  svg.replaceChildren();
  if (!values?.length || !values.some((v) => v > 0)) { svg.append(svgEl('line', { x1: 0, x2: w, y1: hgt - 2, y2: hgt - 2, stroke: color, 'stroke-opacity': .25, 'stroke-dasharray': '2 3' })); return; }
  const x = d3.scaleLinear([0, values.length - 1], [1, w - 1]);
  const y = d3.scaleLinear([0, d3.max(values)], [hgt - 2, 3]);
  const line = d3.line().x((_, i) => x(i)).y((d) => y(d)).curve(d3.curveMonotoneX);
  const area = d3.area().x((_, i) => x(i)).y0(hgt).y1((d) => y(d)).curve(d3.curveMonotoneX);
  const gid = 'sg' + Math.random().toString(36).slice(2, 7);
  const defs = svgEl('defs'); const g = svgEl('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 });
  g.append(svgEl('stop', { offset: '0', 'stop-color': color, 'stop-opacity': .45 }), svgEl('stop', { offset: '1', 'stop-color': color, 'stop-opacity': 0 }));
  defs.append(g);
  const a = svgEl('path', { d: area(values), fill: `url(#${gid})` });
  const l = svgEl('path', { d: line(values), fill: 'none', stroke: color, 'stroke-width': 1.6, 'stroke-linejoin': 'round' });
  svg.append(defs, a, l);
  if (!reduced()) {
    const len = l.getTotalLength?.() || 200;
    l.style.strokeDasharray = len; l.style.strokeDashoffset = len; l.style.transition = 'stroke-dashoffset 1s ease-out';
    a.style.opacity = 0; a.style.transition = 'opacity 1s';
    requestAnimationFrame(() => { l.style.strokeDashoffset = 0; a.style.opacity = 1; });
  }
}

/* ---------- headline timeline: small multiples sharing one x axis & crosshair ---------- */
export function timeline(host, rows, series, { bucket = 3600, title } = {}) {
  if (!rows?.length || !series.some((s) => rows.some((r) => r[s.key] > 0))) return empty(host);
  let animate = true;
  const draw = () => {
    const W = Math.max(280, host.clientWidth), M = { l: 46, r: 14, t: 6, b: 24 };
    const ph = 84, gap = 22, H = M.t + series.length * ph + (series.length - 1) * gap + M.b;
    host.replaceChildren();
    const svg = d3.select(host).append('svg').attr('class', 'chart').attr('viewBox', `0 0 ${W} ${H}`).attr('width', W).attr('height', H)
      .attr('role', 'img').attr('aria-label', title || 'Timeline');
    const t0 = rows[0].t, t1 = rows[rows.length - 1].t + bucket;
    const x = d3.scaleTime([new Date(t0 * 1000), new Date(t1 * 1000)], [M.l, W - M.r]);
    const bw = Math.max(1, (x(new Date((t0 + bucket) * 1000)) - x(new Date(t0 * 1000))) - 2);
    series.forEach((s, si) => {
      const top = M.t + si * (ph + gap);
      const max = Math.max(1, d3.max(rows, (r) => r[s.key] || 0));
      const y = d3.scaleLinear([0, max], [top + ph, top + 14]).nice(3);
      const g = svg.append('g');
      g.selectAll('.gl').data(y.ticks(3).filter(Number.isInteger)).join('line').attr('x1', M.l).attr('x2', W - M.r).attr('y1', y).attr('y2', y).attr('stroke', C.grid).attr('stroke-dasharray', '2 4');
      g.selectAll('.yt').data(y.ticks(3).filter(Number.isInteger)).join('text').attr('x', M.l - 8).attr('y', (d) => y(d) + 3).attr('text-anchor', 'end').attr('class', 'ax').text((d) => d3.format('~s')(d));
      g.append('text').attr('x', M.l).attr('y', top + 8).attr('class', 'ser-lab').attr('fill', s.color).text('● ' + s.label.toUpperCase() + '  ' + fmtNum(d3.sum(rows, (r) => r[s.key] || 0)));
      g.append('line').attr('x1', M.l).attr('x2', W - M.r).attr('y1', top + ph).attr('y2', top + ph).attr('stroke', C.axis).attr('stroke-opacity', .35);
      if (s.type === 'bar') {
        const bars = g.selectAll('rect').data(rows).join('rect').attr('x', (r) => x(new Date(r.t * 1000)) + 1).attr('width', bw).attr('fill', s.color).attr('rx', Math.min(2, bw / 2))
          .attr('y', top + ph).attr('height', 0);
        bars.transition().duration(animate && !reduced() ? 700 : 0).delay((_, i) => (animate && !reduced() ? i * 6 : 0))
          .attr('y', (r) => y(r[s.key] || 0)).attr('height', (r) => top + ph - y(r[s.key] || 0));
      } else {
        const px = (r) => x(new Date((r.t + bucket / 2) * 1000));
        const area = d3.area().x(px).y0(top + ph).y1((r) => y(r[s.key] || 0)).curve(d3.curveMonotoneX);
        const line = d3.line().x(px).y((r) => y(r[s.key] || 0)).curve(d3.curveMonotoneX);
        const gid = 'tg' + si + Math.random().toString(36).slice(2, 6);
        const grad = svg.append('defs').append('linearGradient').attr('id', gid).attr('x1', 0).attr('x2', 0).attr('y1', 0).attr('y2', 1);
        grad.append('stop').attr('offset', 0).attr('stop-color', s.color).attr('stop-opacity', .4);
        grad.append('stop').attr('offset', 1).attr('stop-color', s.color).attr('stop-opacity', 0);
        const a = g.append('path').attr('d', area(rows)).attr('fill', `url(#${gid})`);
        const l = g.append('path').attr('d', line(rows)).attr('fill', 'none').attr('stroke', s.color).attr('stroke-width', 2).attr('stroke-linejoin', 'round');
        if (animate && !reduced()) {
          const len = l.node().getTotalLength();
          l.attr('stroke-dasharray', len).attr('stroke-dashoffset', len).transition().duration(1100).ease(d3.easeCubicOut).attr('stroke-dashoffset', 0);
          a.attr('opacity', 0).transition().duration(1100).attr('opacity', 1);
        }
      }
    });
    const bottom = M.t + series.length * ph + (series.length - 1) * gap;
    const xa = svg.append('g').attr('transform', `translate(0,${bottom + 4})`);
    const fmt = bucket >= 86400 ? d3.timeFormat('%b %d') : bucket >= 21600 ? d3.timeFormat('%a %H:%M') : d3.timeFormat('%H:%M');
    xa.selectAll('text').data(x.ticks(Math.max(2, Math.floor(W / 90)))).join('text').attr('x', x).attr('y', 12).attr('text-anchor', 'middle').attr('class', 'ax').text(fmt);
    // crosshair
    const cross = svg.append('line').attr('y1', M.t).attr('y2', bottom).attr('stroke', C.cyan).attr('stroke-opacity', .7).attr('stroke-dasharray', '3 3').style('display', 'none');
    const bis = d3.bisector((r) => r.t).center;
    svg.append('rect').attr('x', M.l).attr('y', M.t).attr('width', W - M.l - M.r).attr('height', bottom - M.t).attr('fill', 'transparent')
      .style('touch-action', 'pan-y')
      .on('pointermove', (e) => {
        const [mx] = d3.pointer(e);
        const tt = x.invert(mx).getTime() / 1000 - bucket / 2;
        const r = rows[Math.max(0, Math.min(rows.length - 1, bis(rows, tt)))];
        cross.style('display', null).attr('x1', x(new Date((r.t + bucket / 2) * 1000))).attr('x2', x(new Date((r.t + bucket / 2) * 1000)));
        const f = bucket >= 86400 ? { dateStyle: 'medium' } : { dateStyle: 'medium', timeStyle: 'short' };
        showTip(e.clientX, e.clientY, [h('div', { class: 'tip-h mono' }, new Date(r.t * 1000).toLocaleString(undefined, f)),
          ...series.map((s) => tipRow(s.color, s.label, fmtNum(r[s.key] || 0)))]);
      })
      .on('pointerleave', () => { cross.style('display', 'none'); hideTip(); });
    animate = false;
  };
  draw();
  onResize(host, draw);
}

/* ---------- horizontal bars (HTML, accessible, animated with CSS) ---------- */
export function hbars(host, rows, { name, value, cc, sub, onClick, color = C.cyan, tipFn } = {}) {
  if (!rows?.length) return empty(host);
  const max = Math.max(1, d3.max(rows, value));
  host.replaceChildren(...rows.map((r, i) => {
    const v = value(r);
    const row = h(onClick ? 'button' : 'div', { class: 'hb', type: onClick ? 'button' : null, style: { '--w': (v / max * 100).toFixed(1) + '%', '--d': i * 40 + 'ms', '--c': color }, onclick: onClick ? () => onClick(r) : null },
      h('span', { class: 'hb-l' }, cc ? flag(cc(r)) : null, h('span', { class: 'hb-n' }, name(r)), sub ? h('small', null, sub(r)) : null),
      h('span', { class: 'hb-bar' }, h('i')),
      h('span', { class: 'hb-v mono' }, fmtNum(v)));
    if (tipFn) attachTip(row, () => tipFn(r));
    return row;
  }));
}

/* ---------- donut + legend ---------- */
export function donut(host, rows, { name, value, unit = '' } = {}) {
  rows = (rows || []).filter((r) => value(r) > 0);
  if (!rows.length) return empty(host);
  let data = rows.slice().sort((a, b) => value(b) - value(a)).map((r) => ({ n: name(r), v: value(r) }));
  if (data.length > 7) { const rest = data.slice(7); data = data.slice(0, 7); data.push({ n: 'Other', v: d3.sum(rest, (d) => d.v) }); }
  const total = d3.sum(data, (d) => d.v);
  const S = 150, R = S / 2;
  const svg = d3.create('svg').attr('viewBox', `0 0 ${S} ${S}`).attr('class', 'donut').attr('role', 'img').attr('aria-label', 'Share by category');
  const g = svg.append('g').attr('transform', `translate(${R},${R})`);
  const arc = d3.arc().innerRadius(R * 0.62).outerRadius(R - 3).cornerRadius(3).padAngle(0.02);
  const pie = d3.pie().value((d) => d.v).sort(null)(data);
  const col = (i) => C.cat[i % C.cat.length];
  const paths = g.selectAll('path').data(pie).join('path').attr('fill', (_, i) => col(i)).style('cursor', 'default');
  if (reduced()) paths.attr('d', arc);
  else paths.transition().duration(900).attrTween('d', (d) => { const i = d3.interpolate({ startAngle: d.startAngle, endAngle: d.startAngle }, d); return (t) => arc(i(t)); });
  const tipFor = (d) => [h('div', { class: 'tip-h' }, d.data.n), tipRow(col(d.index), unit || 'count', `${fmtNum(d.data.v)} · ${(d.data.v / total * 100).toFixed(1)}%`)];
  paths.each(function (d) { attachTip(this, () => tipFor(d)); });
  g.append('text').attr('class', 'donut-n').attr('text-anchor', 'middle').attr('y', 4).text(fmtNum(total));
  g.append('text').attr('class', 'ax').attr('text-anchor', 'middle').attr('y', 20).text(unit);
  host.replaceChildren(h('div', { class: 'donut-wrap' }, svg.node(),
    h('ul', { class: 'legend' }, data.map((d, i) => h('li', null, h('i', { style: { background: col(i) } }), h('span', null, d.n), h('b', { class: 'mono' }, (d.v / total * 100).toFixed(0) + '%'))))));
}

/* ---------- stacked bars over time ---------- */
export function stacked(host, rows, keys, { bucket = 86400 } = {}) {
  if (!rows?.length || !rows.some((r) => keys.some((k) => r[k.key] > 0))) return empty(host);
  let animate = true;
  const draw = () => {
    const W = Math.max(260, host.clientWidth), H = 200, M = { l: 40, r: 10, t: 26, b: 24 };
    host.replaceChildren();
    const svg = d3.select(host).append('svg').attr('class', 'chart').attr('viewBox', `0 0 ${W} ${H}`).attr('width', W).attr('height', H).attr('role', 'img').attr('aria-label', 'New versus returning attackers');
    const x = d3.scaleBand(rows.map((r) => r.t), [M.l, W - M.r]).paddingInner(0.18);
    const stack = d3.stack().keys(keys.map((k) => k.key))(rows);
    const y = d3.scaleLinear([0, d3.max(stack[stack.length - 1], (d) => d[1]) || 1], [H - M.b, M.t]).nice(4);
    svg.append('g').selectAll('line').data(y.ticks(4)).join('line').attr('x1', M.l).attr('x2', W - M.r).attr('y1', y).attr('y2', y).attr('stroke', C.grid).attr('stroke-dasharray', '2 4');
    svg.append('g').selectAll('text').data(y.ticks(4)).join('text').attr('x', M.l - 6).attr('y', (d) => y(d) + 3).attr('text-anchor', 'end').attr('class', 'ax').text(d3.format('~s'));
    keys.forEach((k, i) => svg.append('text').attr('class', 'ser-lab').attr('fill', k.color).attr('x', M.l + i * 110).attr('y', 12).text('■ ' + k.label.toUpperCase()));
    const layers = svg.append('g').selectAll('g').data(stack).join('g').attr('fill', (_, i) => keys[i].color);
    const bars = layers.selectAll('rect').data((d) => d.map((v) => ({ v, r: v.data }))).join('rect')
      .attr('x', (d) => x(d.r.t)).attr('width', x.bandwidth()).attr('y', H - M.b).attr('height', 0).attr('stroke', '#070c18').attr('stroke-width', 1);
    bars.transition().duration(animate && !reduced() ? 700 : 0).delay((_, i) => (animate && !reduced() ? (i % rows.length) * 8 : 0))
      .attr('y', (d) => y(d.v[1])).attr('height', (d) => Math.max(0, y(d.v[0]) - y(d.v[1])));
    bars.each(function (d) {
      attachTip(this, () => [h('div', { class: 'tip-h mono' }, new Date(d.r.t * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' })), ...keys.map((k) => tipRow(k.color, k.label, fmtNum(d.r[k.key])))]);
    });
    const step = Math.ceil(rows.length / Math.max(2, Math.floor(W / 80)));
    const fmt = bucket >= 86400 ? d3.timeFormat('%b %d') : d3.timeFormat('%H:%M');
    svg.append('g').selectAll('text').data(rows.filter((_, i) => i % step === 0)).join('text').attr('x', (r) => x(r.t) + x.bandwidth() / 2).attr('y', H - 8).attr('text-anchor', 'middle').attr('class', 'ax').text((r) => fmt(new Date(r.t * 1000)));
    animate = false;
  };
  draw();
  onResize(host, draw);
}

/* ---------- weekday x hour heatmap ---------- */
export function heatmap(host, hm, tz) {
  const cells = hm?.cells || [];
  if (!cells.length || !(hm.max > 0)) return empty(host);
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const cw = 26, ch = 26, ml = 38, mt = 20, W = ml + 24 * cw + 4, H = mt + 7 * ch + 22;
  const grid = new Map(cells.map(([d, hr, c]) => [d * 24 + hr, c]));
  const col = d3.scaleSequentialSqrt([0, hm.max], (t) => d3.interpolateRgb('#0a1630', '#00e5ff')(t));
  const svg = d3.create('svg').attr('viewBox', `0 0 ${W} ${H}`).attr('class', 'heat').attr('role', 'img').attr('aria-label', `Activity by weekday and hour (${tz || 'server time'})`);
  days.forEach((d, i) => svg.append('text').attr('class', 'ax').attr('x', ml - 8).attr('y', mt + i * ch + ch / 2 + 3).attr('text-anchor', 'end').text(d));
  for (let hr = 0; hr < 24; hr += 3) svg.append('text').attr('class', 'ax').attr('x', ml + hr * cw + cw / 2).attr('y', 12).attr('text-anchor', 'middle').text(String(hr).padStart(2, '0'));
  const data = d3.range(7 * 24).map((i) => ({ d: Math.floor(i / 24), hr: i % 24, c: grid.get(i) || 0 }));
  const rects = svg.selectAll('rect').data(data).join('rect').attr('x', (d) => ml + d.hr * cw + 1).attr('y', (d) => mt + d.d * ch + 1)
    .attr('width', cw - 2).attr('height', ch - 2).attr('rx', 3).attr('fill', (d) => (d.c ? col(d.c) : 'rgba(120,160,220,.06)'))
    .attr('opacity', reduced() ? 1 : 0);
  if (!reduced()) rects.transition().duration(500).delay((d) => d.hr * 20 + d.d * 10).attr('opacity', 1);
  rects.each(function (d) { attachTip(this, () => [h('div', { class: 'tip-h mono' }, `${days[d.d]} ${String(d.hr).padStart(2, '0')}:00`), tipRow(C.cyan, 'events', fmtNum(d.c))]); });
  // legend gradient
  const gid = 'hg' + Math.random().toString(36).slice(2, 6);
  const lg = svg.append('defs').append('linearGradient').attr('id', gid);
  [0, .25, .5, .75, 1].forEach((t) => lg.append('stop').attr('offset', t).attr('stop-color', col(t * t * hm.max)));
  svg.append('rect').attr('x', ml).attr('y', H - 12).attr('width', 90).attr('height', 6).attr('rx', 3).attr('fill', `url(#${gid})`);
  svg.append('text').attr('class', 'ax').attr('x', ml + 96).attr('y', H - 6).text(`0 – ${fmtNum(hm.max)} events` + (tz ? ` · ${tz}` : ''));
  host.replaceChildren(svg.node());
}

/* ---------- tiny activity bars for the info card ---------- */
export function miniActivity(host, act) {
  const bans = act?.bans || [], fails = act?.failures || [];
  const n = Math.max(bans.length, fails.length);
  if (!n || !(d3.sum(bans) + d3.sum(fails))) return empty(host, 'No recent activity');
  const W = 420, H = 80, M = { l: 4, r: 4, t: 6, b: 16 };
  const x = d3.scaleBand(d3.range(n), [M.l, W - M.r]).paddingInner(0.2);
  const y = d3.scaleLinear([0, Math.max(1, d3.max(fails) || 0)], [H - M.b, M.t]);
  const yb = d3.scaleLinear([0, Math.max(1, d3.max(bans) || 0)], [H - M.b, M.t + 10]);
  const svg = d3.create('svg').attr('viewBox', `0 0 ${W} ${H}`).attr('class', 'chart').attr('role', 'img').attr('aria-label', 'Activity');
  const fmt = (i) => new Date(((act.start || 0) + i * (act.bucket || 86400)) * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  svg.selectAll('.f').data(d3.range(n)).join('rect').attr('x', x).attr('width', x.bandwidth()).attr('rx', 2).attr('fill', C.fail).attr('fill-opacity', .75)
    .attr('y', (i) => y(fails[i] || 0)).attr('height', (i) => H - M.b - y(fails[i] || 0));
  svg.selectAll('.b').data(d3.range(n)).join('rect').attr('x', (i) => x(i) + x.bandwidth() * .25).attr('width', x.bandwidth() * .5).attr('fill', C.ban)
    .attr('y', (i) => yb(bans[i] || 0)).attr('height', (i) => (bans[i] ? H - M.b - yb(bans[i]) : 0));
  svg.append('line').attr('x1', M.l).attr('x2', W - M.r).attr('y1', H - M.b).attr('y2', H - M.b).attr('stroke', C.axis).attr('stroke-opacity', .4);
  [0, n - 1].forEach((i) => svg.append('text').attr('class', 'ax').attr('x', x(i) + (i ? x.bandwidth() : 0)).attr('y', H - 3).attr('text-anchor', i ? 'end' : 'start').text(fmt(i)));
  svg.selectAll('.hit').data(d3.range(n)).join('rect').attr('x', (i) => x(i) - 1).attr('width', x.bandwidth() + 2).attr('y', 0).attr('height', H).attr('fill', 'transparent')
    .each(function (i) { attachTip(this, () => [h('div', { class: 'tip-h mono' }, fmt(i)), tipRow(C.ban, 'bans', bans[i] || 0), tipRow(C.fail, 'failures', fails[i] || 0)]); });
  host.replaceChildren(svg.node());
}
