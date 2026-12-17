// ANALYTICS tab.
import { get } from './api.js';
import { state, sourceOn } from './state.js';
import { h, $, flag, fmtNum, agoEl, plural } from './util.js';
import { C, timeline, hbars, donut, stacked, heatmap, empty } from './charts.js';
import { openIp } from './infocard.js';
import { toast } from './toast.js';

let built = false, data = null, seq = 0;
const panels = {};
const metric = { country: 'bans', asn: 'bans' };

function panel(id, title, { wide = false, toggle, hideWhen } = {}) {
  const body = h('div', { class: 'pbody' });
  const head = h('h2', { class: 'ptitle' }, title);
  const el = h('div', { class: 'panel an-p' + (wide ? ' wide' : ''), style: { '--i': Object.keys(panels).length } }, head, body);
  if (toggle) {
    const t = h('div', { class: 'seg sm' }, toggle.opts.map(([v, l]) => h('button', { type: 'button', class: metric[toggle.key] === v ? 'on' : '', onclick: () => { metric[toggle.key] = v; t.querySelectorAll('button').forEach((b, i) => b.classList.toggle('on', toggle.opts[i][0] === v)); render(); } }, l)));
    head.append(t);
  }
  panels[id] = { el, body, hideWhen };
  return el;
}

function build() {
  built = true;
  const g = $('#an-grid');
  g.replaceChildren(
    panel('totals', 'OVERVIEW', { wide: true }),
    panel('timeline', 'ACTIVITY OVER TIME', { wide: true }),
    panel('countries', 'TOP COUNTRIES', { toggle: { key: 'country', opts: [['bans', 'BANS'], ['failures', 'FAILS'], ['ips', 'IPS']] } }),
    panel('types', 'ATTACK TYPES'),
    panel('services', 'SERVICES'),
    panel('jails', 'JAILS'),
    panel('asn', 'TOP NETWORKS (ASN)', { toggle: { key: 'asn', opts: [['bans', 'BANS'], ['failures', 'FAILS'], ['ips', 'IPS']] } }),
    panel('heat', 'WEEKDAY × HOUR', { wide: true }),
    panel('nvr', 'NEW VS RETURNING ATTACKERS'),
    panel('repeat', 'REPEAT OFFENDERS'),
    panel('topips', 'TOP IPS'),
    panel('paths', 'TOP PROBED PATHS', { hideWhen: () => !sourceOn('npm') }),
    panel('uas', 'TOP USER AGENTS', { hideWhen: () => !sourceOn('npm') }),
    panel('status', 'HTTP STATUS', { hideWhen: () => !sourceOn('npm') }),
    panel('cfa', 'CLOUDFLARE ACTIONS', { hideWhen: () => !sourceOn('cloudflare') }),
    panel('cfs', 'CLOUDFLARE SOURCES', { hideWhen: () => !sourceOn('cloudflare') }));
  Object.values(panels).forEach((p) => p.body.replaceChildren(h('div', { class: 'skeleton' }, h('i'), h('i'))));
}

export async function refresh() {
  if (!built) build();
  const my = ++seq;
  try {
    const d = await get('api/analytics', { range: state.range });
    if (my !== seq) return;
    data = d; render();
  } catch (e) { if (e.status !== 401) toast(e.message, { kind: 'err', title: 'Analytics failed' }); }
}

function ipTable(rows, cols) {
  if (!rows?.length) return h('div', { class: 'empty' }, h('span', { class: 'empty-ico' }, '◌'), 'No data in this range');
  return h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl mini' }, h('thead', null, h('tr', null, h('th', null, 'IP'), h('th', null, 'Country'), cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.l)))),
    h('tbody', null, rows.map((r, i) => h('tr', { class: 'row-anim', style: { '--i': i }, tabindex: 0, onclick: () => openIp(r.ip), onkeydown: (e) => e.key === 'Enter' && openIp(r.ip) },
      h('td', { class: 'mono ip' }, r.ip), h('td', { class: 'nw' }, flag(r.cc), ' ', r.country || '–'), cols.map((c) => h('td', { class: c.num ? 'num mono' : 'nw', style: c.color ? { color: c.color } : null }, c.f(r))))))));
}

function render() {
  if (!data) return;
  const d = data, T = d.totals || {};
  for (const p of Object.values(panels)) p.el.hidden = !!p.hideWhen?.();
  const cfOn = sourceOn('cloudflare');
  const tiles = [['Bans', T.bans, C.ban], ['Failed attempts', T.failures, C.fail], ['Unique IPs', T.unique_ips, C.cyan], ['Countries', T.countries, C.cyan], ['Escalations', T.escalations, C.ban]];
  if (cfOn) tiles.push(['Cloudflare events', T.cf_events, C.edge]);
  if (sourceOn('npm')) tiles.push(['HTTP errors', T.http_errors, C.fail]);
  panels.totals.body.replaceChildren(h('div', { class: 'ov' }, tiles.map(([l, v, c]) => h('div', { class: 'ov-t', style: { '--c': c } }, h('b', { class: 'mono' }, fmtNum(v)), h('span', null, l)))));

  const series = [{ key: 'bans', label: 'Bans', color: C.ban, type: 'bar' }, { key: 'failures', label: 'Failed attempts', color: C.fail }];
  if (cfOn) series.push({ key: 'cf_events', label: 'Cloudflare events', color: C.edge });
  timeline(panels.timeline.body, d.timeline, series, { bucket: d.bucket });

  hbars(panels.countries.body, sorted(d.by_country, metric.country), { name: (r) => r.country || r.cc, cc: (r) => r.cc, value: (r) => r[metric.country] || 0, color: metric.country === 'bans' ? C.ban : metric.country === 'failures' ? C.fail : C.cyan,
    tipFn: (r) => [h('div', { class: 'tip-h' }, r.country), `${plural(r.bans, 'ban')} · ${plural(r.failures, 'failure')} · ${plural(r.ips, 'IP')}`] });
  donut(panels.types.body, d.by_attack_type, { name: (r) => r.name, value: (r) => (r.bans || 0) + (r.failures || 0), unit: 'events' });
  hbars(panels.services.body, d.by_service, { name: (r) => r.name, value: (r) => (r.bans || 0) + (r.failures || 0), color: C.cyan, sub: (r) => `${plural(r.bans, 'ban')}`, tipFn: (r) => `${plural(r.bans, 'ban')} · ${plural(r.failures, 'failure')} · ${plural(r.ips, 'IP')}` });
  hbars(panels.jails.body, d.by_jail, { name: (r) => r.name, value: (r) => (r.bans || 0) + (r.failures || 0), color: C.edge, sub: (r) => `${plural(r.bans, 'ban')}`, tipFn: (r) => `${plural(r.bans, 'ban')} · ${plural(r.failures, 'failure')} · ${plural(r.ips, 'IP')}` });
  hbars(panels.asn.body, sorted(d.by_asn, metric.asn), { name: (r) => r.as_org || 'AS' + r.asn, sub: (r) => 'AS' + r.asn, value: (r) => r[metric.asn] || 0, color: metric.asn === 'bans' ? C.ban : metric.asn === 'failures' ? C.fail : C.cyan });
  heatmap(panels.heat.body, d.heatmap, d.tz);
  stacked(panels.nvr.body, d.new_vs_returning, [{ key: 'new', label: 'New', color: C.cyan }, { key: 'returning', label: 'Returning', color: C.fail }], { bucket: d.bucket });
  const rep = panels.repeat.body, top = panels.topips.body;
  rep.replaceChildren(rows(d.repeat_offenders, [{ l: 'Bans', num: 1, f: (r) => fmtNum(r.bans), color: C.ban }, { l: 'Last seen', f: (r) => agoEl(r.last_seen) }]));
  top.replaceChildren(rows(d.top_ips, [{ l: 'Bans', num: 1, f: (r) => fmtNum(r.bans), color: C.ban }, { l: 'Fails', num: 1, f: (r) => fmtNum(r.failures), color: C.fail }, { l: 'Last seen', f: (r) => agoEl(r.last_seen) }]));
  hbars(panels.paths.body, d.top_paths, { name: (r) => r.path, sub: (r) => (r.ips == null ? '? IPs' : plural(r.ips, 'IP')), value: (r) => r.count, color: C.fail });
  hbars(panels.uas.body, d.top_user_agents, { name: (r) => r.ua, value: (r) => r.count, color: C.cyan });
  hbars(panels.status.body, d.http_status, { name: (r) => String(r.status), value: (r) => r.count, color: C.fail });
  hbars(panels.cfa.body, d.cf_actions, { name: (r) => r.action, value: (r) => r.count, color: C.edge });
  hbars(panels.cfs.body, d.cf_sources, { name: (r) => r.source, value: (r) => r.count, color: C.edge });
}
const rows = (r, cols) => ipTable(r, cols);

const sorted = (rows, k) => (rows || []).slice().sort((a, b) => (b[k] || 0) - (a[k] || 0));
