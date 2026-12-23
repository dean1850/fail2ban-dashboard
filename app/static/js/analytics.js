// ANALYTICS tab.
import { get } from './api.js';
import { state, sourceOn } from './state.js';
import { h, $, flag, fmtNum, agoEl, plural, scenarioEl, csvCell, downloadText } from './util.js';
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

const noCs = () => !data?.crowdsec;
// one section at a time keeps the page short
const SECTIONS = {
  overview: ['OVERVIEW', ['totals', 'timeline', 'countries', 'types', 'services']],
  attackers: ['ATTACKERS', ['topips', 'repeat', 'asn', 'jails', 'nvr', 'heat']],
  crowdsec: ['CROWDSEC', ['cs', 'csScen', 'csSites', 'csStop', 'csList', 'csLogs'], () => !noCs()],
  web: ['REQUESTS', ['paths', 'uas', 'status', 'cfa', 'cfs'], () => sourceOn('npm') || sourceOn('cloudflare')],
};
let section = 'overview';
function drawSections() {
  if (SECTIONS[section][2]?.() === false) section = 'overview';
  $('#an-view').replaceChildren(...Object.entries(SECTIONS).filter(([, s]) => s[2]?.() !== false).map(([k, s]) =>
    h('button', { type: 'button', class: k === section ? 'on' : '', onclick: () => { section = k; render(); } }, s[0])));
}
function build() {
  built = true;
  $('#an-csv').onclick = exportAll;
  const g = $('#an-grid');
  g.replaceChildren(
    panel('totals', 'OVERVIEW', { wide: true }),
    panel('timeline', 'ACTIVITY OVER TIME', { wide: true }),
    panel('cs', 'CROWDSEC', { wide: true, hideWhen: noCs }),
    panel('csScen', 'WHAT CROWDSEC CAUGHT', { hideWhen: noCs }),
    panel('csSites', 'TARGETED SITES', { hideWhen: () => noCs() || !data?.crowdsec?.targets.length }),
    panel('csStop', 'STOPPED BY THE COMMUNITY BLOCKLIST', { hideWhen: noCs }),
    panel('csList', 'COMMUNITY BLOCKLIST BY REASON', { hideWhen: noCs }),
    panel('csLogs', 'LOGS CROWDSEC READS', { hideWhen: () => noCs() || !data?.crowdsec?.engine?.files?.length }),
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
  drawSections();
  for (const [id, p] of Object.entries(panels)) p.el.hidden = !SECTIONS[section][1].includes(id) || !!p.hideWhen?.();
  const cfOn = sourceOn('cloudflare');
  const tiles = [['Bans', T.bans, C.ban], ['Failed attempts', T.failures, C.fail], ['Unique IPs', T.unique_ips, C.cyan], ['Countries', T.countries, C.cyan], ['Escalations', T.escalations, C.ban]];
  if (cfOn) tiles.push(['Cloudflare events', T.cf_events, C.edge]);
  if (sourceOn('npm')) tiles.push(['HTTP errors', T.http_errors, C.fail]);
  panels.totals.body.replaceChildren(h('div', { class: 'ov' }, tiles.map(([l, v, c]) => h('div', { class: 'ov-t', style: { '--c': c } }, h('b', { class: 'mono' }, fmtNum(v)), h('span', null, l)))));

  const series = [{ key: 'bans', label: 'Bans', color: C.ban, type: 'bar' }, { key: 'failures', label: 'Failed attempts', color: C.fail }];
  if (cfOn) series.push({ key: 'cf_events', label: 'Cloudflare events', color: C.edge });
  if (d.crowdsec) series.push({ key: 'cs_alerts', label: 'CrowdSec alerts', color: C.ok }, { key: 'cs_stopped', label: 'Blocklist hits', color: C.ok });
  timeline(panels.timeline.body, d.timeline, series, { bucket: d.bucket });

  if (d.crowdsec) crowdsec(d.crowdsec);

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
function crowdsec(c) {
  const e = c.engine || {};
  const tile = (label, value, color = C.ok) => h('div', { class: 'ov-t', style: { '--c': color } }, h('b', { class: 'mono' }, value), h('span', null, label));
  const allow = (c.allowlists || []).flatMap((a) => a.items.map((i) => `${i.value}${i.note ? ` (${i.note})` : ''}`));
  const skipped = (e.whitelisted || []).map((w) => `${w.name}: ${fmtNum(w.count)}`);
  const line = (k, v) => h('div', null, h('span', { class: 'dim' }, k), h('span', null, v));
  panels.cs.body.replaceChildren(
    h('div', { class: 'ov' }, tile('Alerts', fmtNum(c.alerts)), tile('Active decisions', fmtNum(c.active), C.ban), tile('Blocklist hits', fmtNum(c.stopped)),
      tile('IPs on the blocklist', fmtNum(c.listed), C.cyan), e.read != null ? tile('Log lines read', fmtNum(e.read), C.cyan) : null),
    h('div', { class: 'facts' },
      line('Engine', e.version ? `${e.version} · running` : c.metrics_error ? `no metrics (${c.metrics_error})` : '–'),
      e.last_pull ? line('Blocklist updated', agoEl(e.last_pull)) : null,
      ...(e.bouncers || []).map((b) => line(`Blocker "${b.name}"`, ['fetched the list ', agoEl(b.last_pull)])),
      line('Allowlist', allow.length ? allow.join(', ') : 'empty'),
      skipped.length ? line('Ignored on purpose (log lines)', skipped.join(' · ')) : null));
  hbars(panels.csScen.body, c.scenarios, { name: (r) => scenarioEl(r.name), sub: (r) => plural(r.ips, 'IP'), value: (r) => r.count, color: C.ok });
  hbars(panels.csSites.body, c.targets, { name: (r) => r.name, sub: (r) => plural(r.ips, 'IP'), value: (r) => r.count, color: C.fail });
  panels.csStop.body.replaceChildren(ipTable(c.stopped_ips, [{ l: 'Network', f: (r) => r.as_org || '–' }, { l: 'Requests', num: 1, f: (r) => fmtNum(r.count), color: C.ok }]));
  hbars(panels.csList.body, c.list_reasons, { name: (r) => r.name, value: (r) => r.count, color: C.cyan });
  hbars(panels.csLogs.body, e.files, { name: (r) => r.name, sub: (r) => `${fmtNum(r.parsed)} understood`, value: (r) => r.read, color: C.cyan });
}
/* ---- every list behind the charts, complete, as titled blocks in one file ---- */
const TIMES = new Set(['t', 'first_seen', 'last_seen', 'last_pull']);
const COL = { t: 'start', cc: 'country_code', as_org: 'network', cs_alerts: 'crowdsec_alerts', cs_stopped: 'blocklist_hits', cf_events: 'cloudflare_events', ua: 'user_agent', ips: 'unique_ips' };
async function exportAll() {
  const btn = $('#an-csv'); btn.disabled = true;
  try {
    const d = await get('api/analytics', { range: state.range, full: true }), c = d.crowdsec, e = c?.engine || {};
    const val = (k, v) => (TIMES.has(k) && v ? new Date(v * 1000).toISOString() : v);
    const out = [];
    const block = (title, list) => {
      if (!list?.length) return;
      const cols = [...new Set(list.flatMap((r) => Object.keys(r)))];
      if (out.length) out.push('');
      out.push(csvCell(title), cols.map((k) => csvCell(COL[k] || k)).join(','), ...list.map((r) => cols.map((k) => csvCell(val(k, r[k]))).join(',')));
    };
    const pairs = (o) => Object.entries(o).filter(([, v]) => v != null).map(([k, v]) => ({ name: COL[k] || k, value: val(k, v) }));
    const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
    block('Totals', [{ name: 'range', value: d.range }, { name: 'exported', value: new Date().toISOString() }, ...pairs(d.totals)]);
    block('Activity over time (UTC)', d.timeline);
    block('Countries', d.by_country); block('Attack types', d.by_attack_type); block('Services', d.by_service); block('Jails', d.by_jail); block('Networks', d.by_asn);
    block(`Weekday and hour (${d.tz})`, d.heatmap?.cells?.map(([w, hour, count]) => ({ weekday: DAYS[w], hour, count })));
    block('New and returning attackers (UTC)', d.new_vs_returning); block('Repeat offenders', d.repeat_offenders); block('Attacking IPs', d.top_ips);
    block('Probed paths', d.top_paths); block('User agents', d.top_user_agents); block('HTTP status', d.http_status);
    block('Cloudflare actions', d.cf_actions); block('Cloudflare sources', d.cf_sources);
    if (c) {
      block('CrowdSec', pairs({ version: e.version, last_pull: e.last_pull, alerts: c.alerts, active_decisions: c.active, blocklist_hits: c.stopped, ips_on_blocklist: c.listed, log_lines_read: e.read, log_lines_understood: e.parsed }));
      block('CrowdSec scenarios', c.scenarios); block('CrowdSec targeted sites', c.targets); block('Stopped by the community blocklist', c.stopped_ips);
      block('Community blocklist by reason', c.list_reasons); block('Logs CrowdSec reads', e.files); block('CrowdSec blockers', e.bouncers);
      block('CrowdSec allowlist', c.allowlists.flatMap((a) => a.items.map((i) => ({ list: a.name, value: i.value, note: i.note })))); block('Ignored on purpose', e.whitelisted);
    }
    // the first character tells Excel the file is UTF-8
    downloadText(`threat-grid-analytics-${state.range}.csv`, '\ufeff' + out.join('\r\n'));
    toast('Exported everything in Analytics', { kind: 'ok' });
  } catch (err) { toast(err.message, { kind: 'err', title: 'Export failed' }); } finally { btn.disabled = false; }
}
const rows = (r, cols) => ipTable(r, cols);

const sorted = (rows, k) => (rows || []).slice().sort((a, b) => (b[k] || 0) - (a[k] || 0));
