// CrowdSec alerts and Cloudflare rules, as shown in THREATS and on the IP card.
import { post } from './api.js';
import { state, emit } from './state.js';
import { h, flag, fmtNum, agoEl, cdEl, scenarioEl } from './util.js';
import { openIp } from './infocard.js';
import { toast, confirmDialog } from './toast.js';

export const MODE_NAMES = { block: 'Block', managed_challenge: 'Managed challenge', js_challenge: 'JS challenge', challenge: 'Challenge', whitelist: 'Allow' };
const clickable = (ip) => (ip ? { tabindex: 0, onclick: () => openIp(ip), onkeydown: (e) => e.key === 'Enter' && e.target === e.currentTarget && openIp(ip) } : { class: 'plain' });
const heads = (...cols) => h('tr', null, cols.map((c) => h('th', null, c)));

export function alertState(a) {
  if (a.state === 'active') return h('span', { class: 'badge ban' }, 'BANNED ', cdEl(a.until));
  if (a.state === 'ended') return h('span', { class: 'badge off' }, 'BAN ENDED');
  return h('span', { class: 'badge off', title: 'CrowdSec noted it but was told not to ban for this' }, a.state === 'simulated' ? 'SIMULATED' : 'RECORDED ONLY');
}
export const alertHead = () => heads('Time', 'What happened', 'IP', 'Country', 'Site', 'Events', 'Result');
export const alertRow = (r, i) => h('tr', { ...clickable(r.ip), style: { '--i': i } },
  h('td', { class: 'nw mono' }, agoEl(r.ts)), h('td', null, scenarioEl(r.scenario), ' ', h('span', { class: 'pill cy' }, r.attack_type)),
  h('td', null, h('span', { class: 'mono ip' }, r.ip || r.value || '–')), h('td', { class: 'nw' }, flag(r.cc), ' ', r.country || '–'),
  h('td', { class: 'wrap' }, r.target || '–'), h('td', { class: 'num mono' }, fmtNum(r.events)), h('td', { class: 'nw' }, alertState(r)));

export function madeBy(r) {
  if (r.made_by === 'fail2ban') return `by fail2ban${r.jail ? ` (${r.jail})` : ''}`;
  if (r.made_by === 'dashboard') return r.manual ? 'by hand, from this dashboard' : `by this dashboard${r.jail ? ` (${r.jail})` : ''}`;
  return 'by you, in Cloudflare';
}

export async function removeRule(r) {
  const warn = r.banned ? 'fail2ban still bans this IP. To lift the ban everywhere, close this and use UNBAN on its card instead.' : r.made_by === 'you' ? "You made this rule in Cloudflare yourself. It can't be restored from here." : null;
  const ok = await confirmDialog({ title: 'Remove Cloudflare rule', body: ['Remove the ', h('b', null, MODE_NAMES[r.mode] || r.mode), ' rule for ', h('b', { class: 'mono' }, r.value), '?', warn ? h('p', { class: 'warn-t' }, warn) : null], confirmText: 'Remove', danger: true });
  if (!ok) return false;
  try { toast((await post(`api/cf-rules/${encodeURIComponent(r.id)}/remove`, {})).message, { kind: 'ok' }); return true; }
  catch (e) { toast(e.message, { kind: 'err', title: 'Remove failed' }); return false; }
}

export function drawCloudflare(table, d, q, reload) {
  q = (q || '').toLowerCase();
  const items = d.items.filter((r) => !q || [r.value, r.note, r.country, r.zone, r.made_by].join(' ').toLowerCase().includes(q));
  const many = d.zones > 1, write = !!state.session?.can_write, cols = 6 + many + write;
  const wide = (cls, ...kids) => h('tr', { class: 'plain' }, h('td', { colspan: cols, class: cls }, ...kids));
  const status = (r) => (r.leftover ? h('span', { class: 'badge inc', title: 'fail2ban no longer bans this IP, but the rule is still there' }, 'LEFTOVER') : r.banned ? h('span', { class: 'badge ban' }, 'BANNED NOW') : h('span', { class: 'badge off' }, r.mode === 'whitelist' ? 'ALLOWED' : 'KEPT'));
  const body = [];
  if (d.error) body.push(wide('empty-cell', h('div', { class: 'callout warn' }, `Cloudflare's IP access rules can't be listed: ${d.error}. It's tried again every 5 minutes, so nothing needs a restart.`)));
  body.push(...items.map((r, i) => h('tr', { ...clickable(r.ip), style: { '--i': Math.min(i, 16) } },
    h('td', null, h('span', { class: 'mono ip' }, r.value)), h('td', { class: 'nw' }, r.ip ? [flag(r.cc), ' ', r.country || '–'] : r.target), h('td', null, MODE_NAMES[r.mode] || r.mode),
    h('td', { class: 'nw', title: r.note }, madeBy(r)), many ? h('td', null, r.zone) : null, h('td', { class: 'nw' }, r.created ? agoEl(r.created) : '–'), h('td', null, status(r)),
    write ? h('td', { class: 'num' }, r.removable ? h('button', { class: 'btn sm danger-o', onclick: async (e) => { e.stopPropagation(); if (await removeRule(r)) { emit('data-changed'); reload(); } } }, 'REMOVE') : null) : null)));
  if (!d.error && !items.length) body.push(wide('empty-cell', h('div', { class: 'empty' }, h('span', { class: 'empty-ico' }, '◌'), !d.checked ? 'Asking Cloudflare…' : q ? 'No rule matches.' : 'No IP access rules in Cloudflare.')));
  const known = d.custom_checked && !d.custom_error;
  if (d.custom_checked) body.push(wide('sub-h', 'CUSTOM RULES', h('b', { class: 'mono' }, known ? fmtNum(d.custom.length) : '–')));
  if (d.custom_error) body.push(wide('dim', `Not shown: ${d.custom_error}.`));
  else if (known && !d.custom.length) body.push(wide('dim', 'None.'));
  else body.push(...d.custom.map((c) => wide('wrap', h('b', null, c.name), ' ', h('span', { class: 'pill edge' }, c.action), c.enabled ? null : h('span', { class: 'pill' }, 'off'), many ? h('span', { class: 'dim' }, ' ' + c.zone) : null, h('div', { class: 'dim mono' }, c.expression))));
  table.replaceChildren(h('thead', null, heads('Address', 'Country', 'Action', 'Made', ...(many ? ['Domain'] : []), 'Added', 'Status', ...(write ? [''] : []))), h('tbody', null, body));
}
