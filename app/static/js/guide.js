// "How it works": a short tour of the systems behind the dashboard, with what is connected right now.
import { state } from './state.js';
import { h } from './util.js';
import { confirmDialog } from './toast.js';

const STEPS = [
  ['cloudflare', 'Cloudflare', 'The front door. Visitors reach Cloudflare first. An IP with a block rule is turned away here, before it gets to your server.'],
  ['npm', 'Nginx Proxy Manager', 'Everyone else arrives here and is passed on to the right app. Each request is written to a log.'],
  ['crowdsec', 'CrowdSec', 'Reads those logs and spots attack patterns. It also downloads a community blocklist of known attackers, which your proxy can refuse with a 403.'],
  ['socket', 'fail2ban', 'Does the banning. It reads the logs, and CrowdSec\'s catches if you gave it a jail for them, then blocks the IP in the firewall and, if set up, adds the Cloudflare rule. When the ban ends it takes both away.', 'log'],
  [null, 'This dashboard', 'Reads all of them and puts the story of each IP on one card.'],
];
const WHERE = [
  ['Who is attacking me?', 'MAP, or THREATS › IPs'],
  ['What did CrowdSec catch?', 'THREATS › ALERTS'],
  ['What is blocked at Cloudflare?', 'THREATS › CLOUDFLARE'],
  ['Is everything running?', 'the lights in the header, and ANALYTICS › CROWDSEC'],
  ['I blocked someone by mistake', 'open the IP and press UNBAN: it is lifted in fail2ban, its Cloudflare rule and CrowdSec'],
  ['I want to report an attacker', 'open the IP and press COPY REPORT'],
];

export function openGuide() {
  const src = state.summary?.sources || {};
  const pill = (keys) => {
    const on = keys.map((k) => src[k]).filter((s) => s?.enabled);
    return !on.length ? h('span', { class: 'pill' }, 'not connected') : on.every((s) => s.ok) ? h('span', { class: 'pill listed' }, 'connected') : h('span', { class: 'pill warn-t' }, 'has a problem');
  };
  return confirmDialog({ title: 'How it works', confirmText: 'Got it', cancelText: 'Close', body: [h('div', { class: 'guide' },
    h('ol', null, STEPS.map(([key, name, text, also]) => h('li', null, h('b', null, name), ' ', key ? pill([key, also].filter(Boolean)) : null, h('div', { class: 'dim' }, text,
      !key && src.crowdsec?.sends_bans ? " It also passes fail2ban's bans on to CrowdSec." : null)))),
    h('h4', { class: 'dr-t' }, 'WHERE TO LOOK'),
    h('dl', null, WHERE.map(([q, a]) => [h('dt', null, q), h('dd', { class: 'dim' }, a)])))] });
}
