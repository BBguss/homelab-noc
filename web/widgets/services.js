// Services summary: systemd, Docker, pm2 and timers in four numbers, plus what is failing.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash, hhmm } from '../lib/fmt.js';
import { kpis, allUnits, serviceStats } from '../pages/services.js';
import { ctrLevel, ctrName } from '../lib/inv.js';
import { hostField, scope, head, missingHost, stat, tag } from './common.js';
import { liveness, liveHosts } from '../lib/liveness.js';
import { offLine } from '../components/offline.js';

const TOP = 5;

// What needs attention, worst first: failed units, pm2 apps not online, unhealthy containers.
export function serviceProblems(list) {
  const out = [];
  for (const u of allUnits(list)) if (u.active === 'failed') out.push({ host: u.host, name: u.name, sev: 'crit', what: 'systemd' });
  for (const x of list) {
    for (const p of (x.state && x.state.pm2) || []) if (p.status !== 'online') out.push({ host: x.name, name: p.name, sev: p.status === 'errored' ? 'crit' : 'warn', what: 'pm2' });
    for (const c of (x.inv && x.inv.containers) || []) {
      const l = ctrLevel(c);
      if (l === 'crit' || l === 'warn') out.push({ host: x.name, name: ctrName(c), sev: l, what: 'docker' });
    }
  }
  return out.sort((a, b) => (a.sev === 'crit' ? 0 : 1) - (b.sev === 'crit' ? 0 : 1));
}

export default {
  type: 'services',
  title: 'widget.services.title',
  desc: 'widget.services.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  settings: [hostField()],
  render(state, s) {
    const { list: all, missing } = scope(state, s.host);
    // Only reporting hosts are counted; a chosen host that is offline shows the offline line.
    const list = liveHosts(state, all);
    const offOne = s.host && !missing && all.length && !list.length ? liveness(state, all[0]) : null;
    const now = state.now || Date.now();
    const k = kpis(list, now);
    const next = k.timers[0];
    const probs = serviceProblems(list);
    return h`<section class="card">${head(state, t('widget.services.title'), { host: s.host && !missing ? s.host : '', link: '#services', linkText: t('widget.open', { page: t('nav.services') }) })}
      ${missing ? missingHost(missing) : offOne ? offLine(offOne) : h`<div class="wstats">
        ${serviceStats(state, list, k).map((x) => stat(...x))}
        ${stat(t('services.timers'), k.timers.length ? t('services.k.scheduled', { n: k.timers.length }) : dash, next ? t('services.k.next', { name: next.name.replace(/\.timer$/, ''), time: hhmm(next.next) }) : dash, '')}
      </div>
      ${probs.length ? h`<div class="wlist">${probs.slice(0, TOP).map((p) => h`<div class="wrow"><span class="sev ${p.sev}">${p.what}</span>${tag(state, p.host)}<span class="mono wtrunc" title="${p.name}">${p.name}</span></div>`)}${probs.length > TOP ? h`<a class="muted wg-more" href="#services">${t('rail.more', { n: probs.length - TOP })}</a>` : ''}</div>` : ''}`}</section>`;
  },
};
