// Security summary: failed logins today, active sessions, firewalls, ports open to the internet.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash, todayOf } from '../lib/fmt.js';
import { todayEvents } from '../lib/dayevents.js';
import { fwSummary, reachableFrom, listenRows } from '../lib/inv.js';
import { failedByIp } from '../pages/security.js';
import { isOnline } from '../lib/store.js';
import { rowState } from '../lib/summary.js';
import { fmtNum } from '../lib/alerttext.js';
import { hostField, scope, head, missingHost, stat } from './common.js';

export function securityFacts(state, list) {
  const names = new Set(list.map((x) => x.name));
  const evs = todayEvents(state).filter((e) => names.has(e.host));
  const fails = failedByIp(evs, todayOf(state));
  // Sessions are "now": an offline host's last session list is not counted.
  const sess = list.filter((x) => isOnline(state, x)).flatMap((x) => ((x.state && x.state.sessions) || []).map((s) => ({ host: x.name, ...s })));
  const fws = list.map((x) => fwSummary(x.inv)).filter(Boolean);
  const fwOff = list.filter((x) => { const f = fwSummary(x.inv); return f && !f.active; }).map((x) => x.name);
  const exposed = list.flatMap((x) => listenRows((x.inv && x.inv.ports) || [])
    .filter((l) => reachableFrom(l, x.inv).key.startsWith('reach.internet'))
    .map((l) => l.port + ' ' + t('security.k.on') + ' ' + x.name));
  return { fails, failN: fails.reduce((n, g) => n + g.n, 0), sess, fws, fwOn: fws.filter((f) => f.active).length, fwOff, exposed };
}

/** Failed logins, firewalls and exposed ports as [value, detail, level]: "none" and "all on" only
 *  when the source was read and no alert says otherwise (lib/summary.js). */
export function securityStats(state, list, f) {
  const one = (name, has, level, value, text) => {
    const r = rowState(state, name, { level, has, list });
    return [r.blind && value === '0' ? dash : has || r.level === 'crit' || r.level === 'warn' ? value : dash, r.note || text, r.level === 'good' ? '' : r.level];
  };
  const live = list.filter((x) => isOnline(state, x));
  const failHosts = new Set(f.fails.flatMap((g) => g.hosts));
  return {
    failed: one('ssh', live.length > 0 || f.failN > 0, f.failN >= 50 ? 'crit' : f.failN > 0 ? 'warn' : '', fmtNum(f.failN), f.fails.length ? t('security.k.failed_d', { ips: f.fails.length, hosts: failHosts.size }) : t('security.k.none')),
    firewall: one('firewall', f.fws.length > 0, f.fwOff.length ? 'warn' : '', f.fwOn + ' / ' + list.length, f.fwOff.length ? t('security.k.fw_off', { hosts: f.fwOff.join(', ') }) : t('security.k.fw_all')),
    exposed: one('exposed', list.some((x) => x.inv && Array.isArray(x.inv.ports) && x.inv.ports.length), f.exposed.length ? 'crit' : '', f.exposed.length ? t('security.k.ports', { n: f.exposed.length }) : '0', f.exposed.length ? f.exposed.slice(0, 3).join(', ') : t('security.k.exposed_none')),
  };
}

export default {
  type: 'security',
  title: 'widget.security.title',
  desc: 'widget.security.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  settings: [hostField()],
  render(state, s) {
    const { list, missing } = scope(state, s.host);
    const f = securityFacts(state, list);
    const k = securityStats(state, list, f);
    return h`<section class="card">${head(state, t('widget.security.title'), { host: s.host && !missing ? s.host : '', link: '#security', linkText: t('widget.open', { page: t('nav.security') }) })}
      ${missing ? missingHost(missing) : h`<div class="wstats">
        ${stat(t('security.k.failed'), ...k.failed)}
        ${stat(t('security.k.sessions'), String(f.sess.length), f.sess.length ? f.sess.slice(0, 3).map((x) => x.user + '@' + x.host).join(', ') : t('security.k.none'), '')}
        ${stat(t('security.k.firewalls'), ...k.firewall)}
        ${stat(t('security.k.exposed'), ...k.exposed)}
      </div>`}</section>`;
  },
};
