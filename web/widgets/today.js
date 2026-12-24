// Today at a glance: one card that sums up what needs a look, from state already in the browser.
// Every line links to the page that explains it. Facts that need a feature or agent that may not
// exist yet are read defensively and the line is simply left out.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hosts, isOnline, lostHosts } from '../lib/store.js';
import { hostTemps, hwOf, diskHealth, fmtTemp } from '../lib/hw.js';
import { ctrLevel } from '../lib/inv.js';
import { flapping } from '../lib/flap.js';
import { head } from './common.js';
import { rowState } from '../lib/summary.js';
import { activeAlerts } from '../lib/alerts.js';

const arr = (v) => (Array.isArray(v) ? v : []);

// [{key, level: good|info|warn|crit|muted, text, href}] in reading order. A row is left out only when
// there is no data, no active alert about it and no source that failed to read (lib/summary.js).
export function todayFacts(state) {
  const all = hosts(state);
  // Facts are about now: temperatures, SMART, services, containers and updates come from reporting
  // hosts only; offline hosts are the 'offline' line.
  const hs = all.filter((x) => isOnline(state, x));
  const out = [];
  const add = (key, level, text, href) => out.push({ key, level, text, href });
  // A row about one kind of data: alerts and unread sources override "all fine".
  const row = (key, has, level, text, href) => {
    const r = rowState(state, key, { level, has });
    if (has || r.touched) add(key, r.level, r.note || text, href);
  };

  // Temperatures.
  const temps = hs.flatMap((x) => hostTemps(x).map((r) => ({ ...r, host: x.name })));
  if (!temps.length) row('temp', false, 'good', '', '#hardware');
  else {
    const top = temps.reduce((a, b) => (b.temp > a.temp ? b : a));
    const hot = temps.filter((r) => r.kind === 'disk' && (r.level === 'warn' || r.level === 'crit')).length;
    const lv = hot || top.level === 'warn' || top.level === 'crit' ? (temps.some((r) => r.level === 'crit') ? 'crit' : 'warn') : 'good';
    row('temp', true, lv, t('today.temp', { temp: fmtTemp(top.temp), name: top.kind === 'cpu' ? t('hw.cpu') : top.name, host: top.host })
      + (hot ? ' · ' + t('today.temp_disks', { n: hot }) : ''), '#hardware');
  }

  // SMART attention (failed or attention).
  const disks = hs.flatMap((x) => arr(hwOf(x) && hwOf(x).disks));
  {
    const levels = disks.map((d) => diskHealth(d).level);
    const bad = levels.filter((l) => l === 'warn' || l === 'crit').length;
    // Disks without any health reading are "no data", not "fine".
    const known = levels.filter((l) => l !== 'muted').length;
    row('smart', known > 0, levels.includes('crit') ? 'crit' : bad ? 'warn' : 'good', bad ? t('today.smart', { n: bad }) : t('today.smart_ok', { n: known }), '#hardware');
  }

  // Active alerts.
  const al = activeAlerts(state);
  const nc = al.filter((a) => a.sev === 'crit').length;
  const nw = al.filter((a) => a.sev === 'warn').length;
  add('alerts', nc ? 'crit' : nw ? 'warn' : 'good', nc || nw ? t('today.alerts', { crit: nc, warn: nw }) : t('today.alerts_none'), '#alerts');

  // Hosts offline.
  if (all.length) {
    const off = all.filter((x) => !isOnline(state, x));
    add('offline', lostHosts(state).length ? 'crit' : off.length ? 'info' : 'good', off.length ? t('today.offline', { n: off.length, hosts: off.slice(0, 3).map((x) => x.name).join(', ') }) : t('today.online', { n: all.length }), '#hosts');
  }

  // Services: failed units, pm2 not online, flapping.
  const failedUnits = hs.reduce((n, x) => {
    const units = arr(x.inv && x.inv.units);
    return n + (units.length ? units.filter((u) => u.active === 'failed').length : arr(x.state && x.state.failedUnits).length);
  }, 0);
  const pm2Bad = hs.reduce((n, x) => n + arr(x.state && x.state.pm2).filter((p) => p.status !== 'online').length, 0);
  const failed = failedUnits + pm2Bad;
  const flap = flapping(hs);
  {
    const parts = [];
    if (failed) parts.push(t('today.svc_failed', { n: failed }));
    if (flap.length) parts.push(t('today.svc_flap', { n: flap.length }));
    row('services', hs.some((x) => x.inv || x.state), failed ? 'crit' : flap.length ? 'warn' : 'good', parts.length ? parts.join(' · ') : t('today.svc_ok'), '#services');
  }

  // Containers unhealthy (restarting, OOM-killed or failing their healthcheck).
  const dockerHosts = hs.filter((x) => Array.isArray(x.inv && x.inv.containers));
  {
    const ctrs = dockerHosts.flatMap((x) => x.inv.containers);
    const bad = ctrs.filter((c) => ctrLevel(c) === 'crit').length;
    // Stopped with an error: not running, so not "all healthy" either.
    const dead = ctrs.filter((c) => c.state === 'exited' && ctrLevel(c) === 'warn').length;
    const parts = [bad ? t('today.ctr_bad', { n: bad }) : '', dead ? t('today.ctr_stopped', { n: dead }) : ''].filter(Boolean);
    row('containers', dockerHosts.length > 0, bad ? 'crit' : dead ? 'warn' : 'good', parts.length ? parts.join(' · ') : t('today.ctr_ok'), '#services');
  }

  // Pending updates and reboots.
  const upd = hs.filter((x) => x.inv && x.inv.updates);
  {
    const security = upd.reduce((n, x) => n + (x.inv.updates.security || 0), 0);
    const pending = upd.reduce((n, x) => n + (x.inv.updates.pending || 0), 0);
    const reboot = upd.filter((x) => x.inv.updates.reboot).length;
    const parts = [];
    if (pending) parts.push(t('today.updates', { n: pending, s: security }));
    if (reboot) parts.push(t('today.reboot', { n: reboot }));
    row('updates', upd.length > 0, security || reboot ? 'warn' : 'good', parts.length ? parts.join(' · ') : t('today.updates_none'), '#security');
  }
  return out;
}

export default {
  type: 'today',
  title: 'today.title',
  desc: 'today.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  render(state) {
    const rows = todayFacts(state);
    return h`<section class="card">${head(state, t('today.title'))}
      <ul class="today">${rows.map((r) => h`<li class="today-${r.level}" data-key="today-${r.key}"><a href="${r.href}"><i class="dot ${r.level}"></i><span class="today-k">${t('today.k.' + r.key)}</span><span class="today-v">${r.text}</span></a></li>`)}</ul></section>`;
  },
};
