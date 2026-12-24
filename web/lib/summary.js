// Summary rows ("Containers: all healthy", the health checks, page KPIs) must never contradict
// the alerts or hide a blind spot. rowState() is the one rule for all of them: green only when the
// data was really read and no active warning or critical alert touches the row. No DOM.
import { t } from './i18n.js';
import { hosts, isOnline } from './store.js';
import { displayName } from './hostprefs.js';
import { activeAlerts } from './alerts.js';
import { ruleFor } from './hints.js';
import { textFor } from './alerttext.js';
import { coverageOf } from './coverage.js';

// row -> alert rules (lib/hints.js) that touch it, and the sources (lib/coverage.js) behind it.
export const ROWS = {
  hosts: { rules: ['stale', 'outage'], src: [] },
  temp: { rules: ['temp', 'gputemp'], src: [] },
  smart: { rules: ['smart'], src: ['smart'], strict: true },
  services: { rules: ['units', 'pm2', 'nopid', 'flap', 'vm', 'synopackage'], src: ['units', 'pm2'] },
  units: { rules: ['units'], src: ['units'] },
  pm2: { rules: ['pm2', 'nopid'], src: ['pm2'] },
  containers: { rules: ['ctr'], src: ['docker'] },
  updates: { rules: ['updates', 'reboot'], src: ['updates'] },
  disk: { rules: ['disk', 'mount', 'capacity', 'zpool', 'raid', 'synovolume'], src: ['mounts'], strict: true },
  mem: { rules: ['mem', 'mempressure', 'oom', 'mlock'], src: [] },
  links: { rules: ['route', 'wifi'], src: [] },
  tailscale: { rules: [], src: ['tailscale'] },
  ssh: { rules: ['sshfail'], src: ['log'], strict: true },
  firewall: { rules: ['fw'], src: ['firewall'] },
  exposed: { rules: ['exposed'], src: ['ports'] },
  internet: { rules: ['reach', 'route'], src: ['reach'], codes: ['reach.internet', 'reach.gateway', 'route.none'], ids: /\/(reach-(internet|gateway)|route)$/ },
  dns: { rules: ['reach'], src: ['reach'], codes: ['reach.dns'], ids: /\/reach-dns$/ },
};
// strict: only a collector status counts as read. An older agent sends some of this data without
// saying what it could not read, so its silence is "unknown".
const RANK = { '': 0, good: 0, info: 1, muted: 2, warn: 3, crit: 4 };
const SEV = { crit: 2, warn: 1 };

/** Active warning/critical alerts that touch a row, most severe first. */
export function rowAlerts(state, name, only = null) {
  const r = ROWS[name];
  return activeAlerts(state).filter((a) => {
    if (!SEV[a.sev] || (only && !only.has(a.host)) || !r.rules.includes(ruleFor(a))) return false;
    if (!r.codes) return true;
    return a.code ? r.codes.includes(a.code) : r.ids.test(a.id || '');
  }).sort((a, b) => SEV[b.sev] - SEV[a.sev] || (a.since || 0) - (b.since || 0));
}


/** rowState(state, row, {level, has, list}) -> {level, note, touched}
 *  level: what the row's own data says ('' or 'good' = fine); has: whether there was any data;
 *  list: the hosts the row is about (default all). note: text that must replace "all fine", ''
 *  when the row's own text stands; touched: there is something to say even without data. */
export function rowState(state, name, { level = 'good', has = true, list = null } = {}) {
  const hs = list || hosts(state);
  const alerts = rowAlerts(state, name, list ? new Set(list.map((x) => x.name)) : null);
  // Reporting hosts whose source failed (or its program is missing), and those that say nothing
  // about it (older agents): neither supports "all fine".
  const live = hs.filter((x) => isOnline(state, x));
  const cov = (x) => ROWS[name].src.map((id) => coverageOf(x, id, state.now));
  const failed = live.filter((x) => cov(x).some((c) => c.fix));
  const { strict } = ROWS[name];
  const reports = (x, c) => ((x.inv && x.inv.collectors) || []).some((k) => c.source.names.includes(k.name));
  const mute = (x, c) => (c.state === 'unknown' && !c.source.optional) || (strict && c.state === 'read' && !reports(x, c));
  const silent = has || strict ? live.filter((x) => !failed.includes(x) && cov(x).some((c) => mute(x, c))) : [];
  const unread = [...failed, ...silent];
  const fine = (RANK[level] ?? 0) === 0;
  let out = level;
  let note = '';
  if (alerts.length) {
    if (RANK[alerts[0].sev] > (RANK[out] ?? 0)) out = alerts[0].sev;
    if (fine) {
      const first = textFor(state, alerts[0]).title;
      note = alerts.length > 1 ? t('row.more', { text: first, n: alerts.length - 1 }) : first;
    }
  } else if (fine && unread.length) {
    out = 'muted';
    // An older agent that reports no status is not a failure: say it is unknown.
    note = t(failed.length ? 'row.unread' : 'row.unknown', { hosts: (failed.length ? failed : silent).map((x) => displayName(x.name)).join(', ') });
  } else if (fine && !has) {
    out = 'muted';
    note = t('row.no_data');
  }
  return { level: out, note, alerts: alerts.length, blind: fine && !alerts.length && live.length > 0 && unread.length === live.length, touched: alerts.length > 0 || failed.length > 0 };
}
