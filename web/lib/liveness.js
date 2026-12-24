// Host liveness: the one place that decides whether a host is reporting and, when it is not, since
// when. Uses the hub's threshold (isOnline / STALE_AFTER_MS in store.js, = STALE_AFTER_MS in
// crates/noc-app/src/hostrec.rs and crates/noc-domain/src/alert/rules.rs) on the hub clock state.now.
// No DOM; markup for the offline state lives in components/offline.js.
import { isOnline, linkOf, maintOf, STALE_AFTER_MS } from './store.js';
import { ago } from './i18n.js';
import { day, hhmm } from './fmt.js';

export { STALE_AFTER_MS };

// "14:02" today, "2026-12-07 14:02" on another day.
export const whenText = (ts, now) => (day(ts) === day(now) ? hhmm(ts) : day(ts) + ' ' + hhmm(ts));

// host: a host record or a host name.
// late: still counted as online, but its last report is older than STALE_AFTER_MS; maint: the
// running maintenance window or null.
// -> {online, late, maint, offline, never (no report ever received), lastSeen (ms, 0 = never), agoMs, ago, when}
export function liveness(state, host) {
  const hs = (state && state.hosts) || {};
  const x = typeof host === 'string' ? (Object.hasOwn(hs, host) ? hs[host] : null) : host || null;
  const now = (state && state.now) || 0;
  const lastSeen = x && typeof x.lastSeen === 'number' && x.lastSeen > 0 ? x.lastSeen : 0;
  const online = !!x && isOnline(state, x);
  return {
    online,
    late: !!x && linkOf(state, x) === 'late',
    maint: x ? maintOf(state, x) : null,
    offline: !online,
    never: !online && !lastSeen,
    lastSeen,
    agoMs: lastSeen ? Math.max(0, now - lastSeen) : null,
    ago: lastSeen ? ago(lastSeen, now) : '',
    when: lastSeen ? whenText(lastSeen, now) : '',
  };
}

// Hosts that are reporting now: what every "current" number (counts, rankings, levels) is built from.
export const liveHosts = (state, list) => list.filter((x) => isOnline(state, x));
