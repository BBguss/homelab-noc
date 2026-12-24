// Maintenance windows (GET/POST /api/maintenance): while a host is in maintenance no alert is
// raised or sent for it; its events are still recorded. No DOM access.
export const MIN_MINUTES = 5;
export const MAX_MINUTES = 7 * 24 * 60;
export const DURATIONS = [30, 60, 240];
const UNIT = { m: 1, h: 60, d: 1440 };

/** Windows running at state.now, soonest end first. `list` = the hub's list, null = not loaded
 *  (then what the host records carry is used). */
export function windows(state, list) {
  const now = (state && state.now) || Date.now();
  const src = Array.isArray(list) ? list
    : Object.values((state && state.hosts) || {}).filter((x) => x.maintenance).map((x) => ({ host: x.name, ...x.maintenance }));
  return src.filter((m) => m && m.until > now).sort((a, b) => a.until - b.until || (a.host < b.host ? -1 : 1));
}
export const windowOf = (state, list, host) => windows(state, list).find((m) => m.host === host) || null;

/** Minutes chosen in the form: {minutes} or {err: i18n key}. */
export function minutesOf(choice, n, unit) {
  const m = choice === 'custom' ? Number(n) * (UNIT[unit] || 1) : Number(choice);
  if (!Number.isFinite(m) || String(n ?? '').trim() === '' && choice === 'custom') return { err: 'mnt.err.duration' };
  const r = Math.round(m);
  if (r < MIN_MINUTES || r > MAX_MINUTES) return { err: 'mnt.err.duration' };
  return { minutes: r };
}
