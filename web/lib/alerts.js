// Alert acknowledgement on the client. The hub sends each active alert with an optional
// `ack: {mode: 'ack'|'snooze'|'mute', until?, by, at}` (crates/noc-domain/src/alert/ack.rs).
// An acked alert stays visible (greyed, in its own group) but does not count anywhere: every
// count, badge and status colour must read alerts through activeAlerts(). No DOM access.
export { alertText, textFor } from './alerttext.js';

/** Whether `a` is acked, snoozed (and the snooze still runs at `now`) or muted. */
export function isAcked(a, now) {
  const k = a && a.ack;
  if (!k || !k.mode) return false;
  if (k.mode === 'snooze') return !(Number(k.until) > 0) || !(now > 0) || Number(k.until) > now;
  return true;
}

const nowOf = (state) => (state && state.now) || Date.now();

/** Active alerts that still need attention (not acked, snoozed or muted). */
export function activeAlerts(state) {
  const now = nowOf(state);
  return ((state && state.alerts) || []).filter((a) => !isAcked(a, now));
}

/** Active alerts somebody has acked, snoozed or muted. */
export function ackedAlerts(state) {
  const now = nowOf(state);
  return ((state && state.alerts) || []).filter((a) => isAcked(a, now));
}

/** `alerts` with the ack of `id` replaced (`ack` null/undefined removes it). */
export function withAck(alerts, id, ack) {
  return (alerts || []).map((a) => {
    if (a.id !== id) return a;
    const o = { ...a };
    if (ack) o.ack = ack; else delete o.ack;
    return o;
  });
}

/** Snooze choices offered by the UI: [key, ms]. */
export const SNOOZES = [['1h', 3600e3], ['8h', 8 * 3600e3], ['24h', 24 * 3600e3], ['7d', 7 * 24 * 3600e3]];

/** Fold entries that repeat (same `keyOf`) into the first one seen, keeping order: input
 *  newest first gives each group's newest entry. → [{e, n, ids}] (n = how many were folded). */
export function collapseRepeats(list, keyOf) {
  const out = [];
  const at = new Map();
  for (const e of list || []) {
    const k = keyOf(e);
    const i = at.get(k);
    if (i === undefined) { at.set(k, out.length); out.push({ e, n: 1, ids: [e.id] }); } else { out[i].n++; out[i].ids.push(e.id); }
  }
  return out;
}

/** Rows shown first in the alerts page lists, and how many each "Show more" adds. */
export const LIST_FIRST = 20;
export const LIST_STEP = 50;
