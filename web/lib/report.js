// Daily report view model (GET /api/report?day=YYYY-MM-DD, noc_domain::report). No DOM access.
import { DAY_RE } from './dayevents.js';
import { day } from './fmt.js';

const pad = (n) => String(n).padStart(2, '0');

/** `d` moved by `n` calendar days. */
export function shiftDay(d, n) {
  const [y, m, dd] = d.split('-').map(Number);
  const x = new Date(y, m - 1, dd + n, 12);
  return x.getFullYear() + '-' + pad(x.getMonth() + 1) + '-' + pad(x.getDate());
}

/** The day to show: the asked one if it is valid and not in the future, else today. */
export const pickDay = (asked, today) => (DAY_RE.test(asked || '') && asked <= today && day(new Date(asked + 'T12:00').getTime()) === asked ? asked : today);

const RANK = { crit: 0, warn: 1, notice: 2, info: 3 };
const worst = (a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9) || (b.times || 1) - (a.times || 1) || b.ts - a.ts;

/** Everything the page shows, with the outcome of each thing that broke. */
export function reportView(j, state) {
  const r = j || {};
  const active = new Map(((state && state.alerts) || []).map((a) => [a.id, a]));
  const rec = new Map((r.recovered || []).map((x) => [x.id, x]));
  const broke = [...(r.broke || [])].sort(worst).map((x) => ({
    ...x, still: active.has(x.id), acked: !!(active.get(x.id) || {}).ack, activeMs: (rec.get(x.id) || {}).activeMs ?? null, back: rec.has(x.id),
  }));
  const brokeIds = new Set(broke.map((x) => x.id));
  const hosts = r.hosts || [];
  return {
    day: r.day || '',
    action: [...(r.action || [])].sort(worst),
    broke,
    recovered: [...(r.recovered || [])].sort((a, b) => b.ts - a.ts),
    // Recovered today, but broke on an earlier day.
    earlier: (r.recovered || []).filter((x) => !brokeIds.has(x.id)).length,
    quiet: r.quiet || [],
    busy: hosts.filter((x) => x.downMs > 0 || x.raised > 0 || x.cleared > 0).sort((a, b) => b.downMs - a.downMs || b.raised - a.raised || (a.host < b.host ? -1 : 1)),
    down: hosts.filter((x) => x.downMs > 0).length,
  };
}

/** The report's action item as an alert row: the live alert when it is still active. */
export const actionAlert = (state, x) => ((state && state.alerts) || []).find((a) => a.id === x.id) || { ...x, since: x.ts };
