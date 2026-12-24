// Incident view model: one alert occurrence and everything logged around it
// (GET /api/incident?id=<alert id>&ts=<ms>, noc_domain::incident). No DOM access.
import { href } from './router.js';
import { alertKey } from './hints.js';
import { alertWords } from './altext.js';

/** Link to the timeline of alert `id`; `ts` = any moment while it was active. */
export const incidentHref = (id, ts) => href('incident', { id, ts: ts > 0 ? Math.round(ts) : undefined });

/** The alert occurrence an alert.* event is about: {id, ts of the raise} or null. */
export function eventRef(e) {
  if (!e || !String(e.code || '').startsWith('alert.')) return null;
  const f = { ...(e.params || {}), ...(e.fields || {}) };
  const id = f.alert || '';
  if (!id) return null;
  const ms = Number(f.active_ms);
  return { id, ts: e.code === 'alert.cleared' && ms >= 0 ? e.ts - ms : e.ts };
}

// Which two charts say most about an alert, by its rule key.
const CHARTS = [
  [/^(gputemp|gpuvram|gpu)/, ['gpu', 'gtemp']],
  [/^(temp|smart)/, ['temp', 'cpu']],
  [/^(mem|swap|oom|mlock|psi)/, ['mem', 'cpu']],
  [/^(load|cpu)/, ['cpu', 'load']],
  [/^(stale|link|net|reach|mount|nfs|smb|hub)/, ['net', 'cpu']],
];
export function chartsFor(alert, host) {
  const k = alertKey(alert);
  const hit = CHARTS.find(([re]) => re.test(k));
  const want = hit ? hit[1] : ['cpu', 'mem'];
  const hist = (host && host.hist) || {};
  const any = (c) => Array.isArray(c) && c.some((v) => v > 0);
  const has = { gpu: (hist.gutil || []).length > 0, gtemp: (hist.gtemp || []).length > 0, temp: any(hist.ctemp) || any(hist.dtemp) };
  const out = want.filter((m) => has[m] !== false);
  for (const m of ['cpu', 'mem']) if (out.length < 2 && !out.includes(m)) out.push(m);
  return out;
}

/** What the in-memory history holds of [from, to]: 'none' | 'part' (starts after `start`) | 'full'. */
export function coverage(host, from, to, start) {
  const ts = (host && host.hist && host.hist.ts) || [];
  const n = ts.reduce((k, t) => k + (t >= from && t <= to ? 1 : 0), 0);
  if (n < 5) return 'none';
  return ts[0] > start ? 'part' : 'full';
}

const itemKey = (i) => [i.kind, i.host, i.code, i.id === undefined || i.kind === 'event' ? '' : i.id, i.msg].join('|');

/** The page model. `now` = hub clock; `ack` = the current ack of the alert, if any. */
export function incidentView(j, now) {
  const a = (j && j.alert) || {};
  const items = [...((j && j.items) || [])].sort((x, y) => x.ts - y.ts);
  const mine = (i) => i.kind === 'alert' && i.id === a.id;
  const start = a.since || (items.find((i) => mine(i) && i.code === 'alert.raised') || {}).ts || 0;
  const clr = items.find((i) => mine(i) && i.code === 'alert.cleared' && i.ts >= start);
  const end = a.cleared || (clr && clr.ts) || 0;
  // `active: false` without an end: the hub lost track (restart), so the end is unknown.
  const status = end ? 'cleared' : a.active === false ? 'unknown' : 'active';
  const inside = (i) => i.ts >= start && (!end || i.ts <= end);
  const acks = items.filter((i) => mine(i) && i.code === 'alert.acked' && inside(i))
    .map((i) => ({ ts: i.ts, by: (i.params && i.params.by) || '', mode: (i.params && i.params.mode) || 'ack' }));
  const rows = [];
  for (const i of items) {
    const last = rows[rows.length - 1];
    if (last && itemKey(last.i) === itemKey(i)) { last.n += 1; last.until = i.ts; continue; }
    const words = i.kind === 'alert' ? alertWords({ id: i.id, code: i.alertCode, params: i.alertParams, title: i.params && i.params.title, detail: i.params && i.params.detail }) : null;
    rows.push({ i: words ? { ...i, params: { ...i.params, ...words } } : i, n: 1, until: i.ts, mine: mine(i), other: i.host !== a.host });
  }
  return {
    alert: a, words: alertWords(a), start, end, status, acks, rows,
    dur: start && status !== 'unknown' ? Math.max(0, (end || now) - start) : null,
    from: (j && j.from) || start, to: (j && j.to) || end || now,
    truncated: !!(j && j.truncated), count: items.length,
    others: [...new Set(items.map((i) => i.host).filter((n) => n && n !== a.host))],
  };
}
