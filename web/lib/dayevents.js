// Per-day event files (GET /api/events?day=YYYY-MM-DD), cached in memory, and "today" as the
// day file merged with the live events in the store.
//
// The hub snapshot carries only the newest 500 events, so a busy day under-counts if "today"
// figures are computed from state.events alone. ensureToday() fetches today's file once per day
// (again after the day rolls over, or after refreshToday() on a stream resync); todayEvents()
// merges it with the live events (deduped by id, the live copy wins) and falls back to the live
// events until the file has loaded.
import { day, todayOf } from './fmt.js';

export const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
export const CACHE_DAYS = 5;
export const RETRY_MS = 10000;

// day -> {evs} | {errKey, at}; Map order is LRU order (oldest first).
const cache = new Map();
const inflight = new Set();
let curToday = '';

export function getDay(d) {
  const v = cache.get(d);
  if (v) { cache.delete(d); cache.set(d, v); }
  return v;
}
function setDay(d, v) {
  cache.delete(d);
  cache.set(d, v);
  while (cache.size > CACHE_DAYS) cache.delete(cache.keys().next().value);
}
export function dropDay(d) { cache.delete(d); }

// Fetch one day's file unless it is cached, in flight, or failed less than RETRY_MS ago.
// onDone runs after every finished request (success or failure), e.g. to re-render.
export function loadDay(d, { fetch: fetchFn = globalThis.fetch, onDone, now = Date.now() } = {}) {
  if (inflight.has(d)) return;
  const c = cache.get(d);
  if (c && !(c.errKey === 'events.load_failed' && now - c.at > RETRY_MS)) return;
  if (!DAY_RE.test(d)) { setDay(d, { errKey: 'events.bad_request', at: now }); return; }
  inflight.add(d);
  const fail = () => setDay(d, { errKey: 'events.load_failed', at: Date.now() });
  Promise.resolve()
    .then(() => fetchFn('/api/events?day=' + encodeURIComponent(d), { credentials: 'same-origin', cache: 'no-store' }))
    .then(async (r) => {
      if (r.status === 401) { if (typeof location !== 'undefined') location.href = '/login'; return; }
      if (r.status === 400) { setDay(d, { errKey: 'events.bad_request', at: Date.now() }); return; }
      if (!r.ok) { fail(); return; }
      const j = await r.json();
      if (Array.isArray(j)) setDay(d, { evs: j }); else fail();
    })
    .catch(fail)
    .finally(() => { inflight.delete(d); if (onDone) onDone(); });
}

// Keep today's file loaded. On a day change the old "today" entry is dropped: it was fetched
// mid-day, so viewing that day later must fetch the complete file.
export function ensureToday(state, opts) {
  const d = todayOf(state);
  if (curToday && curToday !== d) dropDay(curToday);
  curToday = d;
  loadDay(d, opts);
}

// The stream was down: today's file may have missed events that the snapshot no longer holds.
export function refreshToday(state, opts) {
  dropDay(todayOf(state));
  ensureToday(state, opts);
}

// Newest first; an id present in both lists keeps the live copy (it carries the latest count/last).
export function mergeEvents(fetched, live) {
  const out = [];
  const seen = new Set();
  for (const e of live || []) { if (e && e.id) seen.add(e.id); out.push(e); }
  for (const e of fetched || []) if (!(e && e.id && seen.has(e.id))) out.push(e);
  return out.sort((a, b) => (b.ts || 0) - (a.ts || 0));
}

const byTsDesc = (a, b) => (b.ts || 0) - (a.ts || 0);
let fileMemo = { file: null, d: '', sorted: [] };
let memo = { file: null, live: null, d: '', out: [] };
// Today's events, newest first: the day file merged with live events, or only the live events
// (filtered to today) until the file has loaded. A busy day file holds tens of thousands of
// events, so it is filtered and sorted once; each live change is a linear merge with the
// (at most 500) live events.
export function todayEvents(state) {
  const d = todayOf(state);
  const c = cache.get(d);
  const file = c && c.evs ? c.evs : null;
  const live = state.events || [];
  if (memo.file === file && memo.live === live && memo.d === d) return memo.out;
  const liveToday = live.filter((e) => day(e.ts) === d).sort(byTsDesc);
  let out = liveToday;
  if (file) {
    if (fileMemo.file !== file || fileMemo.d !== d) fileMemo = { file, d, sorted: file.filter((e) => day(e.ts) === d).sort(byTsDesc) };
    const ids = new Set(liveToday.map((e) => e && e.id).filter(Boolean));
    const rest = fileMemo.sorted;
    out = [];
    let i = 0, j = 0;
    while (i < liveToday.length || j < rest.length) {
      if (j < rest.length && rest[j] && rest[j].id && ids.has(rest[j].id)) { j++; continue; }
      if (j >= rest.length || (i < liveToday.length && byTsDesc(liveToday[i], rest[j]) <= 0)) out.push(liveToday[i++]);
      else out.push(rest[j++]);
    }
  }
  memo = { file, live, d, out };
  return out;
}

// Tests only.
export function _reset() {
  cache.clear(); inflight.clear(); curToday = '';
  fileMemo = { file: null, d: '', sorted: [] };
  memo = { file: null, live: null, d: '', out: [] };
}
