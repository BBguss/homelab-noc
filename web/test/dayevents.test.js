import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mergeEvents, todayEvents, ensureToday, refreshToday, getDay, loadDay, _reset, CACHE_DAYS } from '../lib/dayevents.js';
import { checks } from '../lib/store.js';

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const TODAY = '2026-11-16';
const flush = () => new Promise((r) => setTimeout(r, 0));
const ok = (body) => async () => ({ status: 200, ok: true, json: async () => body });
const ev = (id, ts, o = {}) => ({ id, ts, code: 'x', ...o });

beforeEach(() => _reset());

test('mergeEvents: dedupe by id (live copy wins), newest first, id-less kept', () => {
  const fetched = [ev('a', 1, { count: 1 }), ev('b', 3), { ts: 2, msg: 'no id' }];
  const live = [ev('c', 5), ev('a', 1, { count: 7 })];
  const out = mergeEvents(fetched, live);
  assert.deepEqual(out.map((e) => e.id || e.msg), ['c', 'b', 'no id', 'a']);
  assert.equal(out.find((e) => e.id === 'a').count, 7);
  assert.deepEqual(mergeEvents(null, null), []);
});

test('todayEvents: live only until the day file loads, then file + live merged', async () => {
  const state = { now: NOW, events: [ev('live1', NOW - 10), ev('both', NOW - 20, { count: 3 }), ev('yday', NOW - 864e5)] };
  assert.deepEqual(todayEvents(state).map((e) => e.id), ['live1', 'both']);
  // 600 file events: more than the snapshot's 500 cap.
  const file = Array.from({ length: 600 }, (_, i) => ev('f' + i, NOW - 1e6 + i)).concat([ev('both', NOW - 20, { count: 1 })]);
  const urls = [];
  let done = 0;
  ensureToday(state, { fetch: async (u) => { urls.push(u); return ok(file)(); }, onDone: () => done++ });
  ensureToday(state, { fetch: async () => assert.fail('second fetch while in flight') });
  await flush(); await flush();
  assert.deepEqual(urls, ['/api/events?day=' + TODAY]);
  assert.equal(done, 1);
  const got = todayEvents(state);
  assert.equal(got.length, 602);
  assert.equal(got[0].id, 'live1');
  assert.equal(got.find((e) => e.id === 'both').count, 3);
  assert.equal(todayEvents(state), got, 'memoised for unchanged inputs');
  // Failed-SSH check counts from the merged list.
  const ssh = [ev('s1', NOW - 5, { code: 'ssh.login_failed', count: 4 })];
  const st2 = { now: NOW, hosts: {}, alerts: [], events: ssh };
  assert.equal(checks(st2, todayEvents(st2)).find((c) => c.key === 'ssh').value, 4);
});

test('ensureToday: loaded once per day, refetched after the day rolls over (old today dropped)', async () => {
  let n = 0;
  const f = async (u) => { n++; return ok([ev(u.slice(-10), NOW)])(); };
  ensureToday({ now: NOW }, { fetch: f });
  await flush(); await flush();
  ensureToday({ now: NOW + 1000 }, { fetch: f });
  await flush();
  assert.equal(n, 1);
  const tomorrow = NOW + 864e5;
  ensureToday({ now: tomorrow }, { fetch: f });
  await flush(); await flush();
  assert.equal(n, 2);
  assert.equal(getDay(TODAY), undefined, 'mid-day copy of the old today is dropped');
  assert.ok(getDay('2026-11-17').evs);
  refreshToday({ now: tomorrow }, { fetch: f });
  await flush(); await flush();
  assert.equal(n, 3);
});

test('loadDay: failure is retried only after RETRY_MS; LRU keeps CACHE_DAYS days', async () => {
  let n = 0;
  const bad = async () => { n++; throw new Error('net'); };
  loadDay('2026-11-01', { fetch: bad });
  await flush(); await flush();
  assert.equal(getDay('2026-11-01').errKey, 'events.load_failed');
  loadDay('2026-11-01', { fetch: bad });
  assert.equal(n, 1);
  loadDay('2026-11-01', { fetch: bad, now: Date.now() + 20000 });
  await flush(); await flush();
  assert.equal(n, 2);
  loadDay('nope', { fetch: bad });
  assert.equal(getDay('nope').errKey, 'events.bad_request');
  for (let d = 2; d <= 8; d++) loadDay('2026-11-0' + d, { fetch: ok([]) });
  await flush(); await flush();
  assert.equal(getDay('2026-11-02'), undefined);
  assert.ok(getDay('2026-11-08'));
  assert.equal(CACHE_DAYS, 5);
});

test('todayEvents: linear merge equals mergeEvents for shuffled input', async () => {
  const file = Array.from({ length: 300 }, (_, i) => ev('f' + i, NOW - ((i * 7919) % 300) * 10));
  const live = [ev('l1', NOW - 5), ev('f3', NOW - 1, { count: 9 }), ev('l2', NOW - 1500), ev('f10', NOW - 100, { count: 2 })];
  const state = { now: NOW, events: live };
  ensureToday(state, { fetch: ok(file) });
  await flush(); await flush();
  const got = todayEvents(state);
  const want = mergeEvents(file, live);
  assert.deepEqual(got.map((e) => e.id), want.map((e) => e.id));
  assert.equal(got.find((e) => e.id === 'f3').count, 9);
  // A new live array reuses the sorted file.
  const s2 = { now: NOW, events: [ev('l3', NOW), ...live] };
  assert.equal(todayEvents(s2).length, got.length + 1);
  assert.equal(todayEvents(s2)[0].id, 'l3');
});
