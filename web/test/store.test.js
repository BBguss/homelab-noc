import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore, hosts, hostStatus, overall, hostRow, checks, isOnline, STALE_AFTER_MS, HIST_CAP } from '../lib/store.js';

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const M = (o = {}) => ({ ts: 1, cpu: 10, cores: 4, load1: 0.5, memTotal: 100, memUsed: 50, diskTotal: 100, diskUsed: 40,
  uptime: 100, netRx: 5, netTx: 6, ifaces: [{ name: 'eth0', up: true }], defIface: 'eth0', gpus: [], ...o });
// online:false fixtures also get an old lastSeen: liveness is derived from state.now - lastSeen.
const host = (name, o = {}) => ({ name, metrics: M(), state: { failedUnits: [], pm2: [] }, lastSeen: o.online === false ? NOW - 60e3 : NOW, online: true, ...o });
const snap = (hs, extra = {}) => ({ version: 'v', now: NOW, hosts: hs.map((h) => ({ ...h, hist: { ts: [], cpu: [], mem: [], load1: [], rx: [], tx: [], gutil: [], gtemp: [], gmem: [] } })), events: [], alerts: [], ...extra });
const mk = (hs, extra) => { const s = createStore(); s.dispatch({ type: 'snapshot', snap: snap(hs, extra) }); return s; };

test('snapshot sets hosts/events/alerts (flat and nested host wire forms)', () => {
  const s = mk([host('b'), host('a')], { events: [{ id: 'e1', ts: NOW }], alerts: [{ id: 'a/x', sev: 'warn', host: 'a' }] });
  assert.deepEqual(hosts(s.get()).map((h) => h.name), ['a', 'b']);
  assert.equal(s.get().events.length, 1);
  assert.equal(s.get().alerts.length, 1);
  const n = createStore();
  n.dispatch({ type: 'snapshot', snap: { hosts: [{ host: host('z'), hist: { ts: [1] } }], events: [], alerts: [], now: 1 } });
  assert.equal(n.get().hosts.z.online, true);
  assert.deepEqual(n.get().hosts.z.hist.ts, [1]);
});
test('host action appends point, skips same ts, caps at 1800, mirrors Point', () => {
  const s = mk([host('a')]);
  const m = M({ ts: 10, gpus: [{ util: 50, temp: 60, memUsed: 1, memTotal: 4 }] });
  s.dispatch({ type: 'host', host: host('a', { metrics: m }) });
  const h = s.get().hosts.a.hist;
  assert.equal(h.ts.length, 1);
  assert.equal(h.mem[0], 50);
  assert.deepEqual(h.gutil, [[50]]);
  assert.deepEqual(h.gmem, [[25]]);
  assert.equal(h.rx[0], 5);
  s.dispatch({ type: 'host', host: host('a', { metrics: m }) });
  assert.equal(s.get().hosts.a.hist.ts.length, 1);
  for (let i = 0; i < 1850; i++) s.dispatch({ type: 'host', host: host('a', { metrics: M({ ts: 100 + i }) }) });
  const c = s.get().hosts.a.hist;
  assert.equal(c.ts.length, HIST_CAP);
  assert.equal(c.ts.at(-1), 100 + 1849);
  assert.equal(c.gutil[0].length, HIST_CAP);
  s.dispatch({ type: 'host', host: host('a', { metrics: null }) });
  assert.equal(s.get().hosts.a.hist.ts.length, HIST_CAP);
});
test('event with existing id replaces', () => {
  const s = mk([]);
  s.dispatch({ type: 'event', ev: { id: 'x', ts: 1, msg: 'a' } });
  s.dispatch({ type: 'event', ev: { id: 'y', ts: 2, msg: 'b' } });
  s.dispatch({ type: 'event', ev: { id: 'x', ts: 3, msg: 'c' } });
  assert.deepEqual(s.get().events.map((e) => e.msg), ['c', 'b']);
});
test('subscribe/link/now', () => {
  const s = createStore();
  let n = 0;
  const un = s.subscribe(() => n++);
  s.dispatch({ type: 'link', state: 'live' });
  s.dispatch({ type: 'now', now: 5 });
  un();
  s.dispatch({ type: 'now', now: 6 });
  assert.equal(n, 2);
  assert.equal(s.get().link, 'live');
});
test('hostStatus and overall', () => {
  const s = mk([host('a'), host('b'), host('c', { online: false }), host('d')], {
    alerts: [{ id: 'a/1', sev: 'crit', host: 'a' }, { id: 'b/1', sev: 'warn', host: 'b' }, { id: 'd/1', sev: 'notice', host: 'd' }] }).get();
  assert.equal(hostStatus(s, 'c'), 'offline');
  assert.equal(hostStatus(s, 'a'), 'crit');
  assert.equal(hostStatus(s, 'b'), 'warn');
  assert.equal(hostStatus(s, 'd'), 'good');
  assert.deepEqual(overall(s), { status: 'crit', crit: 1, warn: 1, online: 3, total: 4 });
  const w = mk([host('a')], { alerts: [{ id: 'a/1', sev: 'warn', host: 'a' }] }).get();
  assert.equal(overall(w).status, 'warn');
  assert.equal(overall(mk([host('a')]).get()).status, 'good');
  assert.equal(overall(mk([host('a', { online: false })]).get()).status, 'crit');
});
test('hostRow tolerates null metrics', () => {
  const s = mk([host('a', { metrics: null, state: null, online: false })]).get();
  const r = hostRow(s, 'a');
  for (const k of ['cpu', 'load1', 'cores', 'memPct', 'diskPct', 'rx', 'tx', 'uptime']) assert.equal(r[k], null, k);
  assert.deepEqual(r.gpus, []);
  assert.equal(hostRow(s, 'nope').cpu, null);
  const ok = hostRow(mk([host('a')]).get(), 'a');
  assert.equal(ok.memPct, 50);
  assert.equal(ok.diskPct, 40);
  assert.equal(ok.uptime, 100000);
});
test('checks: 8 keys in order, disk 96% crit, ssh 12 warn', () => {
  const hs = [host('a', { metrics: M({ diskUsed: 96 }) }), host('b')];
  const events = Array.from({ length: 16 }, (_, i) => ({ id: 'e' + i, ts: NOW - 1000, code: i < 4 ? 'ssh.invalid_user' : 'ssh.login_failed' }))
    .concat([{ id: 'old', ts: NOW - 3 * 864e5, code: 'ssh.login_failed' }, { id: 'o', ts: NOW, code: 'net.x' }]);
  const c = checks(mk(hs, { events }).get());
  assert.deepEqual(c.map((x) => x.key), ['hosts', 'ssh', 'units', 'pm2', 'disk', 'mem', 'tailscale', 'links']);
  const by = Object.fromEntries(c.map((x) => [x.key, x]));
  assert.equal(by.disk.level, 'crit');
  assert.equal(by.ssh.level, 'warn');
  assert.equal(by.ssh.value, 12);
  assert.equal(by.hosts.level, 'good');
  assert.equal(by.links.value, '2/2');
});
test('checks ignore offline hosts; tailscale without data is muted', () => {
  const hs = [host('a', { online: false, metrics: M({ diskUsed: 99, memUsed: 99, ifaces: [] }) }), host('b', { inv: { collectors: [{ name: 'mounts', state: 'ok', msg: '', ok_at: NOW }] } })];
  const by = Object.fromEntries(checks(mk(hs).get()).map((x) => [x.key, x]));
  assert.equal(by.disk.value, 0);
  assert.equal(by.mem.value, 0);
  assert.equal(by.links.value, '1/1');
  assert.equal(by.tailscale.level, 'muted');
  assert.equal(by.tailscale.value, null);
});
test('new GPU in a later point backfills with -1', () => {
  const s = mk([host('a')]);
  s.dispatch({ type: 'host', host: host('a', { metrics: M({ ts: 10 }) }) });
  s.dispatch({ type: 'host', host: host('a', { metrics: M({ ts: 11, gpus: [{ util: 7, temp: 40, memUsed: 1, memTotal: 2 }] }) }) });
  const h = s.get().hosts.a.hist;
  assert.deepEqual(h.gutil, [[-1, 7]]);
  assert.deepEqual(h.gmem, [[-1, 50]]);
  s.dispatch({ type: 'host', host: host('a', { metrics: M({ ts: 12 }) }) });
  assert.deepEqual(s.get().hosts.a.hist.gutil, [[-1, 7, -1]]);
});
test('checks: units, pm2, tailscale, offline, mem', () => {
  const ts = { online: 3, total: 5 };
  const hs = [host('a', { state: { failedUnits: ['x.service'], pm2: [{ status: 'stopped' }, { status: 'online' }], tailscale: ts } }),
    host('b', { metrics: M({ memUsed: 98 }) }), host('c', { online: false })];
  const by = Object.fromEntries(checks(mk(hs).get()).map((x) => [x.key, x]));
  assert.equal(by.hosts.level, 'crit');
  assert.equal(by.units.level, 'warn');
  assert.equal(by.pm2.value, 1);
  assert.equal(by.tailscale.value, '3/5');
  assert.equal(by.tailscale.level, 'warn');
  assert.equal(by.mem.level, 'crit');
  assert.equal(checks(mk([host('a', { metrics: null, state: null })]).get()).length, 8);
});
test('snapshot events (hub sends oldest first) are kept newest first, cap keeps the newest', () => {
  const s = createStore();
  const evs = Array.from({ length: 600 }, (_, i) => ({ id: 'e' + i, ts: 1000 + i }));
  s.dispatch({ type: 'snapshot', snap: { hosts: [], events: evs, alerts: [] } });
  const got = s.get().events;
  assert.equal(got.length, 500);
  assert.equal(got[0].id, 'e599');
  assert.equal(got[499].id, 'e100');
  s.dispatch({ type: 'event', ev: { id: 'new', ts: 5000 } });
  assert.equal(s.get().events[0].id, 'new');
});
test('THRESH: one frozen set of percent thresholds drives the disk/mem checks', async () => {
  const { THRESH } = await import('../lib/store.js');
  assert.deepEqual(THRESH, { cpu: { warn: 85, crit: 95 }, mem: { warn: 90, crit: 97 }, disk: { warn: 85, crit: 95 } });
  assert.ok(Object.isFrozen(THRESH) && Object.isFrozen(THRESH.disk));
  const s = mk([host('a', { metrics: M({ diskUsed: THRESH.disk.warn, memUsed: THRESH.mem.crit }) })]);
  const c = Object.fromEntries(checks(s.get()).map((x) => [x.key, x]));
  assert.equal(c.disk.level, 'warn');
  assert.equal(c.disk.detail, THRESH.disk.warn + '%');
  assert.equal(c.mem.level, 'crit');
});
test('clock: a host goes offline once the hub clock (now) passes lastSeen + 15 s', () => {
  assert.equal(STALE_AFTER_MS, 15000);
  const s = mk([host('a'), host('b')]);
  assert.equal(overall(s.get()).online, 2);
  s.dispatch({ type: 'host', host: host('b', { lastSeen: NOW + 10000 }) });
  s.dispatch({ type: 'now', now: NOW + STALE_AFTER_MS - 1 });
  assert.equal(isOnline(s.get(), s.get().hosts.a), true);
  s.dispatch({ type: 'now', now: NOW + STALE_AFTER_MS });
  const st = s.get();
  assert.equal(isOnline(st, st.hosts.a), false);
  assert.equal(st.hosts.a.online, true, 'the wire flag is stale; isOnline is the truth');
  assert.equal(hostStatus(st, 'a'), 'offline');
  assert.equal(hostStatus(st, 'b'), 'good');
  assert.deepEqual([overall(st).online, overall(st).status], [1, 'crit']);
  const by = Object.fromEntries(checks(st).map((x) => [x.key, x]));
  assert.equal(by.hosts.value, '1/2');
  assert.equal(by.hosts.detail, 'a');
});
test('clock: "today" (ssh check) rolls over at midnight on the hub clock', () => {
  const late = new Date(2026, 10, 16, 23, 59, 50).getTime();
  const evs = [{ id: 's1', ts: late - 1000, code: 'ssh.login_failed', count: 3 }];
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { now: late, hosts: [], events: evs, alerts: [] } });
  let ssh = checks(s.get()).find((x) => x.key === 'ssh');
  assert.deepEqual([ssh.value, ssh.detail], [3, '2026-11-16']);
  s.dispatch({ type: 'now', now: late + 20000 });
  ssh = checks(s.get()).find((x) => x.key === 'ssh');
  assert.deepEqual([ssh.value, ssh.detail], [0, '2026-11-17']);
});
