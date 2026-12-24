import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { addrClass, reachableFrom, plainRule, sortUnits, unitCounts, listenRows, reachMatrix, ctrLevel, fwSummary, ctrName, ctrImage, ctrPorts } from '../lib/inv.js';
import { render as services } from '../pages/services.js';
import { render as security } from '../pages/security.js';
import { render as network } from '../pages/network.js';
import { render as host, mountMeters } from '../pages/host.js';
import { collectors } from '../pages/access.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');
const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();

test('addrClass', () => {
  assert.equal(addrClass('0.0.0.0'), 'any');
  assert.equal(addrClass('::'), 'any');
  assert.equal(addrClass('127.0.0.53'), 'local');
  assert.equal(addrClass('192.168.1.5/24'), 'lan');
  assert.equal(addrClass('100.101.7.1'), 'tailscale');
  assert.equal(addrClass('203.0.113.9'), 'public');
  assert.equal(addrClass('fe80::1'), 'link');
});

const ufw = (rules, active = true) => ({ kind: 'ufw', active, defaultIn: 'deny', rules });
const L = (port, addr = '0.0.0.0', proto = 'tcp') => ({ proto, port, addr, prog: 'x', pid: 1 });

test('reachableFrom', () => {
  const lan = { addrs: [{ iface: 'eth0', addr: '192.168.1.10/24' }] };
  assert.equal(reachableFrom(L(53, '127.0.0.53'), lan).key, 'reach.local');
  assert.equal(reachableFrom(L(22), { ...lan, firewall: ufw([], false) }).key, 'reach.all_fwoff');
  assert.equal(reachableFrom(L(22), lan).key, 'reach.all_nofw');
  const fw = ufw([{ to: '22/tcp', action: 'ALLOW IN', from: '192.168.1.0/24' }, { to: '80', action: 'ALLOW IN', from: 'Anywhere' }, { to: '6000:6010/tcp', action: 'ALLOW IN', from: 'Anywhere on tailscale0' }]);
  const r = reachableFrom(L(22), { ...lan, firewall: fw });
  assert.deepEqual([r.key, r.params.from], ['reach.from', '192.168.1.0/24']);
  assert.equal(reachableFrom(L(5432), { ...lan, firewall: fw }).key, 'reach.blocked');
  assert.equal(reachableFrom(L(80), { ...lan, firewall: fw }).key, 'reach.anywhere');
  assert.equal(reachableFrom(L(6005), { ...lan, firewall: fw }).params.from, 'Anywhere on tailscale0');
  const vps = { addrs: [{ iface: 'eth0', addr: '203.0.113.7/24' }] };
  assert.equal(reachableFrom(L(22), vps).level, 'crit');
  assert.equal(reachableFrom(L(80), { ...vps, firewall: fw }).key, 'reach.internet_allowed');
  assert.equal(reachableFrom(L(22), { ...lan, firewall: { kind: 'nftables', active: true, defaultIn: 'drop' } }).key, 'reach.filtered');
});

test('ctrName / ctrImage; v6 tunnel bind is not internet', () => {
  assert.equal(ctrName({ name: 'svc.1.abcdef123', group: 'svc' }), 'svc.1');
  assert.equal(ctrName({ name: 'kuma', group: 'kuma' }), 'kuma');
  assert.equal(ctrPorts(['80/tcp', '443/tcp', '8080/tcp', '9000/tcp']).text, '80/tcp, 443/tcp, 8080/tcp +1');
  assert.equal(ctrImage('postgres:16@sha256:1a6ab3'), 'postgres:16');
  assert.notEqual(reachableFrom(L(9993, '2001:db8::5'), {}).level, 'crit');
});

test('plainRule', () => {
  assert.deepEqual(plainRule({ to: '22/tcp', action: 'ALLOW IN', from: '192.168.1.0/24' }), { key: 'fw.rule.allow', params: { what: 'SSH (22/tcp)', from: '192.168.1.0/24' } });
  assert.deepEqual(plainRule({ to: 'Anywhere', action: 'DENY IN', from: '192.0.2.7' }), { key: 'fw.rule.deny', params: { what: '', from: '192.0.2.7' } });
  assert.equal(plainRule({ to: '53', action: 'ALLOW OUT', from: 'Anywhere' }).key, 'fw.rule.allow_out');
});

test('units sort failed, restarted, recent first; counts', () => {
  const us = [
    { name: 'a.service', active: 'active', sub: 'running', since: NOW - 9e8, restarts: 0 },
    { name: 'b.service', active: 'failed', sub: 'failed', since: NOW - 9e8, restarts: 0 },
    { name: 'c.service', active: 'active', sub: 'running', since: NOW - 9e8, restarts: 3 },
    { name: 'd.service', active: 'active', sub: 'running', since: NOW - 60000, restarts: 0 },
  ];
  assert.deepEqual(sortUnits(us, NOW).map((u) => u.name), ['b.service', 'c.service', 'd.service', 'a.service']);
  assert.deepEqual(unitCounts(us), { running: 3, failed: 1, total: 4 });
});

test('listenRows drops v4/v6 twins; reachMatrix orders probes', () => {
  assert.equal(listenRows([L(22, '0.0.0.0'), L(22, '::'), L(22, '127.0.0.1')]).length, 2);
  const m = reachMatrix([
    { name: 'a', inv: { reach: [{ id: 'tcp:nas:2049', target: 'nas:2049', ok: true, ms: 1 }, { id: 'internet', target: '1.1.1.1', ok: true, ms: 9 }] } },
    { name: 'b', inv: { reach: [{ id: 'gateway', target: '192.168.1.1', ok: false, ms: -1, fails: 3 }] } },
  ]);
  assert.deepEqual(m.map((r) => r.id), ['gateway', 'internet', 'tcp:nas:2049']);
  assert.ok(m[0].cells.b && !m[0].cells.a);
});

test('ctrLevel / fwSummary', () => {
  assert.equal(ctrLevel({ state: 'restarting' }), 'crit');
  assert.equal(ctrLevel({ state: 'running', health: 'unhealthy' }), 'crit');
  assert.equal(ctrLevel({ state: 'exited', exitCode: 1 }), 'warn');
  assert.equal(ctrLevel({ state: 'running', health: 'healthy' }), 'ok');
  assert.equal(fwSummary({ firewall: { kind: 'ufw', active: true, defaultIn: 'deny', rules: [1, 2], blocked24h: -1 } }).blocked, null);
});

const INV = {
  collectors: [{ name: 'docker', state: 'ok', msg: '' }, { name: 'firewall', state: 'ok', msg: '' }, { name: 'ports', state: 'ok', msg: '' }, { name: 'smart', state: 'absent', msg: 'smartctl not installed' }, { name: 'updates', state: 'error', msg: 'apt-check: timed out' }],
  units: [{ name: 'nginx.service', desc: 'web <server>', active: 'active', sub: 'running', since: NOW - 3600000, restarts: 2 }, { name: 'logrotate.service', desc: 'Rotate', active: 'failed', sub: 'failed', since: NOW - 60000, restarts: 0 }],
  timers: [{ name: 'certbot.timer', unit: 'certbot.service', next: NOW + 3600000, last: NOW - 3600000 }],
  containers: [{ id: 'abc', name: 'kuma', image: 'louislam/uptime-kuma:1', state: 'running', status: 'Up 2 hours (healthy)', health: 'healthy', exitCode: 0, restarts: 0, oomKilled: false, started: NOW - 7200000, finished: 0, cpu: 1.5, mem: 950e6, memLimit: 1e9, ports: ['0.0.0.0:3001->3001/tcp'], group: 'kuma' }],
  firewall: { kind: 'ufw', active: true, defaultIn: 'deny', defaultOut: 'allow', rules: [{ to: '22/tcp', action: 'ALLOW IN', from: '192.168.1.0/24', v6: false }], ruleCount: 0, blocked24h: 311, topBlocked: [{ port: 'tcp/445', n: 200, topSrc: '192.168.1.77' }] },
  ports: [L(22), L(3001)],
  mounts: [{ path: '/', dev: '/dev/nvme0n1p2', fs: 'ext4', total: 1000, used: 500, net: false }, { path: '/mnt/share', dev: 'nas:/share', fs: 'nfs4', total: 0, used: 0, net: true }],
  smart: [{ dev: '/dev/nvme0', model: 'X', passed: true, temp: 41, wear: 3, realloc: 0, pending: 0, mediaErrors: 0 }],
  updates: { pending: 14, security: 3, reboot: true, rebootPkgs: [] },
  reach: [{ id: 'gateway', target: '192.168.1.1', kind: 'icmp', ok: true, ms: 1.2, err: '', fails: 0 }, { id: 'internet', target: '1.1.1.1', kind: 'icmp', ok: false, ms: -1, err: 'timeout', fails: 2 }],
  pools: [], gateway: '192.168.1.1', addrs: [{ iface: 'eno1', addr: '192.168.1.10/24' }],
};
const HOST = { name: 'nas', online: true, lastSeen: NOW, inv: INV, metrics: { ts: NOW, ifaces: [{ name: 'eno1', kind: 'ethernet', up: true, rx: 1, tx: 1 }], defIface: 'eno1', diskUsed: 5, diskTotal: 10 }, state: { failedUnits: ['logrotate.service'], pm2: [], sessions: [] } };

function st(hosts) {
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts, events: [], alerts: [] } });
  return s.get();
}

test('store keeps inventory across live host updates without one', () => {
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: [HOST], events: [], alerts: [] } });
  s.dispatch({ type: 'host', host: { name: 'nas', online: true, lastSeen: NOW + 2000, metrics: HOST.metrics, state: HOST.state } });
  assert.equal(s.get().hosts.nas.inv, INV);
  s.dispatch({ type: 'host', host: { name: 'nas', online: true, lastSeen: NOW + 4000, inv: { ...INV, units: [] } } });
  assert.equal(s.get().hosts.nas.inv.units.length, 0);
});

test('services page with inventory', () => {
  const o = String(services(st([HOST]), {}));
  assert.ok(o.indexOf('logrotate.service') < o.indexOf('nginx.service'), 'failed first');
  assert.ok(o.includes('web &lt;server&gt;'));
  assert.match(o, /data-key="c-nas-abc"/);
  assert.ok(o.includes('950 MB / 1.0 GB'));
  assert.ok(o.includes('kuma is at 95%'));
  assert.ok(o.includes('certbot.timer'));
  assert.ok(o.includes('next: certbot'));
});

test('security page with inventory', () => {
  const o = String(security(st([HOST]), {}));
  assert.match(o, /data-key="fw-nas"(?:(?!<\/tr>).)*active(?:(?!<\/tr>).)*311/s);
  assert.ok(o.includes('SSH (22/tcp) allowed in from 192.168.1.0/24'));
  assert.match(o, /data-key="lp-nas-tcp-22-0.0.0.0"(?:(?!<\/tr>).)*192.168.1.0\/24 \(firewall\)/s);
  assert.match(o, /data-key="lp-nas-tcp-3001-0.0.0.0"(?:(?!<\/tr>).)*Nobody/s);
  assert.ok(o.includes('14 packages can be upgraded, 3 security · reboot required'));
});

test('firewall row: nft counter totals carry a note, no source, any port', () => {
  const fw = { kind: 'nftables', active: true, defaultIn: 'drop', rules: [], ruleCount: 7, blocked24h: 123, blockedFrom: 'counters', topBlocked: [{ port: 'any', n: 100, topSrc: '' }, { port: 'tcp/3389', n: 23, topSrc: '' }] };
  assert.equal(fwSummary({ firewall: fw }).blockedFrom, 'counters');
  const o = String(security(st([{ ...HOST, inv: { ...INV, firewall: fw } }]), {}));
  assert.match(o, /data-key="fw-nas"(?:(?!<\/tr>).)*123(?:(?!<\/tr>).)*from nft rule counters(?:(?!<\/tr>).)*any port · 100×</s);
  const unknown = String(security(st([{ ...HOST, inv: { ...INV, firewall: { ...fw, blocked24h: -1, blockedFrom: '', topBlocked: [] } } }]), {}));
  assert.ok(!unknown.includes('from nft rule counters'));
  // ufw log counts keep the source and no note.
  const ufw = String(security(st([HOST]), {}));
  assert.ok(ufw.includes('tcp/445 · 200× · mostly 192.168.1.77'));
  assert.ok(!ufw.includes('from nft rule counters'));
});

test('network page with inventory', () => {
  const o = String(network(st([HOST]), {}));
  assert.match(o, /data-key="if-nas-eno1"(?:(?!<\/tr>).)*192.168.1.10\/24/s);
  assert.match(o, /data-key="rc-gateway"(?:(?!<\/tr>).)*1.2 ms/s);
  assert.match(o, /data-key="rc-internet"(?:(?!<\/tr>).)*var\(--crit\)(?:(?!<\/tr>).)*fail/s);
  assert.match(o, /Internet<\/span><span class="v"[^>]*>Offline/);
});

test('host page mounts + SMART; access collectors', () => {
  const full = { ...HOST, metrics: { ...HOST.metrics, cpu: 5, cores: 4, load1: 0.5, load5: 0.4, load15: 0.3, memTotal: 8e9, memUsed: 2e9, swapTotal: 0, swapUsed: 0, uptime: 3600, cpuTemp: 40, netRx: 1, netTx: 1, gpus: [], tcp: {} } };
  const s = st([full]);
  const o = String(host(s, { name: 'nas' }));
  assert.ok(o.includes('/ (nvme0n1p2)'));
  assert.ok(o.includes('/mnt/share (nfs4) · not answering'));
  assert.ok(o.includes('SMART OK · 41 °C · 3% worn'));
  assert.ok(String(mountMeters({ inv: null }, 50)).includes('50%'));
  const c = collectors(s.hosts.nas);
  assert.ok(c.includes('docker') && c.includes('firewall') && !c.includes('smart'));
});
