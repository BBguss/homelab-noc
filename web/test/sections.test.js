import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore, checks, sshFailCount } from '../lib/store.js';
import { render as services } from '../pages/services.js';
import { render as security } from '../pages/security.js';
import { render as network } from '../pages/network.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const YEST = NOW - 86400000 * 2;
const ev = (id, ip, extra = {}) => ({ id, ts: NOW - 1000 * Number(id.slice(1)), last: NOW - 1000 * Number(id.slice(1)), count: 1, host: 'forge', cat: 'SSH', sev: 'warn', msg: 'x', code: 'ssh.login_failed', fields: { user: 'root', ip }, ...extra });
const EVS = [
  ev('e1', '1.2.3.4'), ev('e2', '1.2.3.4'), ev('e3', '9.9.9.9'),
  ev('e4', '5.5.5.5', { ts: YEST, last: YEST }),
  { id: 's1', ts: NOW - 500, last: NOW - 500, count: 1, host: 'forge', cat: 'AUTH', sev: 'info', msg: 'sudo sam → root: ls <b>', code: 'sudo.command', fields: { user: 'sam' }, params: { target: 'root', cmd: 'ls <b>' } },
];
const HOSTS = [
  { name: 'forge', online: true, lastSeen: NOW, metrics: { ts: NOW, ifaces: [{ name: 'eno1', kind: 'ethernet', up: true, rx: 1500, tx: 500 }, { name: 'wlan0', kind: 'wifi', up: false, rx: 0, tx: 0 }], defIface: 'eno1', wifi: { iface: 'wlan0', quality: 70, signal: -58 }, tcp: { ESTAB: 12, LISTEN: 4 }, sshConns: ['10.0.0.5'], remotes: [{ addr: '8.8.8.8:443', n: 7 }] },
    state: { failedUnits: ['bad<x>.service'], pm2: [{ name: 'api', status: 'errored', pid: 0, mem: 1e6, cpu: 1, restarts: 3, since: NOW - 3600000 }, { name: 'web', status: 'online', pid: 12, mem: 2e6, cpu: 0, restarts: 0, since: NOW - 7200000 }], sessions: [{ user: 'sam', tty: 'pts/0', from: '10.0.0.5', since: '2026-11-16 09:00' }], tailscale: { self: 'forge', ip: '100.1.1.1', online: 1, total: 2, peers: [{ name: 'peer-one', ip: '100.1.1.2', os: 'linux', online: true, direct: true, relay: '' }, { name: 'peer-two', ip: '100.1.1.3', os: 'ios', online: false, direct: false, relay: 'sin' }] } } },
];
const store = createStore();
store.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: HOSTS, events: EVS, alerts: [{ id: 'forge/sshfail-1.2.3.4', host: 'forge', sev: 'warn', title: 'Brute force SSH dari 1.2.3.4', detail: '5 gagal', since: NOW - 9000 }, { id: 'forge/disk', host: 'forge', sev: 'warn', title: 'Disk', detail: 'd', since: NOW }] } });
const st = store.get();

test('services: pm2 errored pill, failed unit (old agent, no inventory) escaped', () => {
  const o = String(services(st, {}));
  assert.match(o, /class="sev crit"[^>]*>errored</);
  assert.match(o, /class="sev ok"[^>]*>online</);
  assert.match(o, /data-key="u-forge-bad&lt;x&gt;.service"(?:(?!<\/tr>).)*class="sev crit">FAILED/s);
  assert.ok(!o.includes('bad<x>'));
  assert.ok(!/data-key="c-/.test(o), 'no docker section without inventory');
});

test('security: failed logins grouped by ip, today only', () => {
  const o = String(security(st, {}));
  const rows = [...o.matchAll(/<tr[^>]*data-key="fail-([^"]+)"[^>]*>(.*?)<\/tr>/g)];
  assert.equal(rows.length, 2);
  assert.equal(rows[0][1], '1.2.3.4');
  assert.match(rows[0][2], /<td class="n"[^>]*>2<\/td>/);
  assert.match(rows[1][2], /<td class="n"[^>]*>1<\/td>/);
  assert.ok(!o.includes('5.5.5.5'));
  assert.ok(o.includes('pts/0'));
  assert.ok(o.includes('Brute force SSH dari 1.2.3.4'));
  assert.ok(!o.includes('ls <b>'));
  assert.ok(o.includes('ls &lt;b&gt;'));
});

test('network: default iface marked, tailscale peer shown', () => {
  const o = String(network(st, {}));
  assert.match(o, /data-key="if-forge-eno1"[^>]*>(?:(?!<\/tr>).)*class="chip">default</s);
  assert.ok(!/data-key="if-forge-wlan0"[^>]*>(?:(?!<\/tr>).)*class="chip">default</s.test(o));
  assert.ok(o.includes('peer-one') && o.includes('100.1.1.2'));
  assert.ok(o.includes('8.8.8.8:443'));
});

test('pages without inventory: no firewall/ports sections, empty store renders', () => {
  const o = String(security(st, {}));
  assert.ok(!/Listening ports|Rules on/.test(o));
  const empty = createStore().get();
  for (const f of [services, security, network]) assert.doesNotThrow(() => String(f(empty, {})));
});

function snapWith(hosts, events, alerts = []) {
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts, events, alerts } });
  return s.get();
}

test('security: count>1 summed, params.ip fallback, tile === sum of rows', () => {
  const evs = [
    ev('e1', '1.2.3.4', { count: 4 }), ev('e2', '1.2.3.4'),
    { ...ev('e3', 'x'), fields: {}, params: { ip: '7.7.7.7' }, count: 2 },
    { ...ev('e4', '2.2.2.2'), code: 'ssh.invalid_user' }, { ...ev('e5', '2.2.2.2'), code: 'ssh.max_auth' },
  ];
  const s2 = snapWith(HOSTS, evs);
  const o = String(security(s2, {}));
  const rows = [...o.matchAll(/data-key="fail-([^"]+)"[^>]*>(?:(?!<\/tr>).)*<td class="n"[^>]*>(\d+)<\/td>/gs)];
  assert.deepEqual(rows.map((r) => [r[1], Number(r[2])]), [['1.2.3.4', 5], ['7.7.7.7', 2]]);
  const tile = checks(s2).find((c) => c.key === 'ssh').value;
  assert.equal(tile, rows.reduce((n, r) => n + Number(r[2]), 0));
  assert.equal(tile, sshFailCount(evs, '2026-11-16'));
});

test('services: pm2 keys carry host', () => {
  const hs = [HOSTS[0], { name: 'b', online: true, lastSeen: NOW, metrics: { ts: NOW }, state: { failedUnits: [], pm2: [{ name: 'api', status: 'online', pid: 1, mem: 0, cpu: 0, restarts: 0, since: 0 }], sessions: [] } }];
  const o = String(services(snapWith(hs, []), {}));
  assert.ok(o.includes('data-key="pm-forge-api"') && o.includes('data-key="pm-b-api"'));
});

test('offline host sections are marked stale; null tailscale on some hosts', () => {
  const off = { ...HOSTS[0], name: 'old', online: false, lastSeen: NOW - 3600000, state: { ...HOSTS[0].state, tailscale: null } };
  const s2 = snapWith([off, { ...HOSTS[0], name: 'live' }], []);
  for (const f of [services, security, network]) assert.match(String(f(s2, {})), /<b class="offchip"[^>]*>offline · 1 h ago<\/b>/);
  const o = String(network(s2, {}));
  assert.ok(o.includes('peer-one') && o.includes('data-key="tp-peer-one"'));
});
