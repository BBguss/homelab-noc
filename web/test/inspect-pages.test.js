import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import * as services from '../pages/services.js';
import * as security from '../pages/security.js';
import * as network from '../pages/network.js';
import { resolve, renderInspector, setSel } from '../components/inspect.js';
import { areaOf, urgency } from '../lib/urgency.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const EVS = [
  { id: 'e1', ts: NOW - 1000, last: NOW - 1000, count: 4, host: 'forge', cat: 'SSH', sev: 'warn', msg: 'x', code: 'ssh.login_failed', fields: { user: 'root', ip: '1.2.3.4' } },
  { id: 'e2', ts: NOW - 2000, last: NOW - 2000, count: 1, host: 'forge', cat: 'SYS', sev: 'warn', msg: 'api crashed', fields: {} },
];
const HOSTS = [{
  name: 'forge', online: true, lastSeen: NOW,
  metrics: { ts: NOW, ifaces: [{ name: 'eno1', kind: 'ethernet', up: true, rx: 1, tx: 1 }, { name: 'wlan0', kind: 'wifi', up: false, rx: 0, tx: 0 }], defIface: 'eno1', remotes: [{ addr: '8.8.8.8:443', n: 7 }] },
  inv: {
    units: [{ name: 'bad<x>.service', active: 'failed', sub: 'failed', since: NOW - 60000, restarts: 2, desc: 'Bad' }, { name: 'ok.service', active: 'active', sub: 'running', since: NOW - 60000, restarts: 0, desc: 'Ok' }],
    containers: [{ id: 'abc', name: 'web', image: 'nginx:1', state: 'exited', status: 'Exited (1)', restarts: 5, ports: [] }],
    reach: [{ id: 'internet', kind: 'tcp', target: '1.1.1.1:443', ok: false, fails: 3, err: 'timeout' }],
    ports: [{ proto: 'tcp', port: 22, addr: '0.0.0.0', prog: 'sshd' }],
    firewall: { kind: 'ufw', active: false, defaultIn: '', rules: [] },
  },
  state: { pm2: [{ name: 'api', status: 'errored', pid: 0, mem: 1e6, cpu: 1, restarts: 3, since: NOW - 3600000 }], sessions: [{ user: 'sam', tty: 'pts/0', from: '10.0.0.5', since: '09:00' }],
    tailscale: { self: 'forge', ip: '100.1.1.1', online: 1, total: 1, peers: [{ name: 'peer-one', ip: '100.1.1.2', os: 'linux', online: true, direct: true }] } },
}];
const ALERTS = [
  { id: 'forge/units', host: 'forge', sev: 'crit', title: 'Unit failed', detail: 'bad', since: NOW - 5000 },
  { id: 'forge/sshfail-1.2.3.4', host: 'forge', sev: 'warn', title: 'SSH brute', detail: '', since: NOW - 9000 },
  { id: 'forge/reach-internet', host: 'forge', sev: 'warn', title: 'No internet', detail: '', since: NOW - 9000 },
];
const store = createStore();
store.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: HOSTS, events: EVS, alerts: ALERTS } });
const st = store.get();
const insp = (mod, sel) => String(renderInspector(st, resolve(st, sel, mod, {})));

test('urgency: alerts land in their nav area', () => {
  assert.deepEqual(ALERTS.map(areaOf), ['services', 'security', 'network']);
  const u = urgency(st);
  assert.equal(u.crit, 1);
  assert.equal(u.warn, 2);
  assert.equal(u.areas.services.sev, 'crit');
});

test('services: rows are selectable, failed ones tinted, area alerts on top', () => {
  setSel('u|forge|bad<x>.service');
  const o = String(services.render(st, {}));
  assert.match(o, /<tr class="selable u-crit sel" data-sel="u\|forge\|bad&lt;x&gt;.service"/);
  assert.match(o, /class="selable u-crit" data-sel="pm\|forge\|api"/);
  assert.match(o, /data-sel="c\|forge\|abc"/);
  assert.ok(o.indexOf('area-alerts') < o.indexOf('data-sel="u|'), 'alerts card first');
  assert.ok(!o.includes('SSH brute'), 'only services alerts');
  setSel('');
});

test('services inspector: unit, container, pm2 details with commands', () => {
  const u = insp(services, 'u|forge|bad<x>.service');
  assert.ok(u.includes('lvl-crit') && u.includes('sudo systemctl restart bad&lt;x&gt;.service'));
  assert.ok(!u.includes('bad<x>'));
  assert.ok(insp(services, 'c|forge|abc').includes('docker logs --tail 100 web'));
  const p = insp(services, 'pm|forge|api');
  assert.ok(p.includes('pm2 restart api') && p.includes('api crashed'), 'related event mentions the app');
  assert.ok(insp(services, 'u|forge|gone.service').includes('no longer'));
});

test('security inspector: failed-login ip, firewall, port, session', () => {
  const ip = insp(security, 'ip|1.2.3.4');
  assert.ok(ip.includes('whois 1.2.3.4') && ip.includes('root'));
  assert.ok(insp(security, 'fw|forge').includes('lvl-warn'));
  assert.ok(insp(security, 'lp|forge|tcp|22|0.0.0.0').includes('22/tcp'));
  assert.ok(insp(security, 'ss|forge|0').includes('sam@forge'));
  const o = String(security.render(st, {}));
  assert.match(o, /data-sel="ip\|1.2.3.4"/);
  assert.ok(o.includes('SSH brute') && !o.includes('Unit failed'));
});

test('network inspector: interface, reachability, peer, remote', () => {
  assert.ok(insp(network, 'if|forge|wlan0').includes('lvl-warn'));
  const rc = insp(network, 'rc|internet');
  assert.ok(rc.includes('lvl-crit') && rc.includes('timeout'));
  assert.ok(insp(network, 'tp|peer-one').includes('tailscale ping 100.1.1.2'));
  assert.ok(insp(network, 'rm|forge|8.8.8.8:443').includes('whois 8.8.8.8'));
  const o = String(network.render(st, {}));
  assert.match(o, /class="selable u-crit" data-sel="rc\|internet"/);
  assert.match(o, /class="selable u-warn" data-sel="if\|forge\|wlan0"/);
});
