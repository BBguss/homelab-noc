import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { checks, linkOf, isOnline, overall } from '../lib/store.js';
import { ROWS, rowState } from '../lib/summary.js';
import { todayFacts } from '../widgets/today.js';
import { liveness } from '../lib/liveness.js';
import { hostPill, maintText } from '../components/offline.js';
import { render as hostPage } from '../pages/host.js';
import { WIDGETS } from '../widgets/index.js';
import { render as security } from '../pages/security.js';
import { render as network } from '../pages/network.js';
import { render as access } from '../pages/access.js';
import { render as services } from '../pages/services.js';

const read = (l) => JSON.parse(fs.readFileSync(new URL(`../i18n/${l}.json`, import.meta.url), 'utf8'));
setDict('en', read('en')); setDict('id', read('id')); setLang('en');
const NOW = Date.UTC(2026, 11, 22, 12);
const ALL = ['units', 'docker', 'firewall', 'ports', 'mounts', 'hardware', 'smart', 'updates', 'reach', 'pm2', 'tailscale', 'log'];
const inv = (bad = {}) => ({
  collectors: ALL.map((name) => (bad[name] ? { name, state: 'error', reason: bad[name], msg: 'x' } : { name, state: 'ok', msg: '', ok_at: NOW })),
  units: [{ name: 'a.service', active: 'active', sub: 'running' }], containers: [{ name: 'web', state: 'running' }],
  firewall: { kind: 'ufw', active: true, rules: [] }, ports: [{ proto: 'tcp', addr: '127.0.0.1', port: 80, prog: 'x' }],
  hardware: { disks: [{ name: 'sda', kind: 'hdd', temp: 40, health: 'passed' }] }, updates: { pending: 0, security: 0, reboot: false },
  reach: [{ id: 'internet', ok: true, ms: 5, target: '192.0.2.1' }, { id: 'dns', ok: true, ms: 5, target: 'x' }, { id: 'gateway', ok: true, ms: 1, target: '192.0.2.254' }],
});
const M = { ts: 1, cpu: 5, cores: 4, load1: 0.1, load5: 0.1, load15: 0.1, memUsed: 1, memTotal: 4, diskUsed: 1, diskTotal: 4, defIface: 'eth0', ifaces: [{ name: 'eth0', up: true }] };
const host = (name, x = {}) => ({ name, metrics: M, state: { failedUnits: [], pm2: [{ name: 'api', status: 'online' }], sessions: [], tailscale: { online: 2, total: 2, peers: [] } }, inv: inv(), lastSeen: NOW, online: true, hist: {}, flaps: {}, link: 'live', maintenance: null, ...x });
const stateOf = (hs, alerts = []) => ({ now: NOW, version: '', hosts: Object.fromEntries(hs.map((x) => [x.name, x])), events: [], alerts, link: 'open' });
const al = (key, code, sev = 'warn', params = {}) => ({ id: 'mini/' + key, host: 'mini', sev, title: 'T ' + key, detail: '', since: NOW - 60000, code, params });
const strip = (s) => String(s).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
const today = (s) => Object.fromEntries(todayFacts(s).map((r) => [r.key, r]));
const check = (s) => Object.fromEntries(checks(s).map((r) => [r.key, r]));

test('everything read and quiet: every row is green', () => {
  const s = stateOf([host('mini')]);
  for (const r of todayFacts(s)) assert.equal(r.level, 'good', r.key + ' ' + r.text);
  for (const r of checks(s)) assert.equal(r.level, 'good', r.key + ' ' + r.note);
});

// One alert per row that the row's own data does not show.
const TOUCH = { temp: al('temp-cpu', 'temp.cpu', 'crit', { temp: '91' }), smart: al('smart-sda', 'smart.failed', 'crit', { dev: 'sda' }), services: al('units', 'units.failed', 'crit', { n: '1', units: 'x' }),
  containers: al('ctr-web', 'ctr.stopped', 'warn', { name: 'web', status: 'Exited (1)', exit: '1' }), updates: al('reboot', 'reboot.required') };
for (const [row, a] of Object.entries(TOUCH)) {
  test('overview "today" row is not green while an alert touches it: ' + row, () => {
    const r = today(stateOf([host('mini')], [a]))[row];
    assert.equal(r.level, a.sev);
    assert.ok(!/healthy|Nothing pending|All /i.test(r.text), r.text);
  });
}
const CHECK = { units: al('units', 'units.failed'), pm2: al('pm2-api', 'pm2.nopid', 'crit', { name: 'api' }), disk: al('mount-srv', 'mount.full', 'warn', { path: '/srv', pct: '96' }),
  mem: al('oom', 'mem.oom', 'crit', { detail: 'x' }), links: al('route', 'route.none', 'crit'), ssh: al('sshfail-1', 'ssh.brute', 'warn', { ip: '203.0.113.7', n: '3' }), hosts: al('outage', 'hub.link', 'crit', { hosts: 'mini', n: '1', total: '2' }) };
for (const [row, a] of Object.entries(CHECK)) {
  test('health check is not green while an alert touches it: ' + row, () => {
    const r = check(stateOf([host('mini')], [a]))[row];
    assert.equal(r.level, a.sev);
    assert.ok(r.note);
    assert.notEqual(String(r.value), '0');
  });
}
test('every row that has a source goes grey when the source fails', () => {
  for (const [name, r] of Object.entries(ROWS)) for (const src of r.src) {
    const s = stateOf([host('mini', { inv: inv({ [src]: 'timeout' }) })]);
    const x = rowState(s, name);
    assert.deepEqual([x.level, x.note], ['muted', 'no data from mini'], name + ' ' + src);
  }
  assert.equal(today(stateOf([host('mini', { inv: inv({ docker: 'denied' }) })])).containers.level, 'muted');
});
test('an acked alert no longer touches a row; no data at all is never green', () => {
  assert.equal(today(stateOf([host('mini')], [{ ...TOUCH.containers, ack: { mode: 'ack' } }])).containers.level, 'good');
  assert.deepEqual(rowState(stateOf([host('mini')]), 'updates', { has: false }), { level: 'muted', note: 'no data', alerts: 0, blind: false, touched: false });
});
test('containers: one stopped with an error is not "all healthy", in the widget either', () => {
  const x = host('mini'); x.inv.containers.push({ name: 'paperless', state: 'exited', exitCode: 1 });
  assert.equal(today(stateOf([x])).containers.text, '1 stopped with an error');
  const s = stateOf([host('mini')], [TOUCH.containers]);
  for (const html of [WIDGETS.get('services').render(s, { host: '' }, { id: 'w' }), services(s)]) assert.ok(!strip(html).includes(read('en')['services.k.all_ok']) && strip(html).includes('Container web stopped'));
  assert.ok(strip(WIDGETS.get('containers').render(s, { host: '', only: 'problems', rows: 10 }, { id: 'w' })).includes('Container web stopped'));
});
test('security and network figures follow alerts and coverage', () => {
  const en = read('en');
  const sec = (s) => strip(security(s));
  assert.ok(sec(stateOf([host('mini')])).includes('1 / 1 ' + en['security.k.fw_all']));
  const off = sec(stateOf([host('mini')], [al('fw', 'fw.off')]));
  assert.ok(off.includes('Firewall is off') && !off.includes('1 / 1 ' + en['security.k.fw_all']));
  assert.ok(sec(stateOf([host('mini', { inv: inv({ ports: 'denied' }) })])).includes('no data from mini'));
  assert.ok(strip(network(stateOf([host('mini')], [al('reach-internet', 'reach.internet', 'crit', { failed: '3', tried: '3' })]))).includes('Internet is not reachable'));
  const reach = strip(WIDGETS.get('reach').render(stateOf([host('mini')], [al('reach-internet', 'reach.internet', 'crit', { failed: '3', tried: '3' })]), { host: '' }, { id: 'w' }));
  assert.ok(reach.includes('Internet is not reachable'), reach);
});

test('link: live, late (grey, still online), down; an older hub knows only online/offline', () => {
  const at = (age, link) => ({ s: stateOf([host('mini', { lastSeen: NOW - age, link })]) });
  const l = (age, link) => { const { s } = at(age, link); return linkOf(s, s.hosts.mini); };
  assert.deepEqual([l(1000, 'live'), l(22000, 'live'), l(5000, 'late'), l(74999, 'late'), l(75000, 'late'), l(1000, 'down')], ['live', 'late', 'late', 'late', 'down', 'down']);
  assert.deepEqual([l(14999, ''), l(15000, '')], ['live', 'down']);
  const { s } = at(22000, 'late');
  assert.ok(isOnline(s, s.hosts.mini));
  const p = String(hostPill(liveness(s, 'mini'), 'good', NOW));
  assert.ok(p.includes('last data 22 s ago') && p.includes('sev muted') && !p.includes('crit'), p);
  assert.equal(overall(s).status, 'good');
});
test('maintenance: own label, and a host down on purpose does not turn the overview red', () => {
  const m = { host: 'mini', since: NOW - 1000, until: NOW + 3600000, by: 'x', reason: 'new disk' };
  const s = stateOf([host('mini', { link: 'down', lastSeen: NOW - 300000, maintenance: m }), host('nas')]);
  assert.equal(overall(s).status, 'good');
  assert.equal(check(s).hosts.level, 'info');
  const p = strip(hostPill(liveness(s, 'mini'), 'offline', NOW));
  assert.ok(p.includes('Maintenance') && /offline/i.test(p), p);
  assert.match(maintText(m, NOW), /^Maintenance until \d\d:00: new disk$/);
  assert.match(maintText({ ...m, reason: '' }, NOW), /^Maintenance until \d\d:00$/);
  assert.ok(strip(hostPage(s, { name: 'mini' })).includes('new disk'));
  assert.equal(liveness({ ...s, now: NOW + 7200000 }, 'mini').maint, null);
});

test('an older agent without collector statuses: disk health, disk space and SSH are unknown, not green', () => {
  const old = () => { const v = inv(); v.collectors = []; delete v.hardware; return host('mini', { inv: v }); };
  const s = stateOf([old()]);
  for (const k of ['disk', 'ssh']) {
    const r = check(s)[k];
    assert.deepEqual([r.level, r.value, r.note], ['muted', null, 'unknown on mini (older agent)'], k);
  }
  assert.equal(rowState(s, 'smart').level, 'muted');
  // Data without a status does not make it green either.
  const data = stateOf([host('mini', { inv: { ...inv(), collectors: [], mounts: [{ path: '/', total: 4, used: 1 }], smart: [{ dev: 'sda' }] } })]);
  assert.deepEqual([today(data).smart.level, check(data).disk.level], ['muted', 'muted']);
  assert.match(today(data).smart.text, /unknown on mini/);
  // Updated host by host: one old host is named, the reading of the others stays.
  const two = check(stateOf([host('nas'), old()])).ssh;
  assert.deepEqual([two.level, two.value, two.note], ['muted', 0, 'unknown on mini (older agent)']);
  const page = strip(security(s));
  assert.ok(/Failed logins today – unknown on mini/.test(page) || /Failed logins today \S+ unknown on mini/.test(page), page.slice(0, 400));
});
test('Indonesian texts use one word per thing', () => {
  const id = read('id'); const en = read('en');
  for (const [k, v] of Object.entries(id)) {
    assert.ok(!/kejadian|\bevents?\b|kontainer|\bdashboard\b|\bpassword\b/i.test(v), k + ': ' + v);
    // "peringatan" is the severity only.
    if (/peringatan/i.test(v)) assert.ok(/warn/i.test(en[k]), k + ': ' + v);
  }
});
test('agents table: every value carries its column name for the phone cards', () => {
  const html = String(access(stateOf([host('mini')])));
  assert.ok(html.includes('class="cards"') && html.includes('data-label="' + read('en')['access.col.collectors'] + '"'));
});
