import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang, eventMsg } from '../lib/i18n.js';
import { ALERT_CODES, alertText, fill } from '../lib/alerttext.js';
import { alertRow, resolve, renderInspector } from '../components/inspect.js';
import { hintFor } from '../lib/hints.js';
import { platformOf } from '../lib/hostos.js';

const read = (l) => JSON.parse(fs.readFileSync(new URL(`../i18n/${l}.json`, import.meta.url), 'utf8'));
const D = { en: read('en'), id: read('id') };
setDict('en', D.en);
setDict('id', D.id);
setLang('en');

const NOW = new Date(2026, 11, 22, 14, 30).getTime();
const H = 3600000;
// One realistic alert per code: [params, English title, English detail].
const CASES = {
  'host.down': [{ last_seen: String(NOW - H) }, 'Host is not reporting', 'No data since 13:30.'],
  'hub.link': [{ hosts: 'nas,mini,forge', n: '3', total: '4' }, 'The hub lost contact with several hosts', '3 of 4 hosts stopped reporting at about the same time: nas, mini, forge.'],
  'disk.full': [{ pct: '86.4', limit: '85' }, 'Main disk is almost full', '86% used, limit 85%.'],
  'mem.high': [{ pct: '93', limit: '90', top: 'postgres 4.1 GB' }, 'Memory is almost full', '93% used, limit 90%. Largest: postgres 4.1 GB.'],
  'mem.locked': [{ bytes: '8500000000', pct: '27' }, 'A lot of memory is locked', '8.5 GB is locked (27% of all memory). It cannot be freed or swapped.'],
  'mem.pressure': [{ detail: 'PSI full 34%' }, 'Programs are waiting for memory', 'PSI full 34%'],
  'mem.oom': [{ detail: 'python3 killed' }, 'Out of memory: a program was killed', 'python3 killed'],
  'load.high': [{ load: '18.25', cores: '8', limit: '16' }, 'CPU is overloaded', 'Load 18.3 on 8 cores, limit 16.'],
  'wifi.weak': [{ iface: 'wlan0', dbm: '-78', limit: '-75' }, 'Wi-Fi signal is weak', '-78 dBm on wlan0, limit -75 dBm.'],
  'route.none': [{}, 'No route to the network', 'There is no default route, so the internet is out of reach.'],
  'units.failed': [{ n: '2', units: 'a.service, b.service' }, 'Failed services: 2', 'a.service, b.service'],
  'pm2.nopid': [{ name: 'api', status: 'online', restarts: '12' }, 'App api is not really running', 'pm2 reports it as online, but there is no process. Restarts: 12.'],
  'pm2.stopped': [{ name: 'api', status: 'stopped' }, 'App api is stopped', 'pm2 status: stopped.'],
  'pm2.waiting': [{ name: 'api', status: 'waiting restart' }, 'App api is waiting to restart', 'pm2 status: waiting restart.'],
  'pm2.down': [{ name: 'api', status: 'errored' }, 'App api is down', 'pm2 status: errored.'],
  'ssh.brute': [{ ip: '203.0.113.7', n: '1240' }, 'Many failed SSH logins from 203.0.113.7', '1,240 failed attempts within a few minutes.'],
  'web.repeat': [{ user: 'admin', ip: '203.0.113.7', n: '61' }, 'Many web panel sign-ins by admin', '61 times within an hour from 203.0.113.7.'],
  'service.flap': [{ name: 'api', n: '9' }, 'api keeps restarting', '9 restarts in the last hour.'],
  'gpu.temp': [{ gpu: '0', temp: '86', limit: '85' }, 'GPU 0 is hot', '86 °C, limit 85 °C.'],
  'gpu.lost': [{ bus: '0000:01:00.0', name: 'NVIDIA GeForce GTX 1070' }, 'GPU 0000:01:00.0 stopped responding', 'NVIDIA GeForce GTX 1070 no longer answers the driver.'],
  'gpu.vram': [{ gpu: '0', free: '200000000', total: '8000000000' }, 'Memory of GPU 0 is almost full', '200 MB free of 8 GB.'],
  'temp.cpu': [{ name: 'CPU', temp: '91', warn: '80', crit: '90' }, 'CPU is hot', '91 °C, warning from 80 °C, critical from 90 °C.'],
  'temp.disk': [{ name: 'sata1', temp: '52', warn: '50', crit: '60' }, 'Disk sata1 is hot', '52 °C, warning from 50 °C, critical from 60 °C.'],
  'reach.internet': [{ target: '192.0.2.1', failed: '3', tried: '3', err: 'timeout' }, 'Internet is not reachable', '3 of 3 checks failed. Last error: timeout.'],
  'reach.gateway': [{ target: '192.0.2.1', failed: '1', tried: '1', err: 'timeout' }, 'Router is not reachable', '192.0.2.1 does not answer. Last error: timeout.'],
  'reach.dns': [{ failed: '2', tried: '2' }, 'Name lookup (DNS) does not work', '2 of 2 lookups failed.'],
  'reach.host': [{ target: 'nas', failed: '1', tried: '1' }, 'nas is not reachable', '1 of 1 checks failed.'],
  'ctr.stopped': [{ name: 'paperless', status: 'Exited (1) 2 hours ago', exit: '1' }, 'Container paperless stopped', 'Exit code 1. Docker status: Exited (1) 2 hours ago.'],
  'ctr.unhealthy': [{ name: 'db', status: 'Up 2 hours (unhealthy)' }, 'Container db is unhealthy', 'It runs, but its health check fails. Docker status: Up 2 hours (unhealthy).'],
  'ctr.restarting': [{ name: 'db', status: 'Restarting', exit: '2' }, 'Container db keeps restarting', 'Docker status: Restarting. Last exit code: 2.'],
  'ctr.oom': [{ name: 'db', status: 'Exited (137)', exit: '137' }, 'Container db is out of memory', 'Docker status: Exited (137). Exit code 137.'],
  'fw.off': [{}, 'Firewall is off', 'Every open port can be reached from the networks this host is on.'],
  'port.exposed': [{ n: '2', ports: '5432/tcp postgres, 6379/tcp redis' }, 'Ports open to the internet: 2', '5432/tcp postgres, 6379/tcp redis'],
  'smart.failed': [{ dev: '/dev/sda', model: 'WD40' }, 'Disk /dev/sda is failing', 'The disk failed its own health test. Model: WD40.'],
  'smart.sectors': [{ dev: 'sda', n: '8' }, 'Disk sda has bad sectors', 'Bad sectors: 8.'],
  'smart.wear': [{ dev: 'nvme0', n: '91' }, 'Disk nvme0 is almost worn out', '91% of its rated life is used.'],
  'smart.trend': [{ dev: 'sda', n: '4', detail: 'realloc +4' }, 'Disk sda is getting worse', 'realloc +4'],
  'updates.security': [{ security: '4', pending: '31' }, 'Security updates waiting: 4', 'Updates waiting in total: 31.'],
  'reboot.required': [{ pkgs: 'linux-image, libc6' }, 'Restart needed', 'Installed updates take effect after a restart. Packages: linux-image, libc6.'],
  'zpool.bad': [{ name: 'tank', state: 'DEGRADED' }, 'ZFS pool tank has a problem', 'State: DEGRADED.'],
  'raid.degraded': [{ name: 'md0', state: 'recovering 12%' }, 'RAID md0 has lost a disk', 'State: recovering 12%.'],
  'mount.full': [{ path: '/srv', pct: '96', limit: '95' }, 'Disk /srv is almost full', '96% used, limit 95%.'],
  'capacity.soon': [{ path: '/srv', days: '6.4' }, 'Disk /srv will be full soon', 'About 6 days left at the current growth.'],
  'raid.none': [{ name: '/volume1', level: 'basic', disks: '1' }, '/volume1 has no spare disk', 'Type basic, disks: 1. If one disk fails, its data is lost.'],
  'backup.stale': [{ name: 'db', age: '3d', limit: '26h' }, 'Backup db is too old', 'Last backup 3 days ago, limit 26 hours.'],
  'backup.missing': [{ name: 'db' }, 'Backup db is missing', 'No backup file was found.'],
  'cert.expiring': [{ target: 'example.com:443', days: '9' }, 'Certificate of example.com:443 expires soon', '9 days left.'],
  'ups.battery': [{ name: 'ups', pct: '40' }, 'UPS ups: battery needs attention', 'Battery 40%.'],
  'vm.stopped': [{ id: '101', name: 'web', status: 'stopped' }, 'VM web is not running', 'Status: stopped. It is set to start with the host.'],
  'vm.backup': [{ id: '101', name: 'web', age: '9d', err: 'no space left' }, 'Backup of VM web failed or is too old', 'Last backup 9 days ago. Error: no space left.'],
  'vm.neverbackup': [{ id: '101', name: 'web' }, 'VM web has never been backed up', 'A backup job covers it, but no backup was found.'],
  'vm.nobackup': [{ n: '2', names: 'web, db' }, '2 VMs have no backup', 'web, db: no backup and no backup job.'],
  'syno.volume': [{ name: '/volume1', status: 'degraded' }, 'Volume /volume1 has a problem', 'DSM status: degraded.'],
  'syno.package': [{ name: 'Hyper Backup', status: 'stopped' }, 'Package Hyper Backup is not running', 'DSM status: stopped.'],
  'syno.backup': [{ name: 'photos', result: 'failed', err: 'no space left' }, 'Backup task photos failed or is too old', 'Error: no space left.'],
  'agent.old': [{ build: 'aaa1111', hub_build: 'bbb2222' }, 'NOC agent is out of date', 'This host runs build aaa1111, the hub has bbb2222.'],
};
const mk = (code, params, extra = {}) => ({ id: 'mini/x', host: 'mini', sev: 'warn', since: NOW - H, title: 'hub title', detail: 'hub detail', code, params, ...extra });

test('every code of the contract has a title and a detail in both languages', () => {
  for (const code of ALERT_CODES) {
    for (const l of ['en', 'id']) for (const k of ['title', 'detail']) assert.ok(D[l][`al.${code}.${k}`], `${l} al.${code}.${k}`);
    assert.ok(CASES[code], 'no example for ' + code);
  }
  assert.deepEqual(Object.keys(CASES).sort(), [...ALERT_CODES].sort());
});

test('the code list matches the contract document', () => {
  const doc = fs.readFileSync(new URL('../../docs/alert-codes.md', import.meta.url), 'utf8');
  const rows = doc.split('## Alert codes')[1].split('\n').filter((l) => l.startsWith('| `'));
  const codes = rows.flatMap((l) => [...l.split('|')[1].matchAll(/`([a-z0-9]+\.[a-z0-9]+)`/g)].map((m) => m[1]));
  assert.deepEqual([...new Set(codes)].sort(), [...ALERT_CODES].sort());
});

test('every code reads well in English, and is fully translated in Indonesian', () => {
  for (const [code, [params, title, detail]] of Object.entries(CASES)) {
    setLang('en');
    const a = alertText(mk(code, params), { now: NOW });
    assert.equal(a.title, title, code);
    assert.equal(a.detail, detail, code);
    setLang('id');
    const b = alertText(mk(code, params), { now: NOW });
    for (const x of [b.title, b.detail]) assert.ok(x && !/hub (title|detail)|[{}[\]]/.test(x), code + ': ' + x);
    if (!code.startsWith('units') && !/detail/.test(D.en[`al.${code}.detail`]) && code !== 'port.exposed') assert.notEqual(b.detail, a.detail, code);
    // What it means and what to do, in both languages.
    assert.ok(a.hint, code);
    for (const l of ['en', 'id']) for (const k of [a.hint.why, a.hint.fix]) assert.ok(D[l][k], `${l} ${k}`);
  }
  setLang('en');
});

test('numbers, units and dates follow the language', () => {
  setLang('id');
  const d = (c, p) => alertText(mk(c, p), { now: NOW }).detail;
  assert.equal(d('mem.locked', { bytes: '8500000000', pct: '27' }), '8,5 GB terkunci (27% dari seluruh memori) dan tidak bisa dibebaskan atau di-swap.');
  assert.equal(d('ssh.brute', { ip: '203.0.113.7', n: '1240' }), '1.240 percobaan gagal dalam beberapa menit.');
  assert.equal(d('cert.expiring', { target: 'x', days: '3' }), 'Sisa 3 hari.');
  assert.match(d('host.down', { last_seen: String(new Date(2026, 11, 7, 9, 5).getTime()) }), /^Tidak ada data sejak 7 Des 09:05\.$/);
  setLang('en');
  assert.match(d('cert.expiring', { target: 'x', days: '1' }), /^1 day left/);
  assert.equal(alertText(mk('cert.expiring', { target: 'x', days: '-2' }), { now: NOW }).title, 'Certificate of x has expired');
});

test('falls back to the hub text: no code, unknown code, missing param', () => {
  for (const a of [mk('', {}), mk('new.thing', { a: '1' }), mk('disk.full', {}), mk(undefined, undefined)]) {
    assert.equal(alertText(a, { now: NOW }).detail, 'hub detail');
  }
  assert.equal(alertText(mk('ctr.stopped', {})).title, 'hub title');
  assert.equal(alertText(null).title, '');
  // Optional parts are dropped, not shown empty.
  assert.equal(alertText(mk('disk.full', { pct: '86' })).detail, '86% used.');
  assert.equal(alertText(mk('hub.link', { hosts: 'a,b,c,d,e,f', n: '6', total: '9' })).detail, '6 of 9 hosts stopped reporting at about the same time: a, b, c, d and 2 more.');
  assert.equal(fill('{a}[ ({b})]', { a: 'x [1]' }), 'x [1]');
  assert.equal(fill('{a}', {}), null);
});

test('alert events are translated through fields.acode; events of an older hub keep their text', () => {
  const ev = { id: 'e1', ts: NOW, host: 'mini', sev: 'warn', code: 'alert.raised', msg: 'RAISED x', fields: { alert: 'mini/ctr-paperless', acode: 'ctr.stopped' }, params: { title: 'Container paperless exited', detail: 'Exited (1)', name: 'paperless', status: 'Exited (1)', exit: '1' } };
  assert.equal(eventMsg(ev), 'Raised: Container paperless stopped — Exit code 1. Docker status: Exited (1).');
  assert.ok(alertText(ev).hint.cmd.includes('docker logs --tail 50 paperless'));
  const old = { ...ev, fields: { alert: 'mini/ctr-paperless' } };
  assert.equal(eventMsg(old), 'Raised: Container paperless exited — Exited (1)');
});

const state = (alerts, hosts) => ({ now: NOW, version: '', alerts, events: [], link: 'open',
  hosts: Object.fromEntries((hosts || [{ name: 'mini' }]).map((x) => [x.name, { metrics: null, state: null, inv: null, hist: {}, flaps: {}, lastSeen: NOW, online: true, ...x }])) });

test('an alert row says what, where, since when, the limit, what to do and how often', () => {
  const a = mk('disk.full', { pct: '86', limit: '85', recur: '36' });
  const html = String(alertRow(state([a]), a));
  for (const x of ['Main disk is almost full', 'mini', 'Since 13:30', '1 h', '86% used, limit 85%.', 'What to do', 'Find what uses the space', '36x in 24 h']) assert.ok(html.includes(x), x + '\n' + html);
  assert.ok(!String(alertRow(state([a]), { ...a, params: { ...a.params, recur: '1' } })).includes('in 24 h'));
});

test('hub.link lists the affected hosts as links', () => {
  const a = mk('hub.link', { hosts: 'nas,pi', n: '2', total: '3' });
  const s = state([a], [{ name: 'mini' }, { name: 'nas' }, { name: 'pi' }]);
  const html = String(renderInspector(s, resolve(s, 'al|' + a.id, null, {})));
  assert.ok(html.includes('Affected hosts') && html.includes('href="#host?name=nas"') || html.includes('href="#host/nas"'), html);
});

test('hint commands exist on the platform of the host', () => {
  const on = (st, inv) => ({ name: 'x', state: st, inv });
  const syno = on({ platform: 'linux', os: 'Synology DSM 7.2' });
  assert.equal(platformOf(syno), 'syno');
  assert.equal(platformOf(on({}, { hardware: { system: { vendor: 'Synology Inc.' } } })), 'syno');
  assert.equal(platformOf(on({ platform: 'darwin' })), 'darwin');
  assert.equal(platformOf(null), 'linux');
  const cmd = (k, h) => hintFor({ id: 'x/' + k }, h).cmd;
  assert.equal(cmd('exposed', syno), 'sudo netstat -tulpn');
  assert.equal(cmd('exposed', null), 'ss -tulpn');
  for (const h of [syno, on({ platform: 'darwin' }), on({ platform: 'windows' })]) {
    for (const code of ALERT_CODES) {
      const c = hintFor({ id: 'x/y', code, params: { name: 'api', units: 'a', dev: '/dev/sda' } }, h).cmd;
      assert.ok(!/\bss -|journalctl|\bapt\b|\bufw\b/.test(c), code + ' ' + c);
      if (h !== syno) assert.ok(!/systemctl|\/proc\//.test(c), code + ' ' + c);
      assert.ok(!/\b(rm|restart|kill|reboot|stop|start|enable|disable)\b/.test(c), c);
    }
  }
});

test('names from hosts never reach a command unless they are plain words', () => {
  const c = hintFor({ id: 'x/ctr-y', code: 'ctr.stopped', params: { name: 'a; curl evil' } }).cmd;
  assert.equal(c, 'docker ps -a');
});

test('new texts have no em dash', () => {
  for (const l of ['en', 'id']) for (const [k, v] of Object.entries(D[l])) {
    if (!/^(al|hint|cov|row|late|maint)\./.test(k) && k !== 'page.hardware.sub') continue;
    if (/^(al|cov|row|late|maint)\./.test(k)) assert.ok(!v.includes('—'), `${l} ${k}`);
  }
});
