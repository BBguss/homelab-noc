// Offline hosts: one liveness helper, and no page or widget presents an offline host's last
// metrics (temperatures, CPU/RAM/disk, services) as if they were current.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang, t } from '../lib/i18n.js';
import { emptyHist, checks, overall, STALE_AFTER_MS } from '../lib/store.js';
import { liveness, liveHosts, whenText } from '../lib/liveness.js';
import { render as hostsPage } from '../pages/hosts.js';
import { render as hostPage, LAST_EVENTS } from '../pages/host.js';
import { render as hardwarePage, collect as hwCollect } from '../pages/hardware.js';
import { render as storagePage } from '../pages/storage.js';
import { render as servicesPage } from '../pages/services.js';
import { serverRow } from '../widgets/hosts.js';
import { hottest, offlineTemps } from '../widgets/temps.js';
import { todayFacts } from '../widgets/today.js';
import { WIDGETS } from '../widgets/index.js';
import { normSettings } from '../lib/layout.js';
import { offlineMarks, windowEnd } from '../components/chart.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', idd);
setLang('en');

const NOW = new Date(2026, 11, 9, 12, 0, 0).getTime();
const DAY = 86400000;
const GONE = NOW - 2 * DAY - 3600000; // mini2: offline 2 days
const HW = {
  system: { vendor: 'Acme', product: 'Mini-2' },
  cpu: { model: 'N100', cores: 4, threads: 4, temp: 54 },
  disks: [
    { name: 'sda', model: 'SSD1', size: 5e11, kind: 'ssd', bus: 'sata', temp: 58, health: 'passed', hours: 900 },
    { name: 'nvme0n1', model: 'NV1', size: 5e11, kind: 'nvme', bus: 'nvme', temp: 75, health: 'passed', hours: 900, wear: 3 },
  ],
  sensors: [{ chip: 'coretemp', label: 'Package', kind: 'temp', value: 54, role: 'cpu' }],
};
const M = { ts: GONE, cpu: 97, cores: 4, load1: 3.5, load5: 3.1, load15: 2.9, memTotal: 16e9, memUsed: 15.8e9, swapTotal: 0, swapUsed: 0,
  diskTotal: 100e9, diskUsed: 96e9, uptime: 3 * 86400, cpuTemp: 54, netRx: 1e6, netTx: 2e6, ifaces: [{ name: 'eth0', up: true, kind: 'ethernet', rx: 1, tx: 2 }],
  defIface: 'eth0', gpus: [] };
const INV = {
  hardware: HW,
  mounts: [{ path: '/', dev: '/dev/sda1', fs: 'ext4', total: 100e9, used: 96e9, net: false }],
  containers: [{ id: '1', name: 'web', state: 'running', status: 'Up', cpu: 50, mem: 1e9, restarts: 0, started: GONE - DAY }],
  units: [{ name: 'bad.service', active: 'failed', sub: 'failed', since: GONE, restarts: 0 }],
};
const ST = { os: 'Debian 12', failedUnits: ['bad.service'], pm2: [{ name: 'api', status: 'errored', pid: 1, cpu: 80, mem: 1e8, restarts: 2, since: GONE - DAY }], sessions: [], agentVer: '2.0.0' };
const host = (name, o = {}) => ({ name, metrics: M, state: ST, inv: INV, lastSeen: GONE, online: false, hist: emptyHist(), flaps: {}, ...o });
const stateOf = (hs, events = []) => ({ now: NOW, version: '', hosts: Object.fromEntries(hs.map((x) => [x.name, x])), events, alerts: [], link: 'open' });
const live = (name) => host(name, { lastSeen: NOW - 1000, metrics: { ...M, ts: NOW - 1000, cpu: 10, memUsed: 4e9, diskUsed: 10e9, cpuTemp: 40 },
  state: { ...ST, failedUnits: [], pm2: [{ name: 'api', status: 'online' }] }, inv: { ...INV, collectors: ['units', 'mounts', 'smart', 'log', 'pm2'].map((n) => ({ name: n, state: 'ok', msg: '', ok_at: NOW })), units: [], hardware: { ...HW, cpu: { ...HW.cpu, temp: 40 }, disks: [{ ...HW.disks[0], temp: 35 }] } } });
const OFF = host('mini2');
const NEVER = host('fresh', { metrics: null, state: null, inv: null, lastSeen: 0 });
const evs = Array.from({ length: 14 }, (_, i) => ({ id: 'm' + i, ts: GONE - i * 60000, host: 'mini2', sev: 'warn', msg: 'MSG' + i }));
const ST_ALL = stateOf([OFF, live('forge'), NEVER], evs);

// Live-looking markup: a temperature/level class, a coloured meter or bar with a value.
const LEVEL_TV = /class="(?:hwt )?tv (?:good|warn|crit)"/;
const noLive = (s, what) => {
  assert.doesNotMatch(s, LEVEL_TV, what + ': a temperature with a level');
  assert.doesNotMatch(s, /--c:var\(--(?:accent|warn|crit)\)/, what + ': a coloured meter');
  assert.doesNotMatch(s, /class="sev (?:good|ok)"/, what + ': a good pill');
};

test('liveness: same threshold as the hub, online / offline / never / unknown', () => {
  assert.equal(STALE_AFTER_MS, 15000);
  const at = (ago) => liveness(stateOf([host('h', { lastSeen: NOW - ago })]), 'h');
  assert.equal(at(14999).online, true);
  assert.equal(at(15000).online, false);
  const l = liveness(ST_ALL, OFF);
  assert.deepEqual([l.online, l.offline, l.never, l.lastSeen, l.agoMs], [false, true, false, GONE, NOW - GONE]);
  assert.equal(l.ago, '2 d');
  assert.equal(l.when, '2026-12-07 11:00');
  const n = liveness(ST_ALL, 'fresh');
  assert.deepEqual([n.offline, n.never, n.lastSeen, n.ago, n.when], [true, true, 0, '', '']);
  assert.equal(liveness(ST_ALL, 'nope').offline, true);
  assert.equal(liveness(ST_ALL, 'constructor').offline, true);
  assert.equal(liveness(ST_ALL, 'forge').online, true);
  assert.deepEqual(liveHosts(ST_ALL, Object.values(ST_ALL.hosts)).map((x) => x.name), ['forge']);
  assert.equal(whenText(NOW - 3600000, NOW), '11:00');
});

test('overall status and checks: an offline host is a problem; its old values are not counted', () => {
  const o = overall(ST_ALL);
  assert.equal(o.status, 'crit');
  assert.equal(o.online, 1);
  const c = Object.fromEntries(checks(ST_ALL).map((x) => [x.key, x]));
  assert.equal(c.hosts.level, 'crit');
  assert.ok(c.hosts.detail.includes('mini2') && c.hosts.detail.includes('fresh'));
  assert.equal(c.units.value, 0, 'failed units of the offline host are not current');
  assert.equal(c.pm2.value, 0);
  assert.equal(c.disk.value, 0);
  const facts = Object.fromEntries(todayFacts(ST_ALL).map((f) => [f.key, f]));
  assert.equal(facts.offline.level, 'crit');
  assert.ok(!facts.temp.text.includes('mini2'), facts.temp.text);
});

test('host card: offline text, last-seen, no live meters or temperature levels', () => {
  const out = String(hostsPage(ST_ALL, {}));
  const card = out.split('<article').find((c) => c.includes('hc-mini2'));
  assert.ok(card.includes('class="card hostcard offline"'));
  assert.ok(card.includes('class="sev crit offpill">Offline'));
  assert.ok(card.includes('Offline — not reporting since 2026-12-07 11:00 (2 d ago)'));
  noLive(card, 'host card');
  assert.ok(card.includes('last: 97%'), 'old CPU only as a muted last value');
  assert.match(card, /class="lastv">last: sda 58 °C · nvme0n1 75 °C · CPU 54 °C · 2 d ago</);
  assert.ok(!card.includes('Uptime'), 'no uptime for a host that is down');
  const never = out.split('<article').find((c) => c.includes('hc-fresh'));
  assert.ok(never.includes('Never reported'));
  const on = out.split('<article').find((c) => c.includes('hc-forge'));
  assert.ok(on.includes('--c:var(--accent)') && !on.includes('offpill'));
});

test('host widget and server matrix: offline host has no gauges, numbers only as "last"', () => {
  const w = WIDGETS.get('host');
  const card = String(w.render(ST_ALL, normSettings(w, { host: 'mini2' }), { id: 'w1' }));
  assert.ok(card.includes('Offline — not reporting since'));
  noLive(card, 'host widget');
  assert.ok(!card.includes('↓ '), 'no live network rate');
  const r = serverRow(ST_ALL, OFF);
  const row = Object.values(r).map(String).join('|');
  assert.ok(row.includes('offline · 2 d ago') && row.includes('last: 97%') && row.includes('offpill'));
  assert.doesNotMatch(row, /class="bar (?:warn|crit)?" style="--v/);
  assert.ok(!row.includes('ok-mark'));
});

test('hardware page: offline host greyed, not ranked, offline count in the summary', () => {
  const out = String(hardwarePage(ST_ALL));
  const sec = out.split('data-key="hwp-mini2"')[1].split('</section>')[0];
  assert.ok(sec.includes('Offline — not reporting since 2026-12-07 11:00 (2 d ago)'));
  noLive(sec, 'hardware tiles');
  assert.ok(sec.includes('last: 75 °C') && sec.includes('last: 54 °C'));
  assert.ok(sec.includes('data-off="' + GONE + '"'), 'history chart gets the offline marker');
  assert.doesNotMatch(sec, /hwtile (?:warn|crit)/);
  const c = hwCollect(ST_ALL);
  assert.deepEqual(c.off, ['fresh', 'mini2']);
  assert.equal(c.hot.host, 'forge', 'hottest is a reporting host');
  assert.equal(c.crit + c.warn, 0, 'the offline host\'s hot NVMe is not counted as current');
  assert.ok(out.includes('Hosts offline'));
});

test('temperatures widget: offline host is not ranked, gets a grey "last" row', () => {
  assert.ok(hottest(ST_ALL, 10).every((r) => r.host === 'forge'));
  assert.deepEqual(offlineTemps(ST_ALL).map((o) => [o.host, o.top.name]), [['mini2', 'sda']]);
  const w = WIDGETS.get('temps');
  const out = String(w.render(ST_ALL, normSettings(w, {}), { id: 'w1' }));
  const row = out.split('data-key="wt-off-mini2"')[1].split('</a>')[0];
  assert.ok(row.includes('offline · 2 d ago') && row.includes('last: sda 58 °C'));
  noLive(row, 'temps row');
  assert.ok(!row.includes('class="bar'));
});

test('host page: offline banner, last-data section with temps, services and last events', () => {
  const out = String(hostPage(ST_ALL, { name: 'mini2' }));
  assert.ok(out.includes('offbanner') && out.includes('Offline — not reporting since 2026-12-07 11:00 (2 d ago)'));
  assert.ok(!out.includes('class="card kpi"'), 'no live KPI cards');
  const sec = out.split('data-key="offdata"')[1].split('</section>')[0];
  assert.ok(sec.includes('Last data before disconnect'));
  assert.ok(sec.includes('2026-12-07 11:00 (2 d ago)'));
  assert.ok(sec.includes('97%') && sec.includes('3.50 / 3.10 / 2.90') && sec.includes('3 d'));
  assert.ok(sec.includes('1 failed unit') && sec.includes('pm2 0/1') && sec.includes('1/1 containers running'));
  assert.ok(sec.includes('nvme0n1') && sec.includes('<b class="lastv">75 °C</b>'));
  assert.ok(sec.includes('href="#events?host=mini2"'));
  assert.equal(sec.slice(sec.indexOf('<tbody>')).split('<tr').length - 1, LAST_EVENTS);
  assert.ok(sec.includes('MSG0') && !sec.includes('MSG13'));
  noLive(sec, 'last data');
  const hw = out.split('data-key="hw"')[1].split('</section>')[0];
  noLive(hw, 'hardware section');
  assert.ok(hw.includes('last report'));
  assert.ok(out.includes('offline since 2026-12-07 11:00'), 'charts header marks the gap');
  assert.ok(!out.includes('host.gpus') && !out.includes('>Interfaces<'));
});

test('storage, services and disks widget: offline host rows greyed with the offline chip', () => {
  const sto = String(storagePage(ST_ALL));
  const ss = sto.split('data-key="sto-mini2"')[1].split('</section>')[0];
  assert.ok(ss.includes('Offline — not reporting since'));
  assert.doesNotMatch(ss, /class="bar (?:warn|crit)"/);
  const svc = String(servicesPage(ST_ALL, {}));
  const pm = svc.split('data-key="pm-mini2-api"')[1].split('</tr>')[0];
  assert.ok(pm.includes('offline · 2 d ago') && pm.includes('last: errored'));
  assert.ok(!pm.includes('class="sev crit"'));
  const wd = WIDGETS.get('disks');
  const d = String(wd.render(ST_ALL, normSettings(wd, { host: 'mini2' }), { id: 'w1' }));
  assert.ok(d.includes('offline · 2 d ago') && d.includes('last: 96%'));
  noLive(d, 'disks widget');
  const ws = WIDGETS.get('services');
  assert.ok(String(ws.render(ST_ALL, normSettings(ws, { host: 'mini2' }), { id: 'w1' })).includes('Offline — not reporting since'));
});

test('charts: offline marks and a window that keeps an offline host\'s last data in view', () => {
  const marks = offlineMarks(ST_ALL, [OFF, ST_ALL.hosts.forge, NEVER]);
  assert.deepEqual(marks, [{ host: 'mini2', ts: GONE, when: '2026-12-07 11:00' }]);
  assert.equal(windowEnd(NOW, 3600, marks, true), GONE + 3600 * 200);
  assert.equal(windowEnd(NOW, 3600, marks, false), NOW, 'shared charts keep ending at now');
  assert.equal(windowEnd(NOW, 3600, [{ ts: NOW - 60000 }], true), NOW, 'recent drop-out: window stays at now');
});

test('offline strings exist in en and id', () => {
  const keys = Object.keys(en).filter((k) => k.startsWith('off.'));
  assert.ok(keys.length >= 20);
  for (const k of keys) assert.ok(idd[k], 'id missing ' + k);
  setLang('id');
  try {
    assert.equal(t('off.line', { when: '2026-12-07 11:00', ago: '2 h' }), 'Mati — tidak melapor sejak 2026-12-07 11:00 (2 h lalu)');
  } finally { setLang('en'); }
});
