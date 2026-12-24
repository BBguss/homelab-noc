import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { reduce, emptyHist } from '../lib/store.js';
import { align } from '../lib/chart-data.js';
import { alertKey, hintFor } from '../lib/hints.js';
import {
  TEMP, tempLevel, diskLimits, serialTail, diskHealth, sortDisks, ageText, cpuTemp, hottestDisk, hostTemps, sensorLevel,
} from '../lib/hw.js';
import { diskTable, hardwareSection, tempChips } from '../components/hw.js';
import { chartWanted } from '../components/chart.js';
import { render as hostPage } from '../pages/host.js';
import { render as hostsPage } from '../pages/hosts.js';
import { WIDGETS } from '../widgets/index.js';
import { normSettings } from '../lib/layout.js';
import { hottest } from '../widgets/temps.js';
import { render as hardwarePage, collect as hwCollect } from '../pages/hardware.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', idd);
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
// A 4-bay NAS: two striped HDDs, one single HDD, one NVMe (serials are fake).
const NAS = {
  system: { vendor: 'Acme', product: 'NAS-4', board: 'B1', bios: '1.0', chassis: '' },
  cpu: { model: 'Embedded 4C', sockets: 1, cores: 2, threads: 4, mhz: 2600, maxMhz: 0, temp: 72 },
  mem: { total: 12 * 2 ** 30, slots: 2, dimms: [{ slot: 'A', size: 4 * 2 ** 30, kind: 'DDR4', speed: 2400 }, { slot: 'B', size: 8 * 2 ** 30, kind: 'DDR4', speed: 2400 }] },
  gpus: [],
  nics: [{ name: 'eth0', driver: 'r8168', speed: 1000, duplex: 'full', up: true }],
  disks: [
    { name: 'sata10', model: 'BIG10T', serial: 'SERIALAAAA1234', size: 1e13, kind: 'hdd', bus: 'sata', rpm: 7200, temp: 45, health: 'passed', hours: 12397, realloc: 0, pending: 0, uncorrect: 0, arrays: ['md2'], mounts: ['/volume1'] },
    { name: 'sata2', model: 'BIG10T', serial: 'SERIALBBBB5678', size: 1e13, kind: 'hdd', bus: 'sata', rpm: 7200, temp: 55, health: 'passed', hours: 12396, realloc: 3, pending: 1, arrays: ['md2'], mounts: ['/volume1'] },
    { name: 'sata3', model: 'OLD3T', serial: 'X', size: 3e12, kind: 'hdd', bus: 'sata', rpm: 7200, health: '', standby: true, arrays: ['md3'], mounts: ['/volume2'] },
    { name: 'nvme0n1', model: 'FAST512', serial: 'NV00009999', size: 512e9, kind: 'nvme', bus: 'nvme', temp: 65, health: 'passed', hours: 9917, wear: 3, spare: 100, critWarning: 0, arrays: ['md4'], mounts: ['/volume3'] },
  ],
  arrays: [{ name: 'md2', kind: 'md', level: 'raid0', state: 'active', status: '[UU]', disks: ['sata10', 'sata2'] }],
  sensors: [
    { chip: 'k10temp', label: 'Tctl', kind: 'temp', value: 72, role: 'cpu' },
    { chip: 'nct6775', label: 'fan1', kind: 'fan', value: 1200, role: 'board' },
    { chip: 'nct6775', label: 'SYSTIN', kind: 'temp', value: 41, max: 80, crit: 90, role: 'board' },
    { chip: 'nvme', label: 'Composite', kind: 'temp', value: 65, role: 'disk:nvme0n1' },
  ],
  notes: ['dmidecode: needs root (memory slots)'],
};
const M = { ts: NOW, cpu: 10, cores: 4, load1: 0.5, load5: 0.4, load15: 0.3, memTotal: 100, memUsed: 50, diskTotal: 100, diskUsed: 50,
  uptime: 100, netRx: 1, netTx: 1, ifaces: [], gpus: [{ index: 0, name: 'G', temp: 70, util: 1 }], cpuTemp: 60, diskTemp: 55 };
const host = (name, hw, metrics = M) => ({ name, metrics, state: null, inv: hw ? { hardware: hw } : null, lastSeen: NOW, online: true, hist: emptyHist() });
const stateOf = (...hs) => ({ now: NOW, version: '', hosts: Object.fromEntries(hs.map((x) => [x.name, x])), events: [], alerts: [], link: 'open' });
const clean = (s) => { assert.ok(!/undefined|NaN|\[object/.test(s), s.slice(0, 400)); return s; };

test('temperature levels mirror the agent alert limits', () => {
  assert.deepEqual([TEMP.disk.warn, TEMP.disk.crit, TEMP.nvme.warn, TEMP.nvme.crit, TEMP.cpu.warn, TEMP.cpu.crit], [50, 60, 70, 80, 85, 95]);
  assert.equal(tempLevel(49.9, TEMP.disk), 'good');
  assert.equal(tempLevel(50, TEMP.disk), 'warn');
  assert.equal(tempLevel(60, TEMP.disk), 'crit');
  assert.equal(tempLevel(65, diskLimits({ kind: 'nvme' })), 'good');
  assert.equal(tempLevel(65, diskLimits({ kind: 'hdd' })), 'crit');
  assert.equal(tempLevel(85, TEMP.cpu), 'warn');
  assert.equal(tempLevel(0, TEMP.cpu), '');
  assert.equal(tempLevel(undefined, TEMP.cpu), '');
});

test('serials: only the last 4 characters', () => {
  assert.equal(serialTail('SERIALAAAA1234'), '…1234');
  assert.equal(serialTail(''), '');
  const out = String(diskTable(NAS));
  assert.ok(out.includes('…1234') && !out.includes('SERIALAAAA'));
});

test('disk health, natural bay order, age', () => {
  assert.equal(diskHealth(NAS.disks[0]).level, 'good');
  assert.equal(diskHealth(NAS.disks[1]).level, 'warn');
  assert.equal(diskHealth(NAS.disks[2]).key, 'hw.health.standby');
  assert.equal(diskHealth({ health: 'failed' }).level, 'crit');
  assert.equal(diskHealth({ health: 'passed', critWarning: 4 }).level, 'crit');
  assert.equal(diskHealth({ health: 'passed', wear: 95 }).level, 'warn');
  assert.equal(diskHealth({}).key, 'hw.health.unknown');
  assert.deepEqual(sortDisks(NAS.disks).map((d) => d.name), ['nvme0n1', 'sata2', 'sata3', 'sata10']);
  assert.equal(ageText(12397), '1.4 y');
  assert.equal(ageText(100), '4 d');
  assert.equal(ageText(7), '7 h');
});

test('hottest disk and host temps rank by distance to each limit', () => {
  const x = host('nas', NAS);
  assert.equal(cpuTemp(x), 72); // inventory wins over the 2 s metric
  assert.equal(cpuTemp(host('y', null)), 60);
  assert.equal(cpuTemp(host('z', null, { ...M, cpuTemp: 0 })), null);
  // HDD 55 °C (5 over 50) is hotter than NVMe 65 °C (5 under 70).
  assert.equal(hottestDisk(x).disk.name, 'sata2');
  const ts = hostTemps(x);
  assert.equal(ts[0].name, 'sata2');
  assert.deepEqual(ts.map((r) => r.kind).sort(), ['cpu', 'disk', 'disk', 'disk', 'gpu']);
  assert.equal(sensorLevel(NAS.sensors[2]), 'good');
  assert.equal(sensorLevel({ kind: 'temp', value: 85, max: 80, crit: 90 }), 'warn');
  assert.equal(sensorLevel({ kind: 'temp', value: 75, role: 'disk:nvme0n1', chip: 'nvme' }), 'warn');
  assert.equal(sensorLevel(NAS.sensors[1]), '');
});

test('host page hardware section: summary, every disk, arrays and mounts, sensors, notes', () => {
  const out = clean(String(hardwareSection(host('nas', NAS))));
  for (const s of ['Acme NAS-4', 'Embedded 4C', '2 cores / 4 threads', '2 of 2 slots used', 'DDR4 2400 MT/s', 'r8168', 'Physical disks (4)',
    'sata10', 'nvme0n1', 'md2 raid0', '/volume1', '/volume3', '3 reallocated', 'asleep', 'k10temp', '1200 rpm', 'dmidecode']) assert.ok(out.includes(s), s);
  assert.ok(/class="tv warn"[^>]*>55 °C/.test(out), 'HDD 55 °C is warning-coloured');
  assert.ok(/class="tv good"[^>]*>65 °C/.test(out), 'NVMe 65 °C is fine');
  assert.equal(hardwareSection(host('old', null)), '');
  const page = clean(String(hostPage(stateOf(host('nas', NAS)), { name: 'nas' })));
  assert.ok(page.includes('Hardware') && page.includes('hottest disk sata2'));
  // Older agent: SMART chips still shown, no hardware section.
  const old = host('old', null);
  old.inv = { smart: [{ dev: '/dev/sda', passed: true, temp: 40, wear: -1, realloc: 0, pending: 0, mediaErrors: 0 }] };
  const op = String(hostPage(stateOf(old), { name: 'old' }));
  assert.ok(op.includes('SMART OK') && !op.includes('Physical disks'));
});

test('hosts page cards carry temperature chips', () => {
  const out = clean(String(hostsPage(stateOf(host('nas', NAS), host('bare', null, null)))));
  assert.ok(out.includes('hwtemps') && /sata2 <b class="tv warn"/.test(out));
  assert.equal(tempChips(host('bare', null, null)), '');
});

test('widgets: disks & temperatures and hottest temperatures', () => {
  const st = stateOf(host('nas', NAS), host('pc', null));
  const wd = WIDGETS.get('hwdisks');
  const all = clean(String(wd.render(st, normSettings(wd, {}), { id: 'w1' })));
  assert.ok(all.includes('nvme0n1') && all.includes('sata10') && all.includes('Healthy'));
  const none = clean(String(wd.render(st, normSettings(wd, { hosts: ['pc'] }), { id: 'w1' })));
  assert.ok(none.includes(en['widget.hwdisks.none']));
  const gone = String(wd.render(st, normSettings(wd, { hosts: ['ghost'] }), { id: 'w1' }));
  assert.ok(gone.includes('ghost'));
  const top = hottest(st, 3);
  assert.equal(top[0].name, 'sata2');
  assert.equal(top.length, 3);
  const wt = WIDGETS.get('temps');
  const out = clean(String(wt.render(st, normSettings(wt, { rows: 5 }), { id: 'w2' })));
  assert.ok(out.includes('#host/nas') && out.includes('55 °C'));
  assert.ok(String(wt.render(stateOf(), normSettings(wt, {}), { id: 'w2' })).includes(en['widget.temps.none']));
});

test('every new string exists in en and id', () => {
  const keys = Object.keys(en).filter((k) => k.startsWith('hw.') || k.startsWith('widget.hwdisks') || k.startsWith('widget.temps') || k.includes('temp'));
  assert.ok(keys.length > 50);
  for (const k of keys) assert.ok(idd[k], 'id missing ' + k);
});

test('temperature history: points, old hubs without the columns, chart series', () => {
  let s = reduce(stateOf(), { type: 'snapshot', snap: { now: NOW, hosts: [{ name: 'a', hist: { ts: [NOW - 4000, NOW - 2000], cpu: [1, 2], mem: [1, 1], load1: [0, 0], rx: [0, 0], tx: [0, 0], gutil: [], gtemp: [], gmem: [] } }] } });
  assert.deepEqual(s.hosts.a.hist.ctemp, []);
  s = reduce(s, { type: 'host', host: { name: 'a', metrics: M, online: true } });
  assert.deepEqual(s.hosts.a.hist.ctemp, [0, 0, 60]);
  assert.deepEqual(s.hosts.a.hist.dtemp, [0, 0, 55]);
  const r = align([s.hosts.a, { name: 'b', hist: { ...emptyHist(), ts: [NOW], ctemp: [0], dtemp: [0] } }], 'temp', { rangeS: 300, nowMs: NOW });
  assert.deepEqual(r.series.map((x) => x.host + '/' + x.key), ['a/ctemp', 'a/dtemp']);
  assert.deepEqual(r.series[0].values, [null, null, 60]);
  assert.equal(chartWanted('temp', false, false), false);
  assert.equal(chartWanted('temp', false, true), true);
  assert.equal(chartWanted('gpu', true), true);
});

test('temperature alerts get a hint', () => {
  assert.equal(alertKey({ id: 'nas/temp-sata2' }), 'temp');
  assert.equal(alertKey({ id: 'nas/temp-cpu' }), 'temp');
  const hnt = hintFor({ id: 'nas/temp-cpu' });
  assert.ok(hnt && en[hnt.why] && idd[hnt.fix]);
});

test('hardware page: every disk of every host with gauges, counts and an empty state', () => {
  const st = stateOf(host('nas', NAS), host('bare', null, null));
  const out = clean(String(hardwarePage(st)));
  for (const d of NAS.disks) assert.ok(out.includes('>' + d.name + '<'), d.name);
  assert.match(out, /hwtile warn/); // sata2 at 55 °C (HDD warn 50)
  assert.match(out, /55 °C/);
  assert.match(out, /tegen|data|hardware/i);
  const c = hwCollect(st);
  assert.equal(c.diskN, 4);
  assert.equal(c.crit, 0);
  assert.ok(c.warn >= 1);
  assert.equal(c.hot.host, 'nas');
  setLang('id');
  clean(String(hardwarePage(st)));
  setLang('en');
});
