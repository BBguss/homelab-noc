import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { forecastView, volumes, arrayView, arrays, sparkPoints } from '../lib/storage.js';
import { render, collect } from '../pages/storage.js';
import { emptyHist } from '../lib/store.js';

const load = (c) => JSON.parse(fs.readFileSync(new URL(`../i18n/${c}.json`, import.meta.url), 'utf8'));
setDict('en', load('en'));
setDict('id', load('id'));
setLang('en');

const NOW = Date.now();
const disks = [
  { name: 'sata1', health: 'passed' }, { name: 'sata2', health: 'failed' }, { name: 'nvme0n1', kind: 'nvme', health: 'passed' },
];
const NAS = {
  system: { vendor: 'Acme' },
  disks,
  arrays: [
    { name: 'md2', kind: 'md', level: 'raid0', state: 'active', status: '[UU]', disks: ['sata1', 'sata2'], size: 2e12 },
    { name: 'md3', kind: 'md', level: 'raid1', state: 'active', status: '[1/1] [U]'.replace('[1/1] ', ''), disks: ['sata1'] },
    { name: 'md4', kind: 'md', level: 'raid1', state: 'active', status: '[U_]', disks: ['nvme0n1', 'sata2 (F)'], sync: 'recovery', syncPct: 42.5, syncEtaMin: 61 },
    { name: 'tank', kind: 'zfs', state: 'DEGRADED', disks: ['sata1'], lastScrub: 'scrub repaired 0B' },
  ],
};
const host = (name, hw, mounts) => ({ name, metrics: { }, state: null, inv: { hardware: hw, mounts }, lastSeen: NOW, online: true, hist: emptyHist() });

test('forecastView labels and levels', () => {
  assert.equal(forecastView(null).key, 'sto.fc.unknown');
  assert.equal(forecastView({ kind: 'unknown' }).level, 'muted');
  assert.equal(forecastView({ kind: 'stable' }).level, 'good');
  assert.equal(forecastView({ kind: 'shrinking', bytesPerDay: 5 }).key, 'sto.fc.shrinking');
  assert.deepEqual(forecastView({ kind: 'growing', bytesPerDay: 1, daysToFull: 12.4 }), { key: 'sto.fc.days', params: { n: 12 }, level: 'warn' });
  assert.equal(forecastView({ kind: 'growing', bytesPerDay: 1, daysToFull: 2 }).level, 'crit');
  assert.equal(forecastView({ kind: 'growing', bytesPerDay: 1, daysToFull: 0.3 }).key, 'sto.fc.today');
  assert.equal(forecastView({ kind: 'growing', bytesPerDay: 1, daysToFull: 90 }).level, 'good');
  assert.equal(forecastView({ kind: 'growing', bytesPerDay: 1, daysToFull: 4000 }).key, 'sto.fc.years');
});

test('volumes join the capacity report and sort by use', () => {
  const x = host('nas', null, [
    { path: '/a', fs: 'ext4', total: 100, used: 10 }, { path: '/b', fs: 'ext4', total: 100, used: 95 }, { path: '/z', total: 0, used: 0 },
  ]);
  const v = volumes(x, { nas: { '/a': { forecast: { kind: 'stable' }, series: [[0, 1, 2]] } } });
  assert.deepEqual(v.map((r) => r.path), ['/b', '/a']);
  assert.equal(v[1].forecast.kind, 'stable');
  assert.equal(v[0].forecast.kind, 'unknown');
  assert.match(sparkPoints([[0, 0, 10], [10, 5, 10], [20, 10, 10]]), /^0\.0,28\.0 60\.0,14\.0 120\.0,0\.0$/);
  assert.equal(sparkPoints([]), '');
});

test('arrayView: redundancy, degraded, rebuilding, zfs', () => {
  const [md2, md3, md4, tank] = NAS.arrays.map((a) => arrayView(a, disks));
  assert.equal(md2.redundancy, 'none');
  assert.equal(md2.state, 'ok');
  assert.equal(md3.redundancy, 'none', 'raid1 with one member');
  assert.equal(md4.redundancy, 'ok');
  assert.equal(md4.state, 'degraded');
  assert.equal(md4.members[1].failed, true);
  assert.equal(md4.syncPct, 42.5);
  assert.equal(tank.state, 'degraded');
  assert.equal(tank.redundancy, 'ok');
  assert.equal(md2.members[1].health.level, 'crit', 'member health from its disk');
  const rb = arrayView({ name: 'm', kind: 'md', level: 'raid1', state: 'active', status: '[UU]', disks: ['sata1', 'nvme0n1'], sync: 'resync', syncPct: 3 }, disks);
  assert.equal(rb.state, 'rebuilding');
  assert.equal(arrayView({ name: 'm', kind: 'md', level: 'raid5', state: 'inactive' }, []).state, 'failed');
  // problems first
  assert.deepEqual(arrays(host('nas', NAS, [])).map((a) => a.name), ['md4', 'tank', 'md2', 'md3']);
});

test('storage page renders volumes, forecast and arrays; empty states', () => {
  const x = host('nas', NAS, [{ path: '/volume1', fs: 'ext4', dev: 'md2', total: 1e12, used: 9e11 }]);
  const st = { now: NOW, hosts: { nas: x }, link: 'live', events: [], alerts: [] };
  const c = collect(st);
  assert.equal(c.bad, 2);
  assert.equal(c.noRed, 2);
  const out = String(render(st)).replace(/\s+/g, ' ');
  assert.match(out, /\/volume1/);
  assert.match(out, /unknown \(collecting history\)/);
  assert.match(out, /No redundancy/);
  assert.match(out, /Rebuild 42\.5%/);
  assert.match(out, /Last scan: scrub repaired 0B/);
  const bare = { now: NOW, hosts: { a: host('a', null, []) }, link: 'live', events: [], alerts: [] };
  assert.match(String(render(bare)), /No host reports volumes/);
  assert.match(String(render({ ...bare, hosts: {} })), /No hosts have reported/);
});
