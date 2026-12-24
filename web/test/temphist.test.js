import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import {
  histRange, histUrl, limitsFor, buildData, limitLines, visibleLines, yRange, lastValue,
} from '../lib/temphist.js';
import { TEMP } from '../lib/hw.js';
import { emptyHist } from '../lib/store.js';
import { render as hardwarePage, loadHistory } from '../pages/hardware.js';

const read = (f) => JSON.parse(fs.readFileSync(new URL('../i18n/' + f, import.meta.url), 'utf8'));
const en = read('en.json');
setDict('en', en);
setLang('en');

const resp = {
  host: 'nas',
  series: [
    { id: 'disk:sata2', kind: 'disk', name: 'sata2', t: [10, 70, 130], v: [41, 52.5, 44] },
    { id: 'cpu', kind: 'cpu', name: 'cpu', t: [10, 70], v: [55, 60] },
    { id: 'disk:nvme0n1', kind: 'disk', name: 'nvme0n1', t: [70, 130], v: [60, 66] },
    { id: 'disk:sata10', kind: 'disk', name: 'sata10', t: [10], v: [39] },
  ],
};

test('range and url', () => {
  assert.equal(histRange('7d'), '7d');
  assert.equal(histRange('1y'), '24h');
  assert.equal(histUrl('a b', '7d'), '/api/history/temps?host=a%20b&range=7d');
});

test('limits follow the alert rules', () => {
  assert.equal(limitsFor({ kind: 'cpu' }), TEMP.cpu);
  assert.equal(limitsFor({ kind: 'gpu' }), TEMP.gpu);
  assert.equal(limitsFor({ kind: 'disk', name: 'nvme1n1' }), TEMP.nvme);
  assert.equal(limitsFor({ kind: 'disk', name: 'sata1' }), TEMP.disk);
});

test('buildData aligns series on one x axis and sorts cpu, then disks naturally', () => {
  const d = buildData(resp);
  assert.deepEqual(d.x, [10, 70, 130]);
  assert.deepEqual(d.series.map((s) => s.id), ['cpu', 'disk:nvme0n1', 'disk:sata2', 'disk:sata10']);
  assert.deepEqual(d.series[0].values, [55, 60, null]);
  assert.deepEqual(d.series[2].values, [41, 52.5, 44]);
  assert.deepEqual(d.series[3].values, [39, null, null]);
  assert.equal(d.series[0].label, 'CPU');
  assert.equal(lastValue(d.series[3].values), 39);
  assert.equal(lastValue([null]), null);
});

test('buildData tolerates empty and malformed responses', () => {
  assert.deepEqual(buildData(null), { x: [], series: [] });
  assert.deepEqual(buildData({ series: [{ id: 'x', t: [1, 2], v: [1] }, { id: 'y', t: [], v: [] }] }).series, []);
});

test('limit lines are distinct and only those near the data are drawn', () => {
  const disks = buildData({ series: [resp.series[0]] }).series;
  assert.deepEqual(limitLines(disks), [{ y: 50, level: 'warn' }, { y: 60, level: 'crit' }]);
  const [lo, hi] = yRange(disks);
  assert.ok(lo <= 41 && hi >= 55.5);
  assert.deepEqual(visibleLines(disks).map((l) => l.y), [50]);
  const all = buildData(resp).series;
  assert.equal(limitLines(all).length, 6);
  assert.ok(visibleLines(all).every((l) => l.y >= yRange(all)[0] && l.y <= yRange(all)[1]));
  assert.deepEqual(yRange([]), [0, 100]);
});

test('hardware page renders a collapsible history block per host', () => {
  const hw = { disks: [{ name: 'sata1', kind: 'hdd', temp: 40 }] };
  const host = { name: 'nas', metrics: null, state: null, inv: { hardware: hw }, lastSeen: 1, online: true, hist: emptyHist() };
  const html = String(hardwarePage({ now: 1, version: '', hosts: { nas: host }, events: [], alerts: [], link: 'open' }));
  assert.match(html, /<details class="hist" data-key="hist-nas" data-hist="nas"/);
  assert.match(html, /Temperature history/);
  assert.match(html, /data-hrange="7d"/);
  assert.match(html, /data-keep="hist-nas"/);
});

test('loadHistory shows a message for error and empty answers (no chart)', async () => {
  const msgs = [];
  const el = { innerHTML: '', textContent: '' };
  Object.defineProperty(el, 'firstChild', { get: () => ({ set textContent(v) { msgs.push(v); } }) });
  assert.equal(await loadHistory(el, 'nas', '24h', async () => ({ ok: false, status: 401 })), null);
  assert.equal(msgs.at(-1), en['hist.error']);
  assert.equal(await loadHistory(el, 'nas', '24h', async () => ({ ok: true, json: async () => ({ series: [] }) })), null);
  assert.equal(msgs.at(-1), en['hist.none']);
  assert.equal(await loadHistory(el, 'nas', '24h', async () => { throw new Error('x'); }), null);
  assert.equal(msgs.at(-1), en['hist.error']);
});

test('hist keys exist in both languages', () => {
  const id = read('id.json');
  const keys = Object.keys(en).filter((k) => k.startsWith('hist.'));
  assert.ok(keys.length >= 6);
  for (const k of keys) assert.ok(id[k], k);
  assert.deepEqual(Object.keys(id).filter((k) => k.startsWith('hist.')), keys);
});
