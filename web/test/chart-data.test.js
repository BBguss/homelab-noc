import test from 'node:test';
import assert from 'node:assert/strict';
import { align, last } from '../lib/chart-data.js';

const H = (ts, cpu, extra = {}) => ({ ts, cpu, mem: cpu, load1: cpu, rx: cpu, tx: cpu, gutil: [], gtemp: [], gmem: [], ...extra });
const NOW = 1_000_000_000;

test('disjoint timestamps -> union, nulls', () => {
  const r = align([{ name: 'a', hist: H([NOW - 3000, NOW - 1000], [1, 2]) }, { name: 'b', hist: H([NOW - 2000], [5]) }],
    'cpu', { rangeS: 300, nowMs: NOW });
  assert.deepEqual(r.x, [(NOW - 3000) / 1000, (NOW - 2000) / 1000, (NOW - 1000) / 1000]);
  assert.deepEqual(r.series.find((s) => s.host === 'a').values, [1, null, 2]);
  assert.deepEqual(r.series.find((s) => s.host === 'b').values, [null, 5, null]);
});
test('old points dropped', () => {
  const r = align([{ name: 'a', hist: H([NOW - 400e3, NOW - 1000], [1, 2]) }], 'cpu', { rangeS: 300, nowMs: NOW });
  assert.equal(r.x.length, 1);
  assert.deepEqual(r.series[0].values, [2]);
});
test('gpu -1 -> null, GPU1 dashed', () => {
  const r = align([{ name: 'a', hist: H([NOW - 2000, NOW - 1000], [1, 1], { gutil: [[10, 20], [-1, 30]] }) }], 'gpu', { rangeS: 60, nowMs: NOW });
  assert.equal(r.series.length, 2);
  assert.deepEqual(r.series[1].values, [null, 30]);
  assert.equal(r.series[0].dashed, false);
  assert.equal(r.series[1].dashed, true);
});
test('net rx solid + tx dashed', () => {
  const r = align([{ name: 'a', hist: H([NOW - 1000], [1]) }], 'net', { rangeS: 60, nowMs: NOW });
  assert.deepEqual(r.series.map((s) => [s.key, s.dashed]), [['rx', false], ['tx', true]]);
});
test('last skips trailing nulls', () => {
  assert.equal(last({ values: [1, 2, null, null] }), 2);
  assert.equal(last({ values: [null] }), null);
});
