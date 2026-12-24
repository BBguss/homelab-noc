import test from 'node:test';
import assert from 'node:assert/strict';
import * as f from '../lib/fmt.js';

test('bytes', () => {
  assert.equal(f.bytes(0), '0 B');
  assert.equal(f.bytes(1234), '1.2 kB');
  assert.equal(f.bytes(19.5e9), '20 GB');
  assert.equal(f.bytes(null), '—');
});
test('rate/pct/dur', () => {
  assert.equal(f.rate(2.4e6), '2.4 MB/s');
  assert.equal(f.pct(61.4), '61%');
  assert.equal(f.dur(23 * 864e5), '23 d');
  assert.equal(f.dur(4 * 36e5 + 12 * 6e4), '4 h 12 m');
  assert.equal(f.dur(35e3), '35 s');
});
test('dash for null/undefined/NaN', () => {
  for (const fn of [f.bytes, f.rate, f.pct, f.dur, f.hhmm, f.hhmmss, f.day])
    for (const v of [null, undefined, NaN]) assert.equal(fn(v), f.dash);
  assert.equal(f.ago(null, 1), '—');
});
test('ago and time', () => {
  assert.equal(f.ago(0, 120e3), '2 m');
  const t = new Date(2026, 10, 16, 9, 5, 7).getTime();
  assert.equal(f.hhmm(t), '09:05');
  assert.equal(f.hhmmss(t), '09:05:07');
  assert.equal(f.day(t), '2026-11-16');
});
test('bytes rounding carry', () => {
  assert.equal(f.bytes(999600), '1.0 MB');
  assert.equal(f.bytes(9960), '10 kB');
  assert.equal(f.bytes(999400), '999 kB');
});
test('non-finite -> dash', () => {
  assert.equal(f.pct(Infinity), '—');
  assert.equal(f.bytes(-Infinity), '—');
});
test('dur/ago take a units object (default d/h/m/s)', () => {
  const u = { d: 'hr', h: 'j', m: 'mnt', s: 'dtk' };
  assert.deepEqual(f.UNITS, { d: 'd', h: 'h', m: 'm', s: 's' });
  assert.equal(f.dur(23 * 864e5, u), '23 hr');
  assert.equal(f.dur(4 * 36e5 + 12 * 6e4, u), '4 j 12 mnt');
  assert.equal(f.dur(35e3, u), '35 dtk');
  assert.equal(f.ago(0, 120e3, u), '2 mnt');
  assert.equal(f.ago(0, 3 * 864e5, u), '3 hr');
  assert.equal(f.dur(null, u), f.dash);
});
