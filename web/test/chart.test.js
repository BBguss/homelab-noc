import { test } from 'node:test';
import assert from 'node:assert/strict';
import { longGaps, withAlpha, nearest, medianStep } from '../components/chart.js';

test('longGaps: nulls from other hosts interleaving are spanned', () => {
  // Host sampled every 2 s, other host's x values in between leave nulls.
  const x = [0, 1, 2, 3, 4, 5, 6, 7, 8];
  const v = [1, null, 2, null, 3, null, 4, null, 5];
  assert.deepEqual(longGaps(x, v), []);
});

test('longGaps: break where the gap exceeds 3x the median interval', () => {
  const x = [0, 2, 4, 6, 20, 22, 24];
  const v = [1, 1, 1, 1, 1, 1, 1];
  assert.deepEqual(longGaps(x, v), [[3, 4]]);
  // Exactly 3x is not a break.
  assert.deepEqual(longGaps([0, 2, 4, 10, 12], [1, 1, 1, 1, 1]), []);
});

test('longGaps: long run of nulls between real points', () => {
  const x = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20];
  const v = [1, 1, 1, null, null, null, null, null, 1, 1, 1];
  assert.deepEqual(longGaps(x, v), [[2, 8]]);
});

test('longGaps: too few points or all null', () => {
  assert.deepEqual(longGaps([], []), []);
  assert.deepEqual(longGaps([1], [1]), []);
  assert.deepEqual(longGaps([1, 2, 3], [null, null, null]), []);
});

test('withAlpha converts hex and rgb', () => {
  assert.equal(withAlpha('#2a78d6', 0.18), 'rgba(42,120,214,0.18)');
  assert.equal(withAlpha('#fff', 0), 'rgba(255,255,255,0)');
  assert.equal(withAlpha('rgb(1, 2, 3)', 0.5), 'rgba(1,2,3,0.5)');
  assert.equal(withAlpha('rgba(1,2,3,.9)', 0.5), 'rgba(1,2,3,0.5)');
});

test('nearest: falls back to the closest real point within maxDx', () => {
  const x = [0, 1, 2, 3, 4, 5];
  const v = [10, null, null, 13, null, null];
  assert.equal(nearest(x, v, 0, 2), 0);
  assert.equal(nearest(x, v, 1, 2), 0);
  assert.equal(nearest(x, v, 2, 2), 3);
  assert.equal(nearest(x, v, 4, 2), 3);
  assert.equal(nearest(x, v, 5, 1.5), -1); // too far from any real point
  assert.equal(nearest(x, [null, null], 0, 5), -1);
});

test('medianStep: median x distance between real points', () => {
  assert.equal(medianStep([0, 1, 2, 4, 6, 20], [1, null, 1, 1, 1, 1]), 2);
  assert.equal(medianStep([0, 1], [1, 1]), 1);
  assert.equal(medianStep([0], [1]), null);
});

test('cachedLongGaps: one computation per (x, column) pair', async () => {
  const { cachedLongGaps } = await import('../components/chart.js');
  const x = [0, 1, 2, 3, 10], v = [1, 1, 1, 1, 1];
  const a = cachedLongGaps(x, v);
  assert.deepEqual(a, [[3, 4]]);
  assert.equal(cachedLongGaps(x, v), a, 'same arrays → cached result');
  const x2 = [0, 1, 2, 3, 4];
  assert.deepEqual(cachedLongGaps(x2, v), [], 'new x array → recomputed');
  assert.notEqual(cachedLongGaps(x, [1, 1, 1, 1, 1]), a, 'new column → recomputed');
});
