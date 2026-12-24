import { test } from 'node:test';
import assert from 'node:assert/strict';
import { selectionHold, SELECTION_HOLD_MS } from '../lib/patch.js';

test('selectionHold: no selection never holds and clears the start', () => {
  assert.deepEqual(selectionHold(false, 1000, 5000), { hold: false, since: 0 });
  assert.deepEqual(selectionHold(false, 0, 5000), { hold: false, since: 0 });
});

test('selectionHold: a new selection starts the hold clock', () => {
  assert.deepEqual(selectionHold(true, 0, 5000), { hold: true, since: 5000 });
});

test('selectionHold: holds below the cap, keeps the original start', () => {
  assert.equal(SELECTION_HOLD_MS, 15000);
  assert.deepEqual(selectionHold(true, 5000, 5000 + SELECTION_HOLD_MS - 1), { hold: true, since: 5000 });
});

test('selectionHold: releases at the cap and restarts the clock', () => {
  assert.deepEqual(selectionHold(true, 5000, 5000 + SELECTION_HOLD_MS), { hold: false, since: 0 });
});

test('holdDelay: re-arms for the rest of the hold, just past the cap', async () => {
  const { holdDelay } = await import('../lib/patch.js');
  assert.equal(holdDelay(5000, 5000), SELECTION_HOLD_MS + 1);
  assert.equal(holdDelay(5000, 5000 + 10000), SELECTION_HOLD_MS - 10000 + 1);
  assert.equal(holdDelay(5000, 5000 + SELECTION_HOLD_MS + 50), 1);
  // A re-render at the returned time no longer holds.
  const now = 5000 + 4000;
  assert.equal(selectionHold(true, 5000, now + holdDelay(5000, now)).hold, false);
});
