import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from '../lib/sse.js';

class FakeES {
  static all = [];
  constructor(url) { this.url = url; this.l = {}; this.closed = false; FakeES.all.push(this); }
  addEventListener(k, f) { (this.l[k] ||= []).push(f); }
  close() { this.closed = true; }
  emit(k, d) { for (const f of this.l[k] || []) f(d); }
}
function setup() {
  FakeES.all = [];
  const states = [], events = [], delays = [], timers = [];
  const c = connect({ url: '/api/stream', ES: FakeES, onState: (s) => states.push(s), onEvent: (k, d) => events.push([k, d]),
    setTimeout: (f, d) => { delays.push(d); timers.push(f); } });
  return { c, states, events, delays, timers };
}

test('open, event, parse', () => {
  const { states, events } = setup();
  const es = FakeES.all[0];
  es.emit('open');
  es.emit('event', { data: '{"id":"a"}' });
  es.emit('host', { data: 'not json' });
  assert.deepEqual(states, ['live']);
  assert.deepEqual(events, [['event', { id: 'a' }]]);
});
test('backoff doubles, caps at 30s, resets on open', () => {
  const { states, delays, timers } = setup();
  for (let i = 0; i < 8; i++) {
    FakeES.all.at(-1).emit('error');
    timers.at(-1)();
  }
  assert.deepEqual(delays, [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
  assert.ok(FakeES.all[0].closed);
  assert.equal(states[0], 'reconnecting');
  FakeES.all.at(-1).emit('open');
  FakeES.all.at(-1).emit('error');
  assert.equal(delays.at(-1), 1000);
});
test('close stops reconnecting', () => {
  const { c, delays, timers } = setup();
  FakeES.all[0].emit('error');
  c.close();
  timers[0]();
  assert.equal(FakeES.all.length, 1);
  assert.equal(delays.length, 1);
});

test('resyncOn: fires only on reconnecting → live', async () => {
  const { resyncOn } = await import('../lib/sse.js');
  let n = 0;
  const w = resyncOn(() => n++);
  w('live');            // first open: the boot snapshot is fresh
  assert.equal(n, 0);
  w('reconnecting'); w('reconnecting');
  assert.equal(n, 0);
  w('live');
  assert.equal(n, 1);
  w('live');
  assert.equal(n, 1);
  w('reconnecting'); w('live');
  assert.equal(n, 2);
});
