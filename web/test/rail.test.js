import test from 'node:test';
import assert from 'node:assert/strict';
import { tailEvents, renderRail } from '../components/rail.js';

const ev = (id, ts, sev, msg) => ({ id, ts, sev, host: 'a', cat: 'sys', msg });

test('tailEvents: newest first, severity floor, cap', () => {
  const evs = [ev('1', 1, 'info', 'x'), ev('2', 3, 'warn', 'y'), ev('3', 2, 'crit', 'z')];
  assert.deepEqual(tailEvents(evs).map((e) => e.id), ['2', '3', '1']);
  assert.deepEqual(tailEvents(evs, 'warn').map((e) => e.id), ['2', '3']);
  assert.equal(tailEvents(evs, 'info', 1).length, 1);
});

test('renderRail: alerts first, messages escaped, links to the event', () => {
  const state = { hosts: { a: { name: 'a' } }, alerts: [{ id: 'x', host: 'a', sev: 'crit', title: '<b>disk</b>', since: 1 }],
    events: [ev('e1', 5, 'warn', '<script>alert(1)</script>')] };
  const o = String(renderRail(state));
  assert.ok(o.indexOf('rail-alerts') < o.indexOf('rail-log'));
  assert.ok(!o.includes('<script>') && !o.includes('<b>disk'));
  assert.match(o, /href="#events\?id=e1"|href="#events[^"]*e1"/);
  assert.match(String(renderRail({ ...state, alerts: [], events: [] })), /class="empty"/);
});
