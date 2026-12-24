import test from 'node:test';
import assert from 'node:assert/strict';
import { parseHash, href, PAGES } from '../lib/router.js';

test('parse', () => {
  for (const x of ['', '#', '#overview']) assert.deepEqual(parseHash(x), { page: 'overview', params: {} });
  assert.deepEqual(parseHash('#host/forge'), { page: 'host', params: { name: 'forge' } });
  assert.deepEqual(parseHash('#host/a%20b'), { page: 'host', params: { name: 'a b' } });
  assert.deepEqual(parseHash('#events?day=2026-11-16&host=forge&sev=warn&q=ssh&id=x1'),
    { page: 'events', params: { day: '2026-11-16', host: 'forge', sev: 'warn', q: 'ssh', id: 'x1' } });
  assert.deepEqual(parseHash('#nope'), { page: 'overview', params: {} });
});
test('round trip', () => {
  const cases = [['overview', {}], ['hosts', {}], ['host', { name: 'a/b c' }], ['alerts', {}], ['report', { day: '2026-12-20' }], ['incident', { id: 'mini/disk:/', ts: '1700000000000' }],
    ['events', { day: '2026-11-16', host: 'forge', sev: 'warn', q: 'ssh &x', id: 'h/1' }]];
  for (const [p, q] of cases) assert.deepEqual(parseHash(href(p, q)), { page: p, params: q });
  assert.equal(PAGES.length, 16);
});
