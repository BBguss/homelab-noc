import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { reduce } from '../lib/store.js';
import { rph, flapLevel, flapping } from '../lib/flap.js';
import { WIDGETS } from '../widgets/index.js';
import { todayFacts } from '../widgets/today.js';
import { render as servicesPage, kpis } from '../pages/services.js';
import { areaOf } from '../lib/urgency.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', idd);
setLang('en');

const NOW = Date.UTC(2026, 10, 30, 12);
const host = (name, extra = {}) => ({ name, metrics: null, state: null, inv: null, lastSeen: NOW, online: true, hist: {}, flaps: {}, ...extra });
const stateOf = (hs, alerts = []) => ({ now: NOW, version: '', hosts: Object.fromEntries(hs.map((x) => [x.name, x])), events: [], alerts, link: 'open' });
const clean = (s) => String(s).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');

test('flap helpers: thresholds, lookup, ranking', () => {
  assert.equal(flapLevel(2), '');
  assert.equal(flapLevel(3), 'warn');
  assert.equal(flapLevel(10), 'crit');
  const x = host('a', { flaps: { 'pm|api': 4, 'c|db': 12, 'u|x.service': 1 } });
  assert.equal(rph(x, 'pm', 'api'), 4);
  assert.equal(rph(x, 'pm', 'nope'), 0);
  assert.equal(rph(null, 'pm', 'api'), 0);
  const f = flapping([x]);
  assert.deepEqual(f.map((r) => [r.name, r.level]), [['db', 'crit'], ['api', 'warn']]);
});

test('store keeps flaps from live host updates and clears them when absent', () => {
  let s = reduce({ hosts: {}, alerts: [], events: [], now: NOW }, { type: 'host', host: { name: 'a', online: true, lastSeen: NOW, flaps: { 'pm|api': 5 } } });
  assert.equal(s.hosts.a.flaps['pm|api'], 5);
  s = reduce(s, { type: 'host', host: { name: 'a', online: true, lastSeen: NOW } });
  assert.deepEqual(s.hosts.a.flaps, {});
});

test('flap alerts belong to the services area', () => {
  assert.equal(areaOf({ id: 'h/flap-h-api', sev: 'warn' }), 'services');
});

test('services page shows restarts/h chips and the flapping filter chip', () => {
  const a = host('a', { state: { failedUnits: [], pm2: [{ name: 'api', status: 'online', pid: 1, restarts: 7, since: NOW - 1000 }, { name: 'calm', status: 'online', pid: 2, restarts: 0, since: NOW - 1000 }] }, flaps: { 'pm|api': 4 } });
  const out = clean(servicesPage(stateOf([a])));
  assert.ok(out.includes('4/h'));
  assert.ok(out.includes('Flapping (1)'));
  assert.ok(kpis([a], NOW));
});

test('today widget is registered with a title and description in both languages', () => {
  const w = WIDGETS.get('today');
  assert.ok(w);
  for (const k of [w.title, w.desc]) { assert.ok(en[k], k); assert.ok(idd[k], k); }
  for (const k of Object.keys(en).filter((k) => k.startsWith('flap.') || k.startsWith('today.'))) assert.ok(idd[k], 'id missing ' + k);
});

test('today facts: full picture links to the right pages', () => {
  const disks = [
    { name: 'sata1', kind: 'hdd', temp: 55, health: 'passed', realloc: 0 },
    { name: 'sata2', kind: 'hdd', temp: 40, health: 'passed', realloc: 4 },
  ];
  const a = host('alpha', {
    inv: {
      hardware: { disks },
      units: [{ name: 'bad.service', active: 'failed', sub: 'failed' }],
      containers: [{ name: 'db', state: 'running', health: 'unhealthy' }, { name: 'web', state: 'running' }],
      updates: { pending: 12, security: 2, reboot: true },
    },
    state: { failedUnits: [], pm2: [] },
    flaps: { 'u|x.service': 3 },
  });
  const b = host('beta', { lastSeen: 0, online: false });
  const st = stateOf([a, b], [{ id: 'a/x', sev: 'crit' }, { id: 'a/y', sev: 'warn' }, { id: 'a/z', sev: 'warn' }]);
  const f = Object.fromEntries(todayFacts(st).map((r) => [r.key, r]));
  assert.equal(f.temp.href, '#hardware');
  assert.ok(f.temp.text.includes('55 °C') && f.temp.text.includes('1 disk'));
  assert.equal(f.smart.href, '#hardware');
  assert.ok(f.smart.text.startsWith('1 disk'));
  assert.equal(f.alerts.href, '#alerts');
  assert.ok(f.alerts.text.includes('1 critical, 2 warning'));
  assert.equal(f.offline.href, '#hosts');
  assert.ok(f.offline.text.includes('beta'));
  assert.equal(f.services.href, '#services');
  assert.ok(f.services.text.includes('1 failed') && f.services.text.includes('1 flapping'));
  assert.equal(f.containers.href, '#services');
  assert.ok(f.containers.text.includes('1 unhealthy'));
  assert.equal(f.updates.href, '#security');
  assert.ok(f.updates.text.includes('12 pending') && f.updates.text.includes('1 needs a reboot'));
  const html = String(WIDGETS.get('today').render(st, {}, { id: 'w1' }));
  assert.ok(html.includes('href="#hardware"') && html.includes('href="#security"'));
});

test('today facts: absent data is omitted, empty state still renders', () => {
  const f = todayFacts(stateOf([]));
  assert.deepEqual(f.map((r) => r.key), ['alerts']);
  assert.equal(f[0].level, 'good');
  const bare = todayFacts(stateOf([host('a')]));
  assert.deepEqual(bare.map((r) => r.key), ['alerts', 'offline']);
  assert.ok(String(WIDGETS.get('today').render(stateOf([]), {}, { id: 'w1' })).includes('#alerts'));
});
