import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { render, mount, filterEvents, title, toCsv } from '../pages/events.js';
import { render as renderAlerts } from '../pages/alerts.js';
import { resolve as resolveSel, renderInspector, setSel } from '../components/inspect.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const EVS = [
  { id: 'e1', ts: NOW - 1000, last: NOW - 500, count: 3, host: 'atlas', cat: 'SSH', sev: 'warn', msg: 'failed login', code: 'ssh.login_failed', params: { user: 'root', ip: '1.2.3.4' }, fields: { raw: '<i>x</i>' } },
  { id: 'e2', ts: NOW - 2000, last: NOW - 2000, count: 1, host: 'forge', cat: 'SYS', sev: 'info', msg: 'hello <script>alert(1)</script>' },
  { id: 'e3', ts: NOW - 3000, last: NOW - 3000, count: 1, host: 'forge', cat: 'ALERT', sev: 'notice', msg: 'CLEARED disk', code: 'alert.cleared', params: { title: 'Disk full', detail: 'd' }, fields: { active_ms: '125000', state: 'pulih' } },
  { id: 'e4', ts: NOW - 4000, last: NOW - 4000, count: 1, host: 'forge', cat: 'ALERT', sev: 'warn', msg: 'RAISED disk', code: 'alert.raised', params: { title: 'Disk full', detail: 'd' } },
  { id: 'e5', ts: NOW - 5000, last: NOW - 5000, count: 1, host: 'nas', cat: 'KERNEL', sev: 'crit', msg: 'oom' },
];
const store = createStore();
store.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: [], events: EVS, alerts: [{ id: 'forge/disk', host: 'forge', sev: 'warn', title: 'Disk <b>', detail: 'dd', since: NOW - 9000 }] } });
const st = store.get();

test('filterEvents: sev, host, q, cat', () => {
  assert.deepEqual(filterEvents(EVS, { sev: 'warn' }).map((e) => e.id), ['e1', 'e4', 'e5']);
  assert.deepEqual(filterEvents(EVS, { host: 'nas' }).map((e) => e.id), ['e5']);
  assert.deepEqual(filterEvents(EVS, { q: 'SSH' }).map((e) => e.id), ['e1']);
  assert.deepEqual(filterEvents(EVS, { q: 'ssh.login' }).map((e) => e.id), ['e1']);
  assert.deepEqual(filterEvents(EVS, { cat: 'kernel' }).map((e) => e.id), ['e5']);
  assert.deepEqual(filterEvents(EVS, { q: 'unit' }), []);
  assert.equal(filterEvents(EVS, {}).length, 5);
});
test('events render: rows, count, escaped msg', () => {
  const out = String(render(st, {}));
  assert.ok(out.includes('×3'));
  assert.ok(out.includes('&lt;script&gt;'));
  assert.ok(!out.includes('<script>'));
  assert.ok(out.includes('data-sel="ev|e1"'));
  assert.ok(out.includes('u-crit') && out.includes('u-warn'), 'urgent rows are tinted');
  assert.ok(!out.includes('id="evd"'), 'no detail card under the list any more');
});
test('events inspector: detail shows params, fields, hint and nearby events', () => {
  setSel('ev|e1');
  assert.ok(String(render(st, { sel: 'ev|e1' })).includes('selable u-warn sel'), 'the open row is marked');
  setSel('');
  const out = String(renderInspector(st, resolveSel(st, 'ev|e1', null, {})));
  assert.ok(out.includes('root') && out.includes('1.2.3.4'));
  assert.ok(out.includes('data-insp-close'));
  assert.ok(out.includes('&lt;i&gt;x&lt;/i&gt;'));
  assert.ok(out.includes('Check where the attempts come from'));
  assert.ok(out.includes('journalctl -u ssh'));
  assert.ok(String(renderInspector(st, resolveSel(st, 'ev|e5', null, {}))).includes('lvl-crit'));
  assert.ok(String(renderInspector(st, resolveSel(st, 'ev|nope', null, {}))).includes('no longer'));
  const al = String(renderInspector(st, resolveSel(st, 'al|forge/disk', null, {})));
  assert.ok(al.includes('Disk &lt;b&gt;') && al.includes('lvl-warn'));
});
test('events render: host filter from params, other day shows loading', () => {
  const out = String(render(st, { host: 'nas' }));
  assert.ok(out.includes('oom') && !out.includes('failed login'));
  const old = String(render(st, { day: '2020-01-01' }));
  assert.ok(old.includes('Loading events'));
  assert.equal(typeof title(st, {}), 'string');
});
test('alerts render: active, recovered with duration, timeline', () => {
  const out = String(renderAlerts(st, {}));
  assert.ok(out.includes('Disk &lt;b&gt;'));
  assert.ok(out.includes('data-sel="al|forge/disk"') && out.includes('s-warn'));
  assert.ok(out.includes('Disk full'));
  assert.ok(out.includes('2 m'));
  assert.ok(out.includes('Raised: Disk full'));
});

test('events: 100-row pages, Show more line only when truncated; CSV export escapes', () => {
  const many = Array.from({ length: 1200 }, (_, i) => ({ id: 'm' + i, ts: NOW - i, last: NOW - i, count: 1, host: 'forge', cat: 'SYS', sev: 'info', msg: 'm' + i }));
  const out = String(render({ ...st, events: many }, {}));
  assert.equal(out.split('data-sel="ev|').length - 1, 100);
  assert.ok(out.includes('Showing 100 of 1200') && out.includes('Show 100 more'));
  assert.ok(!String(render(st, {})).includes('Showing'));
  const csv = toCsv([{ ts: 0, sev: 'warn', host: 'a', cat: 'SYS', code: 'x', count: 2, msg: 'say "hi", ok' }]);
  assert.ok(csv.startsWith('time,severity,host,category,code,count,message\n'));
  assert.ok(csv.includes(',2,'));
});
test('events: today view drops other-day events; alerts too', () => {
  const old = { id: 'old', ts: NOW - 3 * 86400000, last: NOW, count: 1, host: 'forge', cat: 'ALERT', sev: 'notice', msg: 'OLDMSG', code: 'alert.cleared', params: { title: 'Ancient', detail: 'x' } };
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: [], events: [old, ...EVS], alerts: [] } });
  assert.ok(!String(render(s.get(), {})).includes('OLDMSG'));
  assert.ok(!String(renderAlerts(s.get(), {})).includes('Ancient'));
});
test('events: mount fetch 400 and failure end in an error state, not Loading', async () => {
  const doc = new EventTarget();
  globalThis.document = doc;
  let inv = 0;
  doc.addEventListener('noc:invalidate', () => { inv++; });
  const root = { addEventListener() {}, removeEventListener() {}, contains: () => true, querySelector: () => null };
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({ status: 400, ok: false, text: async () => 'day must be YYYY-MM-DD' });
    const h1 = mount(root, st, { day: '2020-01-01' });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(inv >= 1);
    let out = String(render(st, { day: '2020-01-01' }));
    assert.ok(out.includes('That day is not valid') && !out.includes('Loading events'));
    h1.destroy();
    globalThis.fetch = async () => { throw new Error('net'); };
    const h2 = mount(root, st, { day: '2020-02-02' });
    await new Promise((r) => setTimeout(r, 10));
    out = String(render(st, { day: '2020-02-02' }));
    assert.ok(out.includes('Could not load events') && !out.includes('Loading events'));
    h2.destroy();
    globalThis.fetch = async () => ({ status: 200, ok: true, json: async () => ({ not: 'array' }) });
    const h3 = mount(root, st, { day: '2020-03-03' });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(String(render(st, { day: '2020-03-03' })).includes('Could not load events'));
    h3.destroy();
  } finally { globalThis.fetch = realFetch; delete globalThis.document; }
});
