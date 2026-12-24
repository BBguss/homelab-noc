import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { collapseRepeats, LIST_FIRST, LIST_STEP } from '../lib/alerts.js';
import { alertRow } from '../components/inspect.js';
import { icon, ICONS } from '../components/icons.js';
import * as alertsPage from '../pages/alerts.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 11, 9, 12, 0, 0).getTime();

test('collapseRepeats folds same keys into the first (newest) entry, keeping order', () => {
  const list = [
    { id: 'a1', host: 'x', t: 'A' }, { id: 'b1', host: 'x', t: 'B' }, { id: 'a2', host: 'x', t: 'A' },
    { id: 'a3', host: 'y', t: 'A' }, { id: 'a4', host: 'x', t: 'A' },
  ];
  const out = collapseRepeats(list, (e) => e.host + '|' + e.t);
  assert.deepEqual(out.map((g) => [g.e.id, g.n]), [['a1', 3], ['b1', 1], ['a3', 1]]);
  assert.deepEqual(out[0].ids, ['a1', 'a2', 'a4']);
  assert.deepEqual(collapseRepeats(null, String), []);
});

// 80 recoveries of the same alert, 30 different ones, their raised events.
function store() {
  const evs = [];
  let n = 0;
  const ev = (code, host, title, sev) => evs.push({ id: 'e' + (++n), ts: NOW - n * 1000, host, sev, code, cat: 'ALERT', msg: code + ' ' + title, params: { title, detail: 'd', active_ms: 60000 } });
  for (let i = 0; i < 80; i++) { ev('alert.cleared', 'forge', 'Flappy link', 'notice'); ev('alert.raised', 'forge', 'Flappy link', 'warn'); }
  for (let i = 0; i < 30; i++) ev('alert.cleared', 'nas', 'Unit u' + i + ' failed', 'notice');
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: [{ name: 'forge', online: true, lastSeen: NOW, metrics: { ts: NOW }, state: {} }, { name: 'nas', online: true, lastSeen: NOW, metrics: { ts: NOW }, state: {} }], events: evs, alerts: [{ id: 'forge/x', host: 'forge', sev: 'crit', title: 'Active one', since: NOW - 5000 }] } });
  return s;
}

const rows = (html, prefix) => (html.match(new RegExp('data-key="' + prefix + '-', 'g')) || []).length;

test('alerts page: repeats collapse with a count, lists start at LIST_FIRST rows, Show more adds LIST_STEP', () => {
  const s = store().get();
  alertsPage.mount(null);
  const html = String(alertsPage.render(s, {}));
  assert.ok(html.indexOf('Active one') < html.indexOf('data-key="rc-'), 'active section first');
  // 1 folded recovery row (×80) + 30 distinct = 31 groups, 20 shown.
  assert.equal(rows(html, 'rc'), LIST_FIRST);
  assert.ok(html.includes('×80'));
  assert.ok(html.includes('data-alist-more="rec"') && html.includes('Show more (11 left)'));
  // Timeline: cleared ×80, raised ×80, 30 distinct = 32 groups.
  assert.equal(rows(html, 'tl'), LIST_FIRST);
  assert.ok(html.includes('data-alist-more="tl"'));

  // A click on "Show more" through the page's delegated listener.
  let handler = null;
  const root = { addEventListener: (_, f) => { handler = f; }, removeEventListener() {}, contains: () => true };
  globalThis.Element ??= class {};
  const btn = Object.assign(Object.create(globalThis.Element.prototype), { getAttribute: () => 'rec', closest: () => btn });
  const prevDoc = globalThis.document;
  globalThis.document = { dispatchEvent() {} };
  const stop = alertsPage.mount(root);
  handler({ target: btn });
  const more = String(alertsPage.render(s, {}));
  assert.equal(rows(more, 'rc'), Math.min(31, LIST_FIRST + LIST_STEP));
  assert.ok(!more.includes('data-alist-more="rec"'), 'no button once everything is shown');
  stop();
  globalThis.document = prevDoc;
  alertsPage.mount(null);
});

test('alert row: neutral row with a severity stripe class and icon-only actions with labels', () => {
  const s = store().get();
  const html = String(alertRow(s, s.alerts[0]));
  assert.ok(html.includes('class="arow selable s-crit"'));
  assert.ok(html.includes('class="sevm crit"'));
  assert.ok(html.includes('aria-label="Mark handled"') && html.includes('title="Mark handled"'));
  assert.ok(html.includes('aria-label="More actions"') && html.includes('data-ack-act="mute"'));
  assert.ok(!/[✓▾→←×✕]/.test(html.replace(/×\d+/g, '')), 'no text glyphs as icons');
});

test('icons: every icon is an aria-hidden inline svg; unknown names render nothing', () => {
  for (const n of ICONS) {
    const s = String(icon(n));
    assert.ok(s.startsWith('<svg') && s.includes('aria-hidden="true"') && s.includes('stroke="currentColor"'), n);
  }
  assert.equal(String(icon('nope')), '');
});
