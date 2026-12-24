import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { WIDGETS, WIDGET_LIST } from '../widgets/index.js';
import { defaultLayout, makeWidget, categoryOf, CATEGORIES } from '../lib/layout.js';
import {
  L, SEEN_KEY, readSeen, writeSeen, loadLayout, putLayout, addWidget, addWidgetsSaved, current,
} from '../lib/layoutstore.js';
import { render, _setSavedLayout } from '../pages/overview.js';
import { pinBar, PIN_MAP, _setRegistry } from '../lib/pin.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setLang('en');

// In-memory localStorage.
const mem = new Map();
globalThis.localStorage = {
  getItem: (k) => (mem.has(k) ? mem.get(k) : null),
  setItem: (k, v) => { mem.set(k, String(v)); },
  removeItem: (k) => { mem.delete(k); },
};
const reset = () => { mem.clear(); L.saved = null; L.loaded = false; };
const st = createStore();

function fakeFetch(calls, { status = 200, saved } = {}) {
  return async (url, opts = {}) => {
    calls.push({ url, ...opts });
    if (opts.method === 'PUT') return { status, ok: status < 300, json: async () => ({ layout: JSON.parse(opts.body) }), text: async () => 'boom' };
    return { status: 200, ok: true, json: async () => ({ layout: saved || null }) };
  };
}

test('seen list: absent key is null, round trip, junk is ignored', () => {
  reset();
  assert.equal(readSeen(), null);
  writeSeen(['a', 'b']);
  assert.deepEqual(readSeen(), ['a', 'b']);
  mem.set(SEEN_KEY, '{"x":1}');
  assert.equal(readSeen(), null);
  mem.set(SEEN_KEY, 'not json');
  assert.equal(readSeen(), null);
});

test('addWidget: appends to the default layout with the CSRF header, updates the shared state', async () => {
  reset();
  const calls = [];
  const r = await addWidget('temps', WIDGETS, null, fakeFetch(calls));
  assert.ok(r.ok);
  const put = calls.find((c) => c.method === 'PUT');
  assert.equal(put.headers['X-NOC-CSRF'], '1');
  const types = JSON.parse(put.body).widgets.map((w) => w.type);
  assert.deepEqual(types, [...defaultLayout(WIDGETS).widgets.map((w) => w.type), 'temps']);
  assert.deepEqual(L.saved.widgets.map((w) => w.type), types);
  assert.ok(mem.get('noc.layout').includes('temps'), 'cache written');
});

test('addWidget: builds on the saved layout; errors are reported, state unchanged', async () => {
  reset();
  L.saved = { version: 1, widgets: [makeWidget(WIDGETS.get('status'), [])] };
  const r = await addWidgetsSaved(['services', 'security'], WIDGETS, null, fakeFetch([]));
  assert.deepEqual(L.saved.widgets.map((w) => w.type), ['status', 'services', 'security']);
  assert.ok(r.ok);
  const before = JSON.stringify(L.saved);
  const bad = await addWidget('reach', WIDGETS, null, fakeFetch([], { status: 404 }));
  assert.deepEqual([bad.ok, bad.err], [false, 'layout.err.disabled']);
  assert.equal(JSON.stringify(L.saved), before);
  const down = await addWidget('reach', WIDGETS, null, async () => { throw new Error('x'); });
  assert.equal(down.err, 'layout.err.net');
});

test('loadLayout stores the hub layout and the cache; putLayout 413 maps to size', async () => {
  reset();
  const hub = { version: 1, widgets: [makeWidget(WIDGETS.get('today'), [])] };
  assert.equal(await loadLayout(WIDGETS, fakeFetch([], { saved: hub })), true);
  assert.ok(L.loaded);
  assert.deepEqual(current(WIDGETS).widgets.map((w) => w.type), ['today']);
  assert.equal((await putLayout(hub, WIDGETS, fakeFetch([], { status: 413 }))).err, 'layout.err.size');
});

test('overview: first load without a saved layout shows no notice and seeds the registry', () => {
  reset();
  _setSavedLayout(null);
  const o = String(render(st.get(), {}));
  assert.ok(!o.includes('ov-new'));
  assert.deepEqual(readSeen(), WIDGET_LIST.map((d) => d.type));
  assert.ok(o.includes('data-wact="add-tile"'), 'add tile');
  assert.ok(o.includes('Edit widgets'));
});

test('overview: a saved layout gets one notice listing what is missing, with add-all, choose and dismiss', () => {
  reset();
  _setSavedLayout({ version: 1, widgets: [makeWidget(WIDGETS.get('status'), [])] });
  const o = String(render(st.get(), {}));
  const n = WIDGET_LIST.length - 1;
  assert.ok(o.includes('ov-new') && o.includes(`${n} new widgets available`));
  assert.ok(o.includes((n - 4) + ' more'), 'names, truncated');
  for (const a of ['new-all', 'new-pick', 'new-close']) assert.ok(o.includes(`data-wact="${a}"`), a);
});

test('overview: once everything is seen the notice is gone; types added later reappear', () => {
  reset();
  _setSavedLayout({ version: 1, widgets: [makeWidget(WIDGETS.get('status'), [])] });
  writeSeen(WIDGET_LIST.map((d) => d.type));
  assert.ok(!String(render(st.get(), {})).includes('ov-new'));
  writeSeen(WIDGET_LIST.map((d) => d.type).filter((x) => x !== 'temps'));
  const o = String(render(st.get(), {}));
  assert.ok(o.includes('1 new widget available') && o.includes('Temperatures'));
});

test('every widget has en + id title/description and a category', () => {
  for (const d of WIDGET_LIST) {
    for (const k of [d.title, d.desc]) assert.ok(en[k] && idd[k], d.type + ' ' + k);
    assert.ok(CATEGORIES.includes(categoryOf(d.type)));
  }
  for (const c of CATEGORIES) assert.ok(en['wcat.' + c] && idd['wcat.' + c], c);
});

test('pin bar: button when absent, "already on Overview" when present, nothing for other pages', () => {
  reset();
  _setRegistry(WIDGETS);
  L.saved = { version: 1, widgets: [makeWidget(WIDGETS.get('temps'), [])] };
  const o = String(pinBar('hardware', st.get()));
  assert.ok(o.includes('data-pin="hwdisks"') && o.includes('Pin Disks') && o.includes('Temperatures is on Overview'));
  assert.ok(!o.includes('data-pin="temps"'));
  assert.equal(String(pinBar('events', st.get())), '');
  for (const types of Object.values(PIN_MAP)) for (const x of types) assert.ok(WIDGETS.has(x), x);
});
