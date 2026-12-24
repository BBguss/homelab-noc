import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  snap, normSettings, validateLayout, migrate, defaultLayout, makeWidget, newId, place, spanAt,
  moveTo, moveDir, reorder, resize, removeWidget, setSettings, sameLayout, LAYOUT_VERSION, MAX_WIDGETS,
  newWidgetTypes, markSeen, addWidgets, categoryOf, isManual, CATEGORIES,
} from '../lib/layout.js';

// A small fake registry: the layout model only needs sizes/heights/settings.
const REG = new Map([
  ['status', { type: 'status', sizes: [6, 8, 12], size: 12 }],
  ['today', { type: 'today', sizes: [4, 6, 8, 12], size: 6 }],
  ['alerts', { type: 'alerts', sizes: [4, 6, 8, 12], size: 12 }],
  ['checks', { type: 'checks', sizes: [4, 6, 8, 12], size: 12 }],
  ['hosts', { type: 'hosts', sizes: [6, 8, 12], size: 12, settings: [{ key: 'hosts', type: 'hosts', default: [] }] }],
  ['charts', { type: 'charts', sizes: [6, 8, 12], size: 12 }],
  ['chart', { type: 'chart', sizes: [4, 6, 8, 12], size: 6, heights: [1, 2, 3], height: 2, settings: [
    { key: 'host', type: 'host', default: '' },
    { key: 'metric', type: 'select', default: 'cpu', options: [{ v: 'cpu' }, { v: 'mem' }] },
    { key: 'rows', type: 'number', default: 10, min: 1, max: 50 },
    { key: 'text', type: 'text', default: '', max: 5 },
    { key: 'on', type: 'bool', default: true },
  ] }],
]);
const W = (id, w, type = 'alerts') => ({ id, type, w, settings: {} });
const ids = (l) => l.map((w) => w.id).join(',');

test('snap picks the nearest allowed value, ties to the larger', () => {
  assert.equal(snap(5, [4, 6, 8]), 6);
  assert.equal(snap(7, [4, 6, 8]), 8);
  assert.equal(snap(1, [4, 6, 8]), 4);
  assert.equal(snap(99, [4, 6, 8]), 8);
  assert.equal(snap('x', [4, 6, 8]), 8);
});

test('normSettings coerces every field type and drops unknown keys', () => {
  const s = normSettings(REG.get('chart'), { host: 'alpha', metric: 'nope', rows: '500', text: 'abcdefgh', on: 'yes', evil: '<x>' });
  assert.deepEqual(s, { host: 'alpha', metric: 'cpu', rows: 50, text: 'abcde', on: true });
  assert.deepEqual(normSettings(REG.get('chart'), null), { host: '', metric: 'cpu', rows: 10, text: '', on: true });
  assert.deepEqual(normSettings(REG.get('hosts'), { hosts: ['a', 'a', 3, '', 'b'] }), { hosts: ['a', 'b'] });
});

test('migrate: bare array and unversioned object become v1; newer versions are refused', () => {
  assert.equal(migrate([W('a', 4)]).version, LAYOUT_VERSION);
  assert.equal(migrate({ widgets: [] }).version, LAYOUT_VERSION);
  assert.equal(migrate({ version: 2, widgets: [] }), null);
  assert.equal(migrate('nope'), null);
  assert.equal(migrate(null), null);
});

test('validateLayout: snaps sizes, fixes ids, keeps unknown types, drops junk', () => {
  const l = validateLayout({ version: 1, updatedMs: 5, widgets: [
    { id: 'a', type: 'alerts', w: 5 },
    { id: 'a', type: 'checks', w: 12 },              // duplicate id → renamed
    { id: 'c', type: 'chart', w: 6, h: 9, settings: { metric: 'mem' } },
    { id: 'f', type: 'future-widget', w: 30, h: 2, settings: { any: [1] } },
    { id: 'bad id', type: 'alerts', w: 4 },          // dropped
    { id: 'x', type: '<script>', w: 4 },              // dropped
    'garbage',
  ] }, REG);
  assert.deepEqual(Object.keys(l), ['version', 'widgets']);
  assert.equal(l.widgets.length, 4);
  assert.equal(l.widgets[0].w, 6);
  assert.notEqual(l.widgets[1].id, 'a');
  assert.equal(new Set(l.widgets.map((w) => w.id)).size, 4);
  assert.equal(l.widgets[2].h, 3);
  assert.equal(l.widgets[2].settings.metric, 'mem');
  assert.deepEqual(l.widgets[3], { id: 'f', type: 'future-widget', w: 12, h: 2, settings: { any: [1] } });
  assert.equal(validateLayout({ version: 9, widgets: [] }, REG), null);
  const many = validateLayout({ version: 1, widgets: Array.from({ length: 80 }, (_, i) => W('w' + i, 4)) }, REG);
  assert.equal(many.widgets.length, MAX_WIDGETS);
});

test('validateLayout is idempotent', () => {
  const l = validateLayout({ version: 1, widgets: [W('a', 4), { id: 'c', type: 'chart', w: 4 }] }, REG);
  assert.ok(sameLayout(validateLayout(l, REG), l));
  assert.equal(l.widgets[1].h, 2, 'default height filled in');
});

test('default layout is the classic overview, full width, in order', () => {
  const d = defaultLayout(REG);
  assert.deepEqual(d.widgets.map((w) => w.type), ['status', 'today', 'alerts', 'checks', 'hosts', 'charts']);
  assert.ok(d.widgets.every((w) => w.w === 12));
  assert.equal(new Set(d.widgets.map((w) => w.id)).size, 6);
});

test('makeWidget / newId give unique ids and schema defaults', () => {
  const ws = [W('w1', 4), W('w3', 4)];
  assert.equal(newId(ws), 'w4');
  const c = makeWidget(REG.get('chart'), ws, { host: 'beta' });
  assert.equal(c.id, 'w4');
  assert.deepEqual([c.w, c.h, c.settings.host, c.settings.metric], [6, 2, 'beta', 'cpu']);
});

test('spanAt: desktop keeps, tablet halves small widgets, phone is one column', () => {
  assert.deepEqual([3, 4, 6, 8, 12].map((w) => spanAt(w, 12)), [3, 4, 6, 8, 12]);
  assert.deepEqual([3, 4, 6, 8, 12].map((w) => spanAt(w, 6)), [3, 3, 6, 6, 6]);
  assert.deepEqual([3, 12].map((w) => spanAt(w, 1)), [1, 1]);
});

test('place mirrors CSS sparse auto-placement', () => {
  assert.deepEqual(place([12, 6, 6, 4, 4, 8, 3], 12), [
    { row: 0, col: 0, span: 12 },
    { row: 1, col: 0, span: 6 }, { row: 1, col: 6, span: 6 },
    { row: 2, col: 0, span: 4 }, { row: 2, col: 4, span: 4 },
    { row: 3, col: 0, span: 8 }, { row: 3, col: 8, span: 3 },
  ]);
  assert.deepEqual(place([3, 3, 3], 1).map((p) => p.row), [0, 1, 2]);
  assert.deepEqual(place([20], 12), [{ row: 0, col: 0, span: 12 }]);
});

test('moveTo / reorder', () => {
  const l = [W('a', 4), W('b', 4), W('c', 4)];
  assert.equal(ids(moveTo(l, 0, 2)), 'b,c,a');
  assert.equal(ids(moveTo(l, 2, 0)), 'c,a,b');
  assert.equal(ids(moveTo(l, 5, 0)), 'a,b,c');
  assert.equal(ids(reorder(l, ['c', 'zz', 'a'])), 'c,a,b', 'unknown ignored, missing appended');
});

test('moveDir left/right swap neighbours and stop at the ends', () => {
  const l = [W('a', 4), W('b', 4), W('c', 4)];
  assert.equal(ids(moveDir(l, 'b', 'left')), 'b,a,c');
  assert.equal(ids(moveDir(l, 'b', 'right')), 'a,c,b');
  assert.equal(moveDir(l, 'a', 'left'), l);
  assert.equal(moveDir(l, 'c', 'right'), l);
  assert.equal(moveDir(l, 'nope', 'right'), l);
});

test('moveDir up/down follow the rows of the grid', () => {
  // rows: [a12] [b6 c6] [d6 e6]
  const l = [W('a', 12), W('b', 6), W('c', 6), W('d', 6), W('e', 6)];
  assert.equal(ids(moveDir(l, 'e', 'up')), 'a,b,e,c,d', 'e goes before c (above it)');
  assert.equal(ids(moveDir(l, 'b', 'down')), 'a,c,d,b,e', 'b goes after d (below it)');
  assert.equal(ids(moveDir(l, 'b', 'up')), 'b,a,c,d,e');
  assert.equal(moveDir(l, 'a', 'up'), l, 'nothing above the first row');
  assert.equal(ids(moveDir(l, 'd', 'down')), 'a,b,c,e,d', 'down from the last row: becomes last');
  // On a phone (1 column) up/down are earlier/later.
  assert.equal(ids(moveDir(l, 'c', 'up', 1)), 'a,c,b,d,e');
  // On a tablet (6 columns) small widgets pair up: rows [a] [b] [c] [x y] → x up lands before c.
  const t = [W('a', 12), W('b', 6), W('c', 6), W('x', 4), W('y', 4)];
  assert.equal(ids(moveDir(t, 'y', 'up', 6)), 'a,b,y,c,x');
});

test('resize snaps to the widget sizes; unknown widgets are left alone', () => {
  const l = [{ id: 'c', type: 'chart', w: 6, h: 2, settings: {} }, { id: 'f', type: 'future', w: 5, settings: {} }];
  const r = resize(l, 'c', { w: 7, h: 1 }, REG);
  assert.deepEqual([r[0].w, r[0].h], [8, 1]);
  assert.equal(resize(l, 'f', { w: 12 }, REG)[1].w, 5);
  assert.equal(resize(l, 'c', { h: 3 }, REG)[0].w, 6);
});

test('removeWidget and setSettings', () => {
  const l = [{ id: 'c', type: 'chart', w: 6, h: 2, settings: normSettings(REG.get('chart'), {}) }, W('a', 4)];
  assert.equal(ids(removeWidget(l, 'c')), 'a');
  const s = setSettings(l, 'c', { metric: 'mem', rows: 0 }, REG);
  assert.deepEqual([s[0].settings.metric, s[0].settings.rows, s[0].settings.host], ['mem', 1, '']);
  assert.equal(l[0].settings.metric, 'cpu', 'input not mutated');
});

// ---- discovering widgets ----
const TYPES = ['status', 'today', 'alerts', 'checks', 'hosts', 'charts', 'chart'];

test('newWidgetTypes: first load without a saved layout seeds the whole registry, nothing is new', () => {
  const r = newWidgetTypes({ registry: TYPES, onBoard: [], seen: null, hasSaved: false });
  assert.deepEqual(r.fresh, []);
  assert.deepEqual(r.seed, TYPES);
});

test('newWidgetTypes: a saved layout and no seen list makes everything off the board new once', () => {
  const r = newWidgetTypes({ registry: TYPES, onBoard: ['status', 'hosts'], seen: null, hasSaved: true });
  assert.deepEqual(r.fresh, ['today', 'alerts', 'checks', 'charts', 'chart']);
  assert.equal(r.seed, null);
});

test('newWidgetTypes: seen and on-board types are not new; a type added later is', () => {
  const seen = markSeen(null, ['today', 'alerts']);
  assert.deepEqual(newWidgetTypes({ registry: TYPES, onBoard: ['status', 'checks', 'hosts', 'charts'], seen, hasSaved: true }).fresh, ['chart']);
  assert.deepEqual(newWidgetTypes({ registry: [...TYPES, 'temps'], onBoard: TYPES, seen: TYPES, hasSaved: true }).fresh, ['temps']);
  assert.deepEqual(newWidgetTypes({ registry: TYPES, onBoard: [], seen: TYPES, hasSaved: true }).fresh, []);
  assert.deepEqual(newWidgetTypes({ registry: TYPES, onBoard: [], seen: [], hasSaved: false }).fresh, TYPES, 'an empty seen list is not "never seen"');
});

test('markSeen: union without duplicates, tolerant of junk', () => {
  assert.deepEqual(markSeen(['a', 'b'], ['b', 'c']), ['a', 'b', 'c']);
  assert.deepEqual(markSeen(undefined, ['x']), ['x']);
});

test('addWidgets appends one widget per known type with unique ids and skips unknown ones', () => {
  const base = { version: 1, widgets: [{ ...makeWidget(REG.get('status'), []), w: 12 }] };
  const out = addWidgets(base, ['today', 'nope', 'chart', 'today'], REG);
  assert.deepEqual(out.widgets.map((w) => w.type), ['status', 'today', 'chart', 'today']);
  assert.equal(new Set(out.widgets.map((w) => w.id)).size, 4);
  assert.equal(base.widgets.length, 1, 'input untouched');
  const withInit = addWidgets(base, ['chart'], new Map([['chart', { ...REG.get('chart'), init: () => ({ host: 'beta' }) }]]), {});
  assert.equal(withInit.widgets[1].settings.host, 'beta');
});

test('categories: unknown goes to other, note is manual', () => {
  assert.equal(categoryOf('temps'), 'hardware');
  assert.equal(categoryOf('whatever'), 'other');
  assert.ok(CATEGORIES.includes(categoryOf('note')));
  assert.ok(isManual('note') && !isManual('today'));
});
