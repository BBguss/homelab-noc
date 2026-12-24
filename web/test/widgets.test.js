import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { WIDGETS, WIDGET_LIST, register } from '../widgets/index.js';
import { normSettings, makeWidget, defaultLayout } from '../lib/layout.js';
import { render, _setSavedLayout } from '../pages/overview.js';
import { pickAlerts } from '../widgets/alerts.js';
import { logEvents } from '../widgets/log.js';
import { serviceProblems } from '../widgets/services.js';
import { containerRows } from '../widgets/containers.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const M = { ts: NOW, cpu: 42, cores: 4, load1: 0.5, memTotal: 100, memUsed: 50, diskTotal: 100, diskUsed: 90,
  uptime: 100, netRx: 5, netTx: 6, ifaces: [{ name: 'eth0', up: true }], defIface: 'eth0', gpus: [] };
const H = { ts: [], cpu: [], mem: [], load1: [], rx: [], tx: [], gutil: [], gtemp: [], gmem: [] };
const INV = {
  containers: [
    { id: '1', name: 'web', state: 'running', status: 'Up', cpu: 1, mem: 1e6, restarts: 0, started: NOW - 60000 },
    { id: '2', name: 'db', state: 'restarting', status: 'Restarting', cpu: 0, mem: 0, restarts: 9 },
  ],
  units: [{ name: 'bad.service', active: 'failed', sub: 'failed', since: NOW, restarts: 0 }],
  reach: [{ id: 'internet', target: '192.0.2.1', kind: 'icmp', ok: true, ms: 12, err: '', fails: 0 }],
  mounts: [{ path: '/', dev: '/dev/sda1', fs: 'ext4', total: 100, used: 90, net: false }],
};
const snap = {
  version: 'v', now: NOW,
  hosts: [
    { name: 'alpha', metrics: M, state: { failedUnits: [], pm2: [{ name: 'api', status: 'errored' }] }, inv: INV, lastSeen: NOW, online: true, hist: H },
    { name: 'beta', metrics: null, state: null, lastSeen: 0, online: false, hist: H },
  ],
  events: [
    { id: 'e1', ts: NOW - 1000, code: 'unit.failed', host: 'alpha', sev: 'warn', msg: 'unit failed' },
    { id: 'e2', ts: NOW - 2000, host: 'beta', sev: 'info', msg: 'hello <b>' },
  ],
  alerts: [
    { id: 'alpha/units', host: 'alpha', sev: 'crit', title: 'Units', detail: 'd', since: NOW - 5000 },
    { id: 'beta/x', host: 'beta', sev: 'warn', title: 'Beta warn', detail: '', since: NOW - 4000 },
  ],
};
const store = createStore();
store.dispatch({ type: 'snapshot', snap });
const st = store.get();
const ctx = (w) => ({ id: 'w1', w: w.size, h: w.height, editing: false });

test('every widget is registered with i18n title + description in en and id', () => {
  assert.ok(WIDGET_LIST.length >= 14);
  for (const d of WIDGET_LIST) {
    assert.equal(WIDGETS.get(d.type), d);
    for (const k of [d.title, d.desc, ...(d.settings || []).map((f) => f.label), ...(d.settings || []).flatMap((f) => (f.options || []).map((o) => o.label))]) {
      assert.ok(k in en, d.type + ': en missing ' + k);
      assert.ok(k in idd, d.type + ': id missing ' + k);
    }
  }
});

test('register rejects bad definitions and duplicates', () => {
  assert.throws(() => register({ type: 'status', sizes: [12], size: 12, render() {} }), /duplicate/);
  assert.throws(() => register({ type: 'x y', sizes: [12], size: 12, render() {} }), /bad type/);
  assert.throws(() => register({ type: 'zz1', sizes: [6, 4], size: 6, render() {} }), /bad sizes/);
  assert.throws(() => register({ type: 'zz2', sizes: [6], size: 6, heights: [1, 9], height: 1, render() {} }), /bad heights/);
  assert.throws(() => register({ type: 'zz3', sizes: [6], size: 6 }), /no render/);
});

test('every widget renders with data, with no hosts, and for a host that is gone', () => {
  const empty = createStore().get();
  for (const d of WIDGET_LIST) {
    for (const [state, s] of [[st, {}], [empty, {}], [st, { host: 'ghost', hosts: ['ghost'] }]]) {
      const out = String(d.render(state, normSettings(d, s), ctx(d)));
      assert.ok(out.length > 20, d.type);
      assert.ok(!out.includes('undefined') && !out.includes('NaN'), d.type + ': ' + out.slice(0, 300));
    }
    if ((d.settings || []).some((f) => f.key === 'host' && f.allowAll)) {
      const out = String(d.render(st, normSettings(d, { host: 'ghost' }), ctx(d)));
      assert.ok(out.includes('Host “ghost” is not reporting'), d.type);
    }
  }
});

test('alerts widget: host and severity filter, row cap, crit first', () => {
  assert.deepEqual(pickAlerts(st, { host: '', min: 'all', rows: 50 }).map((a) => a.id), ['alpha/units', 'beta/x']);
  assert.deepEqual(pickAlerts(st, { host: 'beta', min: 'all', rows: 50 }).map((a) => a.id), ['beta/x']);
  assert.deepEqual(pickAlerts(st, { host: '', min: 'crit', rows: 50 }).map((a) => a.id), ['alpha/units']);
  assert.equal(pickAlerts(st, { host: '', min: 'all', rows: 1 }).length, 1);
  const o = String(WIDGETS.get('alerts').render(st, normSettings(WIDGETS.get('alerts'), { host: 'beta', min: 'crit' }), ctx({})));
  assert.ok(o.includes('No alerts match'));
});

test('log widget filters by host and severity; text is escaped', () => {
  assert.deepEqual(logEvents(st, { host: 'beta', min: 'info', rows: 10 }).map((e) => e.id), ['e2']);
  assert.deepEqual(logEvents(st, { host: '', min: 'warn', rows: 10 }).map((e) => e.id), ['e1']);
  const o = String(WIDGETS.get('log').render(st, normSettings(WIDGETS.get('log'), {}), { id: 'w9', h: 1 }));
  assert.ok(o.includes('hello &lt;b&gt;') && !o.includes('hello <b>'));
  assert.ok(o.includes('max-height:220px'));
});

test('services / containers widgets list problems first', () => {
  const ps = serviceProblems(st.hosts ? Object.values(st.hosts) : []);
  assert.deepEqual(ps.map((p) => p.what + ':' + p.name), ['systemd:bad.service', 'pm2:api', 'docker:db']);
  assert.deepEqual(containerRows([st.hosts.alpha], 'all').map((c) => c.name), ['db', 'web']);
  assert.deepEqual(containerRows([st.hosts.alpha], 'problems').map((c) => c.name), ['db']);
});

test('note widget is plain text: markup escaped, line breaks kept', () => {
  const d = WIDGETS.get('note');
  const o = String(d.render(st, normSettings(d, { title: '<i>T</i>', text: 'a\n<script>alert(1)</script>' }), ctx(d)));
  assert.ok(!o.includes('<script>') && !o.includes('<i>T'));
  assert.ok(o.includes('&lt;script&gt;') && o.includes('a\n&lt;'));
  assert.equal(normSettings(d, { text: 'x'.repeat(5000) }).text.length, 2000);
});

test('host card widget picks a free host and links to it', () => {
  const d = WIDGETS.get('host');
  const layout = { widgets: [{ id: 'w1', type: 'host', w: 4, settings: { host: 'alpha' } }] };
  assert.deepEqual(d.init(st, layout), { host: 'beta' });
  const o = String(d.render(st, { host: 'alpha' }, ctx(d)));
  assert.ok(o.includes('#host/alpha') && o.includes('class="meter"'));
  assert.ok(String(d.render(st, { host: '' }, ctx(d))).includes('Choose a host'));
});

test('chart widgets emit unique chart slots per widget and configuration', () => {
  const d = WIDGETS.get('chart');
  const a = String(d.render(st, normSettings(d, { host: 'alpha', metric: 'mem', range: '1h' }), { id: 'w1', h: 3 }));
  assert.match(a, /data-keep="wch-w1-mem-alpha-1h-3" data-metric="mem" data-host="alpha" data-range="1h" data-height="240"/);
  const b = String(d.render(st, normSettings(d, {}), { id: 'w2', h: 2 }));
  assert.match(b, /data-keep="wch-w2-cpu--shared-2"[^>]*data-range=""/);
});

test('overview renders a saved layout: order, sizes, unknown widget kept as unavailable', () => {
  _setSavedLayout({ version: 1, widgets: [
    { id: 'n1', type: 'note', w: 4, settings: { text: 'hello' } },
    { id: 'f1', type: 'from-the-future', w: 6, settings: {} },
    { id: 'c1', type: 'checks', w: 8 },
  ] });
  const o = String(render(st, {}));
  const pos = ['data-wid="n1"', 'data-wid="f1"', 'data-wid="c1"'].map((k) => o.indexOf(k));
  assert.ok(pos.every((i) => i >= 0));
  assert.deepEqual([...pos].sort((a, b) => a - b), pos);
  assert.ok(o.includes('--w:4;--wt:3') && o.includes('--w:8;--wt:6'));
  assert.ok(o.includes('Unavailable widget') && o.includes('from-the-future'));
  assert.ok(o.includes('data-wact="edit"'), 'customize button');
  assert.ok(!o.includes('class="card summary'), 'only the saved widgets');
  _setSavedLayout(null);
  const d = String(render(st, {}));
  assert.equal((d.match(/class="wg"/g) || []).length, defaultLayout(WIDGETS).widgets.length);
});

test('every widget can be added and rendered in the overview', () => {
  const widgets = [];
  for (const d of WIDGET_LIST) widgets.push(makeWidget(d, widgets, d.init ? d.init(st, { widgets }) : {}));
  _setSavedLayout({ version: 1, widgets });
  const o = String(render(st, {}));
  assert.equal((o.match(/class="wg"/g) || []).length, WIDGET_LIST.length);
  assert.ok(!o.includes('Unavailable widget'));
  _setSavedLayout(null);
});
