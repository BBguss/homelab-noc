import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { render } from '../pages/overview.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const M = { ts: NOW, cpu: 42, cores: 4, load1: 0.5, memTotal: 100, memUsed: 50, diskTotal: 100, diskUsed: 40,
  uptime: 100, netRx: 5, netTx: 6, ifaces: [{ name: 'eth0', up: true }], defIface: 'eth0', gpus: [] };
const H = { ts: [], cpu: [], mem: [], load1: [], rx: [], tx: [], gutil: [], gtemp: [], gmem: [] };
const snap = {
  version: 'v', now: NOW,
  hosts: [
    { name: 'alpha', metrics: M, state: { failedUnits: [], pm2: [] }, lastSeen: NOW, online: true, hist: H },
    { name: 'beta', metrics: null, state: null, lastSeen: 0, online: false, hist: H },
  ],
  events: [{ id: 'e1', ts: NOW - 1000, code: 'unit.failed', host: 'alpha', sev: 'warn' }],
  alerts: [{ id: 'alpha/units', host: 'alpha', sev: 'crit', title: '<img src=x onerror=1>', detail: 'd', since: NOW - 5000 }],
};
const store = createStore();
store.dispatch({ type: 'snapshot', snap });
const out = String(render(store.get(), {}));

test('sections appear in order', () => {
  const idx = ['class="card summary', 'class="arow', 'data-check=', '<table', 'class="charts"'].map((s) => out.indexOf(s));
  assert.ok(idx.every((i) => i >= 0), String(idx));
  assert.deepEqual([...idx].sort((a, b) => a - b), idx);
});
test('8 check tiles', () => assert.equal(out.split('data-check=').length - 1, 8));
test('no paragraphs, no raw hostile markup', () => {
  assert.ok(!/<p[\s>]/.test(out));
  assert.ok(!out.includes('<img src=x'));
  assert.ok(out.includes('&lt;img'));
});
test('offline host shows dash and rows link to hosts', () => {
  assert.ok(out.includes('—'));
  assert.ok(out.includes('#host/alpha') && out.includes('#host/beta'));
  const beta = out.slice(out.indexOf('#host/beta'));
  assert.ok(beta.slice(0, beta.indexOf('</tr>')).includes('—'));
});
test('empty alerts shows empty state; gpu chart hidden without gpus', () => {
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { ...snap, alerts: [] } });
  const o = String(render(s.get(), {}));
  assert.ok(o.includes('No active alerts'));
  assert.match(o, /<figure class="ch" hidden[^>]*>[^]*?data-metric="gpu"/);
});

test('alerts sorted crit first then by since; tiles carry focus keys', () => {
  const s = createStore();
  const al = (id, sev, since) => ({ id, host: 'alpha', sev, title: 'T-' + id, detail: '', since });
  s.dispatch({ type: 'snapshot', snap: { ...snap, alerts: [al('w1', 'warn', 1), al('c2', 'crit', 200), al('c1', 'crit', 100)] } });
  const o = String(render(s.get(), {}));
  const pos = ['T-c1', 'T-c2', 'T-w1'].map((k) => o.indexOf(k));
  assert.ok(pos.every((i) => i >= 0));
  assert.deepEqual([...pos].sort((a, b) => a - b), pos);
  assert.ok(o.includes('data-key="chk-ssh"') && o.includes('data-key="rng-5m"') && o.includes('data-key="tile-crit"'));
});
test('events-today tile counts only today', () => {
  const s = createStore();
  const day = 86400000;
  const evs = [{ id: 'a', ts: NOW - 1000 }, { id: 'b', ts: NOW - 2000 }, { id: 'c', ts: NOW - 2 * day }];
  s.dispatch({ type: 'snapshot', snap: { ...snap, events: evs } });
  assert.match(String(render(s.get(), {})), /data-key="tile-events"[^>]*><span class="tn">2<\/span>/);
});
test('gpu present: figure visible, column shows max util', () => {
  const s = createStore();
  const m = { ...M, gpus: [{ util: 30, temp: 50, memUsed: 1, memTotal: 4 }, { util: 77, temp: 60, memUsed: 1, memTotal: 4 }] };
  s.dispatch({ type: 'snapshot', snap: { ...snap, hosts: [{ ...snap.hosts[0], metrics: m }, snap.hosts[1]] } });
  const o = String(render(s.get(), {}));
  assert.ok(/<figure class="ch"><figcaption>GPU utilization/.test(o));
  assert.ok(/<figure class="ch" hidden><figcaption>Memory/.test(o), 'memory chart gives way to the GPU charts');
  assert.ok(o.includes('30 / 77%'));
});
test('check sublines: empty detail renders no subline, thresholds read once', () => {
  // pm2/tailscale/links have no detail here: no "On " / "Seen from " stubs. An active alert about
  // units is named in its row, although the last reading lists no failed unit.
  const units = out.split('data-key="chk-units"')[1].split('</a>')[0];
  assert.ok(units.includes('class="st crit"') && units.includes('&lt;img src=x onerror=1&gt;'), units);
  for (const k of ['pm2', 'tailscale', 'links']) {
    const tile = out.split('data-key="chk-' + k + '"')[1].split('</a>')[0];
    assert.ok(!tile.includes('class="ms"'), k + ': ' + tile);
  }
  const disk = out.split('data-key="chk-disk"')[1].split('</a>')[0];
  assert.ok(disk.includes('unknown on alpha') && disk.includes('cv muted'), disk); // its agent reports no disk status
  const mem = out.split('data-key="chk-mem"')[1].split('</a>')[0];
  assert.ok(mem.includes('At or above 90%') && !mem.includes('≥'), mem);
});
