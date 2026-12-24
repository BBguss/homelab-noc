import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { render as renderHosts } from '../pages/hosts.js';
import { render as renderHost, title } from '../pages/host.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const M = { ts: NOW, cpu: 42, cores: 4, load1: 0.5, load5: 0.4, load15: 0.3, memTotal: 100e9, memUsed: 50e9, swapTotal: 8e9, swapUsed: 1e9,
  diskTotal: 100e9, diskUsed: 40e9, uptime: 100000, cpuTemp: 51, netRx: 5, netTx: 6,
  ifaces: [{ name: 'eth0', up: true, kind: 'ethernet', rx: 1, tx: 2 }], defIface: 'eth0', wifi: { iface: 'wlan0', quality: 70, signal: -55 },
  gpus: [{ index: 0, name: 'GTX 1070 Test', util: 30, memUsed: 2048, memTotal: 8192, temp: 60, power: 80 }] };
const H = { ts: [], cpu: [], mem: [], load1: [], rx: [], tx: [], gutil: [], gtemp: [], gmem: [] };
const ST = { os: 'Ubuntu 24.04', kernel: '6.8', failedUnits: ['bad-unit.service'], pm2: [{ name: 'a', status: 'online' }, { name: 'b', status: 'errored' }], sessions: [{ user: 'u' }], agentVer: '1.2.3' };
const snap = {
  version: 'v', now: NOW,
  hosts: [
    { name: 'atlas', metrics: M, state: ST, lastSeen: NOW, online: true, hist: H },
    { name: 'a b/c', metrics: null, state: null, lastSeen: 0, online: false, hist: H },
  ],
  events: [{ id: 'e1', ts: NOW - 1000, code: 'unit.failed', host: 'atlas', sev: 'warn' }, { id: 'e2', ts: NOW, code: 'x', host: 'other', sev: 'warn' }],
  alerts: [{ id: 'k/1', host: 'atlas', sev: 'warn', title: '<b>bad</b>', detail: 'd', since: NOW - 5000 }],
};
const store = createStore();
store.dispatch({ type: 'snapshot', snap });
const st = store.get();

test('hosts: card per host, encoded links, offline class', () => {
  const out = String(renderHosts(st, {}));
  assert.equal(out.split('class="card hostcard').length - 1, 2);
  assert.ok(out.includes('#host/atlas'));
  assert.ok(out.includes('#host/a%20b%2Fc'));
  const cards = out.split('<article').slice(1);
  const off = cards.find((c) => c.includes('#host/a%20b%2Fc'));
  const on = cards.find((c) => c.includes('#host/atlas'));
  assert.match(off, /^ class="card hostcard offline"/);
  assert.doesNotMatch(on, /^ class="card hostcard[^"]*offline/);
});
test('hosts: empty state', () => {
  const s = createStore();
  assert.ok(String(renderHosts(s.get(), {})).includes('No hosts have reported'));
});
test('host detail shows gpu, failed unit, escaped alert', () => {
  const out = String(renderHost(st, { name: 'atlas' }));
  assert.ok(out.includes('GTX 1070 Test'));
  assert.ok(out.includes('bad-unit.service'));
  assert.ok(out.includes('&lt;b&gt;bad'));
  assert.ok(!out.includes('<b>bad'));
  assert.ok(out.includes('#events?host=atlas'));
  assert.ok(out.includes('Ubuntu 24.04') && out.includes('1.2.3'));
  for (const c of ['cpu', 'mem', 'net', 'gpu']) assert.ok(out.includes('data-keep="ch-' + c + '"'), c);
  assert.ok(!out.includes('other'));
});
test('host detail: unknown host and title', () => {
  const out = String(renderHost(st, { name: 'nope' }));
  assert.ok(out.includes('Unknown host'));
  assert.ok(out.includes('href="#hosts"'));
  assert.equal(title(st, { name: 'atlas' }), 'atlas');
});
test('host detail: never-reported host says so, no KPI cards, no last-data values', () => {
  const out = String(renderHost(st, { name: 'a b/c' }));
  assert.ok(out.includes('Never reported'));
  assert.ok(out.includes('class="sev crit offpill"'));
  assert.ok(out.includes('This host has not sent any data yet.'));
  assert.ok(!out.includes('class="card kpi"'));
  assert.ok(!out.includes('class="hwsec stale'));
});
test('unknown host: inherited keys are not hosts', () => {
  assert.ok(String(renderHost(st, { name: 'constructor' })).includes('Unknown host'));
  assert.equal(title(st, { name: 'nope' }), 'nope');
});
test('offline host with cached metrics shows an offline banner on detail and card', () => {
  const s = createStore();
  s.dispatch({ type: 'snapshot', snap: { ...snap, hosts: [{ name: 'old', metrics: M, state: ST, lastSeen: NOW - 120000, online: false, hist: H }] } });
  const d = String(renderHost(s.get(), { name: 'old' }));
  assert.ok(d.includes('offbanner') && d.includes('Offline — not reporting since 11:58 (2 m ago)'), d.slice(0, 600));
  assert.ok(String(renderHosts(s.get(), {})).includes('2 m ago'));
});
test('recent events capped at 8 and only this host', () => {
  const s = createStore();
  const evs = Array.from({ length: 30 }, (_, i) => ({ id: 'x' + i, ts: NOW - i * 1000, code: 'unit.failed', host: 'atlas', sev: 'warn' }));
  s.dispatch({ type: 'snapshot', snap: { ...snap, events: evs } });
  const out = String(renderHost(s.get(), { name: 'atlas' }));
  const sec = out.split('href="#events?host=atlas"')[1].split('</section>')[0];
  const tbody = sec.slice(sec.indexOf('<tbody>'));
  assert.equal(tbody.split('<tr').length - 1, 8);
});
test('host detail: the events link is labelled as events, not alerts', () => {
  const out = String(renderHost(st, { name: 'atlas' }));
  const link = out.split('href="#events?host=atlas"')[1].split('</a>')[0];
  assert.ok(link.includes('All events'), link);
});
test('host detail: GPU memory is reported in MiB (nvidia-smi) and shown in bytes units', () => {
  const out = String(renderHost(st, { name: 'atlas' }));
  assert.ok(out.includes('2.1 GB / 8.6 GB'), out.match(/vram[\s\S]{0,300}/)?.[0]);
});

test('host events: newest first by ts even after a repeat-count update moves an old event to the front', () => {
  const s = createStore();
  const ev = (id, ts, msg) => ({ id, ts, host: 'atlas', sev: 'info', msg });
  s.dispatch({ type: 'snapshot', snap: { ...snap, events: [ev('old', NOW - 3600e3, 'OLDMSG'), ev('mid', NOW - 600e3, 'MIDMSG'), ev('new', NOW - 60e3, 'NEWMSG')] } });
  s.dispatch({ type: 'event', ev: { ...ev('old', NOW - 3600e3, 'OLDMSG'), count: 5, last: NOW } });
  assert.equal(s.get().events[0].id, 'old', 'the store puts the updated event first');
  const html = String(renderHost(s.get(), { name: 'atlas' }));
  const pos = ['NEWMSG', 'MIDMSG', 'OLDMSG'].map((m) => html.indexOf(m));
  assert.ok(pos.every((p) => p > 0), String(pos));
  assert.ok(pos[0] < pos[1] && pos[1] < pos[2], String(pos));
});

test('OS badge on the hosts list and host page, none for older agents', () => {
  const s2 = createStore();
  const mk = (name, state) => ({ name, metrics: M, state: { ...ST, ...state }, lastSeen: NOW, online: true, hist: H });
  s2.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, events: [], alerts: [], hosts: [
    mk('mac1', { platform: 'darwin', arch: 'arm64' }), mk('win1', { platform: 'windows', arch: 'amd64' }), mk('old1', {}),
  ] } });
  const list = String(renderHosts(s2.get(), {}));
  const card = (n) => list.split('<article').find((c) => c.includes('#host/' + n));
  assert.ok(card('mac1').includes('class="sev muted osb"') && card('mac1').includes('macOS <span class="osa">arm64</span>'));
  assert.ok(card('win1').includes('Windows <span class="osa">amd64</span>'));
  assert.ok(!card('old1').includes('osb'));
  const page = String(renderHost(s2.get(), { name: 'mac1' }));
  assert.ok(page.includes('class="sev muted osb"') && page.includes('macOS'));
});
