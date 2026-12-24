// Memory detail: available/swap/PSI/top processes on the host page and in the alert inspector,
// hints for the oom/mempressure/mlock alerts, and no live-looking memory data for offline hosts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang, eventMsg } from '../lib/i18n.js';
import { emptyHist } from '../lib/store.js';
import { memInfo, unitName, psiLevel, swapLevel } from '../lib/mem.js';
import { memSection } from '../components/mem.js';
import { render as hostPage } from '../pages/host.js';
import { resolve, renderInspector } from '../components/inspect.js';
import { hintFor } from '../lib/hints.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', idd);
setLang('en');

const NOW = new Date(2026, 11, 11, 16, 0, 0).getTime();
const PROCS = [
  { pid: 10, name: 'llama-server', user: 'nmd', rss: 12.3e9, unit: 'nmd' },
  { pid: 11, name: 'python', user: 'root', rss: 8.9e9, unit: 'docker:3f2a9c1b7d2e' },
];
const M = { ts: NOW - 1000, cpu: 20, cores: 12, load1: 3, load5: 3, load15: 3, memTotal: 62e9, memUsed: 59e9, memAvailable: 3e9,
  swapTotal: 2e9, swapUsed: 1.94e9, mlocked: 11.5e9, shmem: 1e9, oomKills: 2, psi: { memSome: 40, memFull: 33.5, cpuSome: 2, ioSome: 12 },
  topProcs: PROCS, diskTotal: 1e12, diskUsed: 1e11, ifaces: [], gpus: [], defIface: 'eth0' };
const INV = { containers: [{ id: '3f2a9c1b7d2e4f5a', name: '/voicestudio', state: 'running' }] };
const host = (o = {}) => ({ name: 'atlas', metrics: M, state: { os: 'Ubuntu' }, inv: INV, lastSeen: NOW - 1000, online: true, hist: emptyHist(), flaps: {}, ...o });
const stateOf = (h, alerts = []) => ({ now: NOW, version: '', hosts: { [h.name]: h }, events: [], alerts, link: 'open' });

test('memInfo: available, swap, PSI and procs with container names', () => {
  const i = memInfo(host());
  assert.equal(i.avail, 3e9);
  assert.equal(Math.round(i.swapP), 97);
  assert.equal(i.psi.memFull, 33.5);
  assert.equal(i.oomKills, 2);
  assert.deepEqual(i.procs.map((p) => p.unit), ['nmd', 'voicestudio']);
  // old agent: no memAvailable / psi / procs
  const o = memInfo(host({ metrics: { memTotal: 100, memUsed: 40 } }));
  assert.equal(o.avail, 60);
  assert.equal(o.psi, null);
  assert.deepEqual(o.procs, []);
  assert.equal(memInfo(host({ metrics: null })), null);
  assert.equal(unitName('docker:abc', null), 'docker:abc');
  assert.equal(unitName('', INV), '');
});

test('levels: PSI and swap with little available', () => {
  assert.deepEqual([psiLevel(4), psiLevel(10), psiLevel(30), psiLevel(undefined)], ['', 'warn', 'crit', '']);
  assert.equal(swapLevel(memInfo(host())), 'crit');
  assert.equal(swapLevel(memInfo(host({ metrics: { ...M, memAvailable: 20e9 } }))), '');
  assert.equal(swapLevel(memInfo(host({ metrics: { ...M, swapTotal: 0, swapUsed: 0 } }))), '');
});

test('host page: memory card with PSI and top processes for a live host', () => {
  const html = String(hostPage(stateOf(host()), { name: 'atlas' }));
  assert.ok(html.includes('data-key="mem"'));
  assert.ok(html.includes('Memory stall (PSI)'));
  assert.match(html, /some 40% · full 34%/);
  assert.match(html, /<b class="crit">some 40%/);
  assert.ok(html.includes('llama-server') && html.includes('voicestudio'));
  assert.ok(html.includes('12 GB'));
  assert.ok(html.includes('Locked (mlock)'));
  // no procs attached: an explanation instead of an empty table
  const calm = String(memSection(host({ metrics: { ...M, topProcs: [] } })));
  assert.ok(calm.includes('while memory is tight'));
  assert.ok(!calm.includes('<table'));
});

test('offline host: no memory card, no process list in the inspector', () => {
  const off = host({ lastSeen: NOW - 3600000, online: false });
  const s = stateOf(off, [{ id: 'atlas/mem', sev: 'warn', host: 'atlas', title: 'High memory', detail: '95.2%', since: NOW - 4000000 }]);
  const html = String(hostPage(s, { name: 'atlas' }));
  assert.ok(!html.includes('data-key="mem"'));
  assert.ok(!html.includes('llama-server'));
  const ins = String(renderInspector(s, resolve(s, 'al|atlas/mem', null, {})));
  assert.ok(!ins.includes('llama-server'));
});

test('inspector: memory alerts of a live host list the top processes', () => {
  const alerts = [
    { id: 'atlas/mempressure', sev: 'crit', host: 'atlas', title: 'Memory pressure', detail: 'PSI full 34%', since: NOW - 60000 },
    { id: 'atlas/units', sev: 'warn', host: 'atlas', title: '1 systemd unit failed', detail: 'x.service', since: NOW - 60000 },
  ];
  const s = stateOf(host(), alerts);
  const a = String(renderInspector(s, resolve(s, 'al|atlas/mempressure', null, {})));
  assert.ok(a.includes('Top processes by memory') && a.includes('llama-server'));
  assert.ok(a.includes('set a memory limit'), 'hint text');
  const u = String(renderInspector(s, resolve(s, 'al|atlas/units', null, {})));
  assert.ok(!u.includes('llama-server'));
});

test('hints for oom, mempressure and mlock', () => {
  for (const k of ['oom', 'mempressure', 'mlock']) {
    const hnt = hintFor({ id: 'atlas/' + k });
    assert.ok(hnt, k);
    assert.ok(en[hnt.why] && en[hnt.fix] && idd[hnt.why] && idd[hnt.fix], k);
    assert.ok(!/\b(rm|restart|kill|reboot|stop|start|enable|disable)\b/.test(hnt.cmd), hnt.cmd);
  }
  assert.ok(en['hint.oom.fix'].includes('memory limit'));
});

test('kernel.oom events name the victim when the classifier found it', () => {
  const ev = { code: 'kernel.oom', msg: 'Out of memory: Killed process 4242 (python3) ...', params: { proc: 'python3', pid: '4242' } };
  assert.equal(eventMsg(ev), 'Out of memory: the kernel killed python3 (PID 4242)');
  assert.equal(eventMsg({ code: 'kernel.oom', msg: 'x invoked oom-killer' }), 'Out of memory: the kernel killed a process');
});
