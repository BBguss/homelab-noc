import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { SOURCES, GROUPS, hostCoverage, coverageSummary, coverageOf, fixFor, installCmd } from '../lib/coverage.js';
import { render, inspect } from '../pages/coverage.js';

const read = (l) => JSON.parse(fs.readFileSync(new URL(`../i18n/${l}.json`, import.meta.url), 'utf8'));
const D = { en: read('en'), id: read('id') };
setDict('en', D.en); setDict('id', D.id); setLang('en');
const NOW = Date.UTC(2026, 11, 22, 12);
const MIN = 60000;
const host = (name, collectors, extra = {}) => ({ name, metrics: null, state: { platform: 'linux', os: 'Ubuntu 24.04' }, inv: { collectors }, lastSeen: NOW, online: true, hist: {}, flaps: {}, ...extra });
const ok = (name, age = 0) => ({ name, state: 'ok', msg: '', ok_at: NOW - age });
const no = (name, state, reason, tool = '', msg = '') => ({ name, state, reason, tool, msg });
const st = (x, id, now = NOW) => coverageOf(x, id, now);
const stateOf = (...hs) => ({ now: NOW, version: '', alerts: [], events: [], link: 'open', hosts: Object.fromEntries(hs.map((x) => [x.name, x])) });

test('each cell state from a new agent', () => {
  const x = host('mini', [ok('units'), no('docker', 'denied', 'denied', 'docker.sock'), no('smart', 'absent', 'not_installed', 'smartctl', 'smartctl not installed'),
    no('ports', 'error', 'timeout', 'ss'), no('firewall', 'error', 'failed', 'nft'), no('syno', 'absent', 'unsupported'), no('ups', 'absent', 'not_present'), no('zfs', 'absent', 'not_installed', 'zpool'), ok('reach', 11 * MIN)]);
  const got = Object.fromEntries(['units', 'docker', 'smart', 'ports', 'firewall', 'syno', 'ups', 'zfs', 'reach', 'mounts'].map((k) => [k, st(x, k).state]));
  assert.deepEqual(got, { units: 'read', docker: 'denied', smart: 'not_installed', ports: 'timeout', firewall: 'error', syno: 'unsupported', ups: 'not_present', zfs: 'not_installed', reach: 'stale', mounts: 'unknown' });
  // No ZFS tools on a host without ZFS is not a fault; no smartctl is.
  assert.equal(st(x, 'zfs').fix, false);
  assert.equal(st(x, 'zfs').counts, false);
  assert.equal(st(x, 'smart').fix, true);
});

test('updates run every six hours: two hours old is not old data, thirteen is', () => {
  assert.equal(st(host('a', [ok('updates', 120 * MIN)]), 'updates').state, 'read');
  assert.equal(st(host('a', [ok('updates', 13 * 60 * MIN)]), 'updates').state, 'stale');
});

test('a host that is down keeps the states of its last report', () => {
  const x = host('a', [ok('units', 60 * MIN)], { lastSeen: NOW - 60 * MIN, online: false });
  assert.equal(st(x, 'units').state, 'read');
});

test('an older agent: reason from the message, data without a status, no guess otherwise', () => {
  const old = (msg, state = 'absent') => st(host('a', [{ name: 'smart', state, msg }]), 'smart');
  assert.deepEqual([old('smartctl not installed').state, old('smartctl not installed').tool], ['not_installed', 'smartctl']);
  assert.equal(old('hardware: not supported on this OS yet').state, 'unsupported');
  assert.equal(old('timed out after 10s', 'error').state, 'timeout');
  assert.equal(old('no disks').state, 'not_present');
  const none = host('a', undefined, { inv: { mounts: [{ path: '/' }] } });
  assert.equal(st(none, 'mounts').state, 'read');
  assert.equal(st(none, 'units').state, 'unknown');
  assert.equal(st(host('a', [], { inv: null, state: null }), 'units').state, 'unknown');
});

test('summary counts only what the host can have; unknown collectors are shown by name', () => {
  const x = host('mini', [ok('units'), ok('mounts'), no('smart', 'absent', 'not_installed', 'smartctl'), no('syno', 'absent', 'unsupported'), ok('shiny_new'), ok('load')], { metrics: { cpu: 1 } });
  const list = hostCoverage(x, NOW);
  const s = coverageSummary(list);
  assert.equal(s.read, 4); // metrics, units, mounts, shiny_new
  assert.equal(s.fix, 1);
  assert.equal(s.read + s.fix + s.unknown, s.total);
  assert.ok(list.some((c) => c.id === 'shiny_new') && !list.some((c) => c.id === 'load'));
});

test('install command per platform', () => {
  const on = (state, inv = {}) => ({ name: 'x', state, inv });
  assert.equal(installCmd(on({ platform: 'linux', os: 'Debian 12' }), 'smartctl'), 'sudo apt install smartmontools');
  assert.equal(installCmd(on({ platform: 'linux' }, { virt: { kind: 'pve' } }), 'smartctl'), 'apt install smartmontools');
  assert.equal(installCmd(on({ platform: 'darwin' }), 'smartctl'), 'brew install smartmontools');
  assert.equal(installCmd(on({ platform: 'linux', os: 'Fedora 42' }), 'smartctl'), '');
  assert.equal(installCmd(on({ platform: 'linux' }), 'ufw/nft'), 'sudo apt install ufw');
  const syno = host('nas', [no('smart', 'absent', 'not_installed', 'smartctl')], { state: { platform: 'linux', os: 'Synology DSM 7.2' } });
  assert.deepEqual(fixFor(syno, st(syno, 'smart')), { key: 'cov.fix.not_installed_syno', cmd: '' });
  assert.equal(installCmd(syno, 'constructor'), '');
});

test('texts exist for every source, group and state in both languages', () => {
  const states = ['read', 'unsupported', 'not_present', 'not_installed', 'denied', 'error', 'timeout', 'stale', 'unknown'];
  for (const l of ['en', 'id']) {
    for (const s of SOURCES) assert.ok(D[l]['cov.src.' + s.id], l + s.id);
    for (const g of GROUPS) assert.ok(D[l]['cov.group.' + g], l + g);
    for (const s of states) for (const k of ['cov.st.', 'cov.why.']) assert.ok(D[l][k + s], l + k + s);
  }
});

test('page: summary line, a cell per source, the fix in the inspector', () => {
  const x = host('mini', [ok('units'), no('smart', 'absent', 'not_installed', 'smartctl', 'smartctl not installed')]);
  const s = stateOf(x, host('nas', [ok('units')]));
  const html = String(render(s, {}));
  assert.ok(html.includes('1 to fix') && html.includes('data-sel="cov|mini|smart"') && html.includes('data-cov-host'));
  const d = inspect(s, 'cov|mini|smart');
  assert.ok(String(d.body).includes('The program smartctl is needed'));
  assert.ok(String(d.body).includes('sudo apt install smartmontools'));
  assert.equal(inspect(s, 'cov|nope|smart'), null);
  assert.equal(inspect(s, 'cov|mini|nope'), null);
  assert.ok(String(render(stateOf(), {})).includes('empty'));
});
