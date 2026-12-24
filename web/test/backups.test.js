import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { backupLevel, certLevel, backupRows, certRows } from '../lib/backups.js';
import { render } from '../pages/backups.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', idd);
setLang('en');

const NOW = new Date(2026, 10, 30, 12, 0, 0).getTime();
const H = 3600000;
const D = 24 * H;

test('backup level: good, late, stale, none', () => {
  const b = (ageH) => ({ last: NOW - ageH * H, maxAge: 26 * 3600 });
  assert.equal(backupLevel(b(3), NOW), 'good');
  assert.equal(backupLevel(b(30), NOW), 'warn');
  assert.equal(backupLevel(b(53), NOW), 'crit');
  assert.equal(backupLevel({ last: 0, maxAge: 3600 }, NOW), 'crit');
  assert.equal(backupLevel(undefined, NOW), 'crit');
});

test('cert level: thresholds 21 / 7 days, expired, unreadable', () => {
  const c = (days) => ({ notAfter: NOW + days * D + H });
  assert.deepEqual(certLevel(c(60), NOW), { level: 'good', days: 60 });
  assert.equal(certLevel(c(20), NOW).level, 'warn');
  assert.equal(certLevel(c(6), NOW).level, 'crit');
  const e = certLevel({ notAfter: NOW - 2 * D }, NOW);
  assert.deepEqual(e, { level: 'crit', days: -2 });
  assert.deepEqual(certLevel({ notAfter: 0, err: 'timeout' }, NOW), { level: 'muted', days: null });
});

const HOSTS = [
  { name: 'forge', online: true, lastSeen: NOW, inv: {
    backups: [{ name: 'db', path: '/b/db-*.gz', last: NOW - 2 * H, size: 5e6, count: 3, maxAge: 93600 }, { name: 'nas', path: '/mnt/nas/*', last: 0, size: 0, count: 0, maxAge: 93600 }],
    certs: [{ target: 'a.example:443', kind: 'tls', issuer: 'R3', notAfter: NOW + 90 * D }, { target: 'b.example:443', kind: 'tls', issuer: 'Home CA', notAfter: NOW + 3 * D }],
  } },
  { name: 'old', online: true, lastSeen: NOW, inv: {} },
];

test('rows are per host and worst first', () => {
  const b = backupRows(HOSTS, NOW);
  assert.deepEqual(b.map((r) => r.name), ['nas', 'db']);
  assert.equal(b[0].level, 'crit');
  const c = certRows(HOSTS, NOW);
  assert.deepEqual(c.map((r) => r.name), ['b.example:443', 'a.example:443']);
  assert.equal(c[0].days, 3);
  assert.deepEqual(backupRows([], NOW), []);
});

function page(hosts) {
  const store = createStore();
  store.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts, events: [], alerts: [] } });
  return String(render(store.get()));
}

test('page renders both sections with data', () => {
  const html = page(HOSTS);
  assert.ok(html.includes('db-*.gz') && html.includes('b.example:443'));
  assert.ok(html.includes('no files') && html.includes('in 3 d') && html.includes('Home CA'));
});

test('page shows how to configure when nothing is reported', () => {
  const html = page([{ name: 'old', online: true, lastSeen: NOW, inv: {} }]);
  assert.ok(html.includes('--backup') && html.includes('backups.conf'));
  assert.ok(html.includes('--cert'));
});

test('every bk.* key exists in both languages', () => {
  const keys = Object.keys(en).filter((k) => k.startsWith('bk.') || k.endsWith('.backups') || k === 'page.backups.sub');
  assert.ok(keys.length > 10);
  for (const k of keys) assert.ok(k in idd, k);
  for (const k of ['nav.backups', 'page.backups', 'page.backups.sub']) assert.ok(en[k] && idd[k], k);
});
