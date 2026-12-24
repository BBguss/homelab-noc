import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { t, setDict, setLang, lang, eventMsg, pickLang, saveLang, applyDom } from '../lib/i18n.js';

import { alertText } from '../lib/alerttext.js';

const load = (c) => JSON.parse(fs.readFileSync(new URL(`../i18n/${c}.json`, import.meta.url), 'utf8'));
const en = load('en');
const id = load('id');
const ph = (s) => [...String(s).matchAll(/\{(\w+)\}/g)].map((m) => m[1]);

test('en and id have identical key sets', () => {
  const a = Object.keys(en).sort();
  const b = Object.keys(id).sort();
  assert.deepEqual(a.filter((k) => !(k in id)), [], 'missing in id');
  assert.deepEqual(b.filter((k) => !(k in en)), [], 'missing in en');
});

test('placeholders of en appear in id', () => {
  for (const k of Object.keys(en)) {
    for (const p of ph(en[k])) assert.ok(ph(id[k]).includes(p), `${k}: {${p}} missing in id`);
  }
});

test('every non-log code in codes.rs has an ev. key', () => {
  const src = fs.readFileSync(new URL('../../crates/noc-domain/src/classify/codes.rs', import.meta.url), 'utf8');
  const codes = [...src.matchAll(/"([a-z]+\.[a-z_]+)"/g)].map((m) => m[1]);
  assert.ok(codes.length >= 30);
  for (const c of codes) {
    if (c.endsWith('.log')) assert.ok(!('ev.' + c in en), c + ' should fall back to msg');
    else assert.ok('ev.' + c in en, 'missing ev.' + c);
  }
});

test('t: missing key, interpolation, fallback to en', () => {
  setDict('en', { 'a.b': 'Hello {name}!', only: 'EN only' });
  setDict('id', { 'a.b': 'Halo {name}!' });
  setLang('en');
  assert.equal(t('x.missing'), 'x.missing');
  assert.equal(t('a.b', { name: 'Bo' }), 'Hello Bo!');
  setLang('id');
  assert.equal(lang(), 'id');
  assert.equal(t('a.b', { name: 'Bo' }), 'Halo Bo!');
  assert.equal(t('only'), 'EN only');
  setLang('en');
});

test('one versus many: {n|one|many}', () => {
  setDict('en', { 'p.a': '{n} {n|host needs|hosts need} care' });
  setLang('en');
  assert.deepEqual([1, '1', 0, 2, 21].map((n) => t('p.a', { n })), ['1 host needs care', '1 host needs care', '0 hosts need care', '2 hosts need care', '21 hosts need care']);
  for (const d of [en, id]) for (const [k, s] of Object.entries(d)) for (const m of s.matchAll(/\{[^}]*\}/g)) assert.match(m[0], /^\{\w+(\|[^|{}]*\|[^|{}]*)?\}$/, k);
  setDict('en', en);
  const a = (n) => alertText({ code: 'vm.nobackup', params: { n, names: 'web' } }).title;
  assert.deepEqual([a('1'), a('3')], ['1 VM has no backup', '3 VMs have no backup']);
});

test('eventMsg uses template, merges fields, falls back to msg', () => {
  setDict('en', { 'ev.unit.failed': 'Unit {unit} failed' });
  setLang('en');
  assert.ok(eventMsg({ code: 'unit.failed', params: { unit: 'a.service' }, msg: 'raw' }).includes('a.service'));
  assert.ok(eventMsg({ code: 'unit.failed', fields: { unit: 'b.service' }, msg: 'raw' }).includes('b.service'));
  assert.equal(eventMsg({ code: 'nope.x', params: {}, msg: 'raw' }), 'raw');
  assert.equal(eventMsg({ msg: 'plain' }), 'plain');
});

const mem = (init = {}, throws = false) => {
  const m = new Map(Object.entries(init));
  return {
    m,
    getItem(k) { if (throws) throw new Error('x'); return m.has(k) ? m.get(k) : null; },
    setItem(k, v) { if (throws) throw new Error('x'); m.set(k, String(v)); },
    removeItem(k) { m.delete(k); },
  };
};

test('pickLang: English by default, never from the browser language', () => {
  assert.equal(pickLang({ storage: mem() }), 'en');
  assert.equal(pickLang({ storage: mem({}, true) }), 'en');
  assert.equal(pickLang({ storage: mem({ 'noc.lang': 'zz', 'noc.lang.v2': '1' }) }), 'en');
  assert.equal(pickLang({ storage: mem({ 'noc.lang': 'en' }) }), 'en');
});

test('pickLang: an old stored id is reset once, an explicit choice afterwards sticks', () => {
  const st = mem({ 'noc.lang': 'id' });
  assert.equal(pickLang({ storage: st }), 'en');
  assert.equal(st.m.get('noc.lang.v2'), '1');
  assert.equal(st.m.has('noc.lang'), false);
  saveLang('id', st);
  assert.equal(pickLang({ storage: st }), 'id');
  assert.equal(pickLang({ storage: st }), 'id', 'the migration runs only once');
  assert.equal(pickLang({ storage: mem({ 'noc.lang': 'id', 'noc.lang.v2': '1' }) }), 'id');
});

test('applyDom sets textContent and title', () => {
  setDict('en', { 'k.one': 'One', 'k.two': 'Two' });
  setLang('en');
  const el = (attrs) => ({ attrs, textContent: '', title: '', getAttribute(n) { return this.attrs[n]; } });
  const a = el({ 'data-i18n': 'k.one' });
  const b = el({ 'data-i18n-title': 'k.two' });
  const root = { querySelectorAll: (s) => (s === '[data-i18n]' ? [a] : [b]) };
  applyDom(root);
  assert.equal(a.textContent, 'One');
  assert.equal(b.title, 'Two');
});

test('eventMsg localises severities and falls back when a param is missing', () => {
  setDict('en', { 'sev.warn': 'Warning', 'sev.crit': 'Critical', 'ev.alert.escalated': 'UP {from_sev} -> {to_sev}', 'ev.unit.failed': 'Unit {unit} failed' });
  setDict('id', { 'sev.warn': 'Peringatan', 'sev.crit': 'Kritis', 'ev.alert.escalated': 'NAIK {from_sev} -> {to_sev}', 'ev.unit.failed': 'Unit {unit} gagal' });
  setLang('id');
  assert.equal(eventMsg({ code: 'alert.escalated', params: { from_sev: 'warn', to_sev: 'crit' }, msg: 'raw' }), 'NAIK Peringatan -> Kritis');
  assert.equal(eventMsg({ code: 'unit.failed', params: {}, msg: 'raw msg' }), 'raw msg');
  setLang('en');
});

test('dur/ago wrappers use the current language units; cores suffix', async () => {
  const fs = await import('node:fs');
  const i = await import('../lib/i18n.js');
  const load = (c) => JSON.parse(fs.readFileSync(new URL('../i18n/' + c + '.json', import.meta.url), 'utf8'));
  i.setDict('en', load('en'));
  i.setDict('id', load('id'));
  i.setLang('en');
  assert.equal(i.dur(4 * 36e5 + 12 * 6e4), '4 h 12 m');
  assert.equal(i.ago(0, 120e3), '2 m');
  assert.equal(i.t('unit.cores', { n: 4 }), '4c');
  i.setLang('id');
  assert.equal(i.dur(4 * 36e5 + 12 * 6e4), '4 j 12 mnt');
  assert.equal(i.ago(0, 3 * 864e5), '3 hr');
  assert.equal(i.t('unit.cores', { n: 4 }), '4 inti');
  i.setLang('en');
});

test('docker events render in en and id with the real dictionaries', () => {
  setDict('en', en);
  setDict('id', id);
  const died = { code: 'docker.died', cat: 'DOCKER', params: { name: 'web-1', image: 'example/web:1', exit_code: '1' }, msg: 'container web-1 exited with code 1' };
  const rec = { code: 'docker.recovered', params: { name: 'web-1', exit_code: '1' }, fields: { state: 'pulih', down_ms: '2000' }, msg: 'raw' };
  setLang('en');
  assert.equal(eventMsg(died), 'Container web-1 exited with code 1');
  assert.equal(eventMsg(rec), 'Container web-1 is running again');
  assert.equal(t('cat.docker'), 'Docker');
  setLang('id');
  assert.equal(eventMsg(died), 'Container web-1 berhenti dengan kode 1');
  assert.equal(eventMsg({ code: 'docker.oom', params: { name: 'mem-1' }, msg: 'raw' }), 'Container mem-1 kehabisan memori dan dimatikan');
  // A missing param falls back to the agent's English message.
  assert.equal(eventMsg({ code: 'docker.died', params: { name: 'web-1' }, msg: 'container web-1 exited with code 1' }), 'container web-1 exited with code 1');
  setLang('en');
});

test('eventMsg: a held-back alert says why, in the viewer language', () => {
  const ev = (max_ms) => ({ code: 'alert.suppressed', ts: 1, msg: 'x', fields: { acode: 'temp.cpu' }, params: { temp: '90', limit: '85', title: 'hot', reason: 'short', times: '3', max_ms } });
  setLang('en');
  assert.match(eventMsg(ev('90000')), /^Not raised: .*3×.*too short to alert/);
  assert.match(eventMsg(ev('0')), /still going on/);
  setLang('id');
  assert.match(eventMsg(ev('90000')), /^Tidak dijadikan alert: .*terlalu singkat/);
  setLang('en');
});
