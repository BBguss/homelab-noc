import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { setDoc, displayName, customColorVar, customColorValue, normalize, resetForTest, version } from '../lib/hostprefs.js';
import { hostTag, hostColor } from '../components/ui.js';
import { legendEditor } from '../components/hostlegend.js';
import { render as hostsPage } from '../pages/hosts.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en); setDict('id', idd); setLang('en');

const NOW = Date.now();
const H = (name) => ({ name, metrics: null, state: null, inv: null, lastSeen: NOW, online: true, hist: {} });
const st = { now: NOW, hosts: { atlas: H('atlas'), nas: H('nas') }, events: [], alerts: [], link: 'open' };

test('normalize drops invalid colours, long labels are cut, empty entries vanish', () => {
  const n = normalize({ hosts: { a: { label: ' Srv ', color: '#ABCDEF' }, b: { color: 'red' }, c: { label: 'x'.repeat(60), color: 's9' }, d: 5 } });
  assert.deepEqual(n.a, { label: 'Srv', color: '#abcdef' });
  assert.equal(n.b, undefined);
  assert.equal(n.c.label.length, 40);
  assert.equal(n.c.color, undefined);
  assert.equal(n.d, undefined);
});

test('label and colour apply to host tags and hostColor', () => {
  resetForTest();
  const v0 = version();
  assert.equal(displayName('atlas'), 'atlas');
  setDoc({ version: 1, hosts: { atlas: { label: 'Server <b>', color: '#ff0000' }, nas: { color: 's4' } } }, { quiet: true });
  assert.ok(version() > v0);
  assert.equal(displayName('atlas'), 'Server <b>');
  assert.equal(customColorValue('atlas'), '#ff0000');
  assert.match(customColorVar('atlas'), /^--hu-\d+$/);
  assert.equal(hostColor(st, 'atlas'), customColorVar('atlas'));
  assert.equal(hostColor(st, 'nas'), '--s4');
  const tag = String(hostTag('atlas', hostColor(st, 'atlas')));
  assert.ok(tag.includes('Server &lt;b&gt;'), tag);
  assert.ok(!tag.includes('<b>'));
  assert.ok(tag.includes('title="atlas"'));
  assert.ok(tag.includes('var(--hu-0)'));
  resetForTest();
  assert.equal(hostColor(st, 'nas') === '--s4', false);
});

test('legend editor lists every host in both languages and the Hosts page includes it', () => {
  resetForTest();
  for (const l of ['en', 'id']) {
    setLang(l);
    const out = String(legendEditor(st));
    assert.ok(out.includes('data-host="atlas"') && out.includes('data-host="nas"'));
    assert.equal((out.match(/data-hl="slot"/g) || []).length, 10);
    assert.ok(!/undefined|NaN|\[object/.test(out));
    assert.ok(String(hostsPage(st)).includes('hlegend'));
  }
  setLang('en');
  for (const k of Object.keys(en).filter((k) => k.startsWith('hostlegend.'))) assert.ok(idd[k], k);
});
