import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import {
  render, _setState, FIELDS, TYPES, target, channelFromDraft, draftFrom, toPut, globalDraft, applyGlobal,
} from '../pages/notify.js';

const load = (c) => JSON.parse(fs.readFileSync(new URL(`../i18n/${c}.json`, import.meta.url), 'utf8'));
setDict('en', load('en'));
setDict('id', load('id'));
setLang('en');

const st = () => createStore().get();
const VIEW = {
  channels: [
    { id: 'a1', type: 'telegram', name: 'Phone', enabled: true, min_sev: 'warn', chat_id: '-100200', set: { bot_token: true } },
    { id: 'b2', type: 'ntfy', name: 'ntfy <x>', enabled: false, min_sev: 'crit', server: 'https://ntfy.example.com', topic: 'noc-t', set: { token: false } },
  ],
  warn_delay_min: 5,
  quiet: { enabled: true, start: '22:00', end: '07:00' },
  summary: { enabled: false, at: '08:00' },
  lang: 'en',
};

test('every field and type has labels in both languages', () => {
  const en = load('en');
  const id = load('id');
  for (const ty of TYPES) {
    for (const k of ['notify.type.' + ty, 'notify.help.' + ty]) assert.ok(k in en && k in id, k);
    for (const f of FIELDS[ty]) {
      assert.ok('notify.f.' + f.key in en && 'notify.f.' + f.key in id, f.key);
      for (const o of f.options || []) assert.ok('notify.opt.' + o in en, o);
    }
  }
  for (const k of ['raised', 'escalated', 'cleared', 'suppressed', 'summary', 'test']) assert.ok('notify.kind.' + k in en && 'notify.kind.' + k in id);
});

test('draft → channel: lists split, port numeric, secrets blank on edit', () => {
  const smtp = channelFromDraft('smtp', { name: ' Mail ', min_sev: 'notice', host: 'smtp.example.com', port: '465', security: 'tls', from: 'noc@example.com', to: 'a@example.com, b@example.com;c@example.com', password: '' }, null);
  assert.deepEqual(smtp.to, ['a@example.com', 'b@example.com', 'c@example.com']);
  assert.equal(smtp.port, 465);
  assert.equal(smtp.name, 'Mail');
  assert.equal(smtp.min_sev, 'notice');
  assert.equal(smtp.id, '');
  const d = draftFrom('telegram', VIEW.channels[0]);
  assert.equal(d.bot_token, '', 'secrets are never prefilled');
  assert.equal(d.chat_id, '-100200');
  const back = channelFromDraft('telegram', d, VIEW.channels[0]);
  assert.equal(back.id, 'a1');
  assert.equal(back.bot_token, '', 'blank = keep stored');
  assert.equal(channelFromDraft('ntfy', { min_sev: 'bogus' }, null).min_sev, 'warn');
});

test('toPut drops secret flags; global settings apply', () => {
  const p = toPut(VIEW);
  assert.equal(p.channels.length, 2);
  assert.ok(p.channels.every((c) => !('set' in c)));
  assert.equal(VIEW.channels[0].set.bot_token, true, 'view not mutated');
  const g = globalDraft(VIEW);
  assert.deepEqual([g.quiet_enabled, g.quiet_start, g.summary_at], [true, '22:00', '08:00']);
  const out = applyGlobal(VIEW, { ...g, warn_delay_min: '9999', lang: 'id', summary_enabled: true, summary_at: '07:30' });
  assert.equal(out.warn_delay_min, 1440);
  assert.equal(out.lang, 'id');
  assert.deepEqual(out.summary, { enabled: true, at: '07:30' });
  assert.equal(out.channels.length, 2);
});

test('target lines', () => {
  assert.equal(target(VIEW.channels[0]), 'chat -100200');
  assert.equal(target(VIEW.channels[1]), 'noc-t @ ntfy.example.com');
  assert.equal(target({ type: 'smtp', host: 'smtp.example.com', to: ['a@example.com'] }), 'a@example.com via smtp.example.com');
});

test('page render: channels, keyed rows, escaping, log', () => {
  _setState({
    view: VIEW,
    log: [
      { ts: Date.now(), channel: 'a1', channel_name: 'Phone', channel_type: 'telegram', kind: 'raised', alert: 'disk:h:/', title: 'Disk / 97%', ok: true },
      { ts: Date.now(), channel: 'b2', channel_name: 'n', channel_type: 'ntfy', kind: 'test', ok: false, error: 'HTTP 401: <denied>' },
    ],
    tests: { a1: { ok: true } },
  });
  const out = String(render(st()));
  assert.ok(out.includes('data-key="ch-a1"') && out.includes('data-key="ch-b2"'));
  assert.ok(out.includes('Telegram') && out.includes('chat -100200'));
  assert.ok(out.includes('ntfy &lt;x&gt;') && !out.includes('ntfy <x>'), 'names escaped');
  assert.ok(out.includes('HTTP 401: &lt;denied&gt;'), 'errors escaped');
  assert.ok(out.includes('Disk / 97%') && out.includes('Recent sends'));
  assert.ok(out.includes('data-act="test" data-id="a1"') && out.includes('>sent<'));
  assert.ok(out.includes('data-act="add" data-type="smtp"'));
  assert.ok(out.includes('data-keep="nf-global-'));
  assert.ok(/data-act="toggle" data-id="b2" data-key="on-b2">/.test(out), 'disabled channel unchecked');
});

test('page render: add form shows only that type\'s fields; secrets as password with keep hint on edit', () => {
  _setState({ view: VIEW, form: { type: 'telegram', editId: 'a1', draft: draftFrom('telegram', VIEW.channels[0]), err: '', rev: 3 } });
  let out = String(render(st()));
  assert.ok(out.includes('data-keep="nf-form-3"'));
  assert.ok(out.includes('type="password" data-f="bot_token" value="" placeholder="leave blank to keep"'));
  assert.ok(!out.includes('data-f="webhook_url"') && !out.includes('data-f="host"'));
  _setState({ view: VIEW, form: { type: 'smtp', editId: null, draft: draftFrom('smtp', null), err: 'bad', rev: 4 } });
  out = String(render(st()));
  assert.ok(out.includes('data-f="host"') && out.includes('data-f="security"') && out.includes('type="password" data-f="password"'));
  assert.ok(!out.includes('leave blank to keep'), 'new channel: nothing stored to keep');
  assert.ok(!out.includes('data-f="bot_token"'));
});

test('page render: Indonesian, empty, error and disabled states', () => {
  setLang('id');
  _setState({ view: { ...VIEW, channels: [] } });
  let out = String(render(st()));
  assert.ok(out.includes('Belum ada channel') && out.includes('Jam tenang'));
  setLang('en');
  _setState({ view: { err: 404 } });
  assert.ok(String(render(st())).includes('not enabled'));
  _setState({ view: { err: 500 } });
  assert.ok(String(render(st())).includes('Could not load'));
  _setState({ view: null });
  out = String(render(st()));
  assert.ok(out.includes('Loading'));
});
