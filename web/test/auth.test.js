import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { waitText, startMode, loginError, setupProblem, accountError } from '../lib/auth.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));

test('waitText: m:ss countdown', () => {
  assert.equal(waitText(86400), '24:00:00');
  assert.equal(waitText(3661), '1:01:01');
  assert.equal(waitText(900), '15:00');
  assert.equal(waitText(61), '1:01');
  assert.equal(waitText(0.2), '0:01');
  assert.equal(waitText(-3), '0:00');
  assert.equal(waitText(undefined), '0:00');
});

test('startMode: setup, PIN only when enabled and allowed here', () => {
  assert.equal(startMode(null), 'password');
  assert.equal(startMode({ configured: false }), 'setup');
  assert.equal(startMode({ configured: true, pin_enabled: true, pin_allowed_here: true }), 'pin');
  assert.equal(startMode({ configured: true, pin_enabled: true, pin_allowed_here: false }), 'password');
  assert.equal(startMode({ configured: true, pin_enabled: false, pin_allowed_here: true }), 'password');
});

test('loginError maps server answers to messages and actions', () => {
  assert.deepEqual(loginError(429, { error: 'locked', retry_after: 840 }, 'password'), { key: 'login.locked', then: 'locked', secs: 840 });
  assert.equal(loginError(409, { setup: true }, 'password').then, 'setup');
  assert.equal(loginError(409, { error: 'configured' }, 'setup').key, 'login.setup.taken');
  assert.equal(loginError(401, { error: 'invalid' }, 'password').key, 'login.invalid');
  assert.equal(loginError(401, { error: 'invalid' }, 'pin').key, 'login.pin.invalid');
  assert.deepEqual(loginError(403, { error: 'pin_not_allowed' }, 'pin'), { key: 'login.pin.not_here', then: 'password' });
  assert.equal(loginError(403, { error: 'bad_code' }, 'setup').key, 'login.setup.bad_code');
  assert.equal(loginError(400, { error: 'weak_password' }, 'setup').key, 'login.setup.weak');
  assert.deepEqual(loginError(502, null, 'password'), { key: 'login.failed', params: { status: 502 } });
  for (const [s, d, m] of [[429, {}, 'pin'], [401, { error: 'invalid' }, 'pin'], [403, { error: 'pin_disabled' }, 'pin'],
    [400, { error: 'bad_pin' }, 'setup'], [409, {}, 'setup'], [500, {}, 'password']]) {
    const k = loginError(s, d, m).key;
    assert.ok(k in en, k);
  }
});

test('setupProblem: length, confirmation, PIN format', () => {
  assert.equal(setupProblem({ password: 'short', confirm: 'short' }), 'login.setup.weak');
  assert.equal(setupProblem({ password: 'long enough!', confirm: 'long enough?' }), 'login.setup.mismatch');
  assert.equal(setupProblem({ password: 'long enough!', confirm: 'long enough!', pin: '12345' }), 'login.setup.bad_pin');
  assert.equal(setupProblem({ password: 'long enough!', confirm: 'long enough!', pin: '' }), '');
  assert.equal(setupProblem({ password: 'long enough!', confirm: 'long enough!', pin: '012345' }), '');
});

test('accountError: wrong password, weak, PIN, lockout', () => {
  assert.equal(accountError(403, { error: 'invalid' }).key, 'access.err.invalid');
  assert.equal(accountError(400, { error: 'weak_password' }).key, 'access.err.weak');
  assert.equal(accountError(400, { error: 'bad_pin' }).key, 'access.err.bad_pin');
  assert.deepEqual(accountError(429, { error: 'locked', retry_after: 120 }), { key: 'access.err.locked', params: { time: '2:00' } });
  assert.deepEqual(accountError(500, null), { key: 'access.err.failed', params: { status: 500 } });
});

test('login page: every data-i18n key exists, no inline script', () => {
  const html = fs.readFileSync(new URL('../login.html', import.meta.url), 'utf8');
  const keys = [...html.matchAll(/data-i18n="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(keys.length >= 10);
  for (const k of keys) assert.ok(k in en, k);
  assert.ok(!/<script>/.test(html));
  for (const id of ['setup', 'pw', 'pinf', 's-code', 's-pw', 's-pw2', 's-pin', 'p', 'pin', 'to-pin', 'to-pw', 'err']) {
    assert.ok(html.includes(`id="${id}"`), id);
  }
});
