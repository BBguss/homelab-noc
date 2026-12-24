import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { render, installCmd, installOses, installTabs, collectors, signinSection } from '../pages/access.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 10, 16, 12, 0, 0).getTime();
const H = { ts: [], cpu: [], mem: [], load1: [], rx: [], tx: [], gutil: [], gtemp: [], gmem: [] };
const host = (name, o = {}) => ({ name, metrics: { gpus: [{}, {}] }, state: { agentVer: '2.0', pm2: [{}], tailscale: {} }, lastSeen: NOW, online: true, hist: H, ...o });
const st = () => { const s = createStore(); s.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: [host('forge'), host('old', { lastSeen: NOW - 3600e3 })], events: [], alerts: [] } }); return s.get(); };

test('install command embeds the hub origin and token', () => {
  assert.equal(installCmd('nocj_ab', 'http://10.0.0.1:5195'), 'curl -fsSL http://10.0.0.1:5195/install.sh | sudo sh -s -- --token nocj_ab');
});
test('install command per OS', () => {
  assert.equal(installCmd('nocj_ab', 'http://10.0.0.1:5195', 'macos'), 'curl -fsSL http://10.0.0.1:5195/install.sh | sudo sh -s -- --token nocj_ab');
  assert.equal(installCmd('nocj_ab', 'http://10.0.0.1:5195', 'windows'), '& ([scriptblock]::Create((irm http://10.0.0.1:5195/install.ps1))) -Token nocj_ab');
});
test('install tabs only for OSes the hub has binaries for', () => {
  assert.deepEqual(installOses(undefined), ['linux'], 'older hub: Linux only');
  assert.deepEqual(installOses([]), []);
  assert.deepEqual(installOses(['noc-windows-amd64.exe', 'noc-linux-amd64', 'noc-darwin-arm64']), ['linux', 'macos', 'windows']);
  assert.deepEqual(installOses(['noc-linux-amd64', 'noc-darwin-amd64']), ['linux', 'macos']);
  const out = String(installTabs('nocj_ab', ['noc-linux-amd64', 'noc-windows-amd64.exe'], 'windows', 'http://10.0.0.1:5195'));
  assert.ok(out.includes('role="tablist"'));
  assert.equal(out.split('role="tab"').length - 1, 2);
  assert.ok(!out.includes('macOS'), 'no tab without a binary');
  assert.ok(out.includes('id="ostab-windows" aria-controls="ospanel" aria-selected="true" tabindex="0"'));
  assert.ok(out.includes('id="ostab-linux" aria-controls="ospanel" aria-selected="false" tabindex="-1"'));
  assert.ok(out.includes('install.ps1'), 'selected tab shows the Windows command');
  assert.ok(out.includes('Administrator'));
  // A selection the hub cannot serve falls back to the first tab.
  const mac = String(installTabs('t', ['noc-linux-arm64'], 'macos', 'http://h'));
  assert.ok(mac.includes('install.sh') && mac.includes('aria-selected="true" tabindex="0" class="on" data-act="ostab" data-os="linux"'));
  assert.ok(String(installTabs('t', [], null, 'http://h')).includes('no agent binaries'));
});
test('collectors found from reported data', () => {
  assert.equal(collectors(host('x')), 'systemd, pm2, tailscale, nvidia ×2');
  assert.equal(collectors(host('m', { metrics: {}, state: { platform: 'darwin' } })), 'launchd');
  assert.equal(collectors(host('w', { metrics: {}, state: { platform: 'windows' } })), 'services');
});
test('access page: hosts listed; live shared-token hosts get no remove button, offline ones do', () => {
  const out = String(render(st()));
  assert.ok(out.includes('Add a host') && out.includes('Create install command'));
  assert.ok(!out.includes('data-host="forge"'), 'reporting shared-token host cannot be removed');
  assert.ok(out.includes('data-host="old"'));
  assert.ok(out.includes('Sign-in &amp; sessions'), 'sign-in section on the page');
});
test('sign-in section: sessions table, current one marked and not revocable', () => {
  const view = {
    pinEnabled: true,
    sessions: [
      { id: 'aaaaaaaaaaaa', device: 'Firefox · Linux', ip: '10.0.0.2', createdMs: NOW - 86400e3, lastSeenMs: NOW - 60e3, current: true },
      { id: 'bbbbbbbbbbbb', device: 'Safari · iOS', ip: '100.64.0.9', createdMs: NOW - 2 * 86400e3, lastSeenMs: NOW - 7200e3, current: false },
    ],
  };
  const out = String(signinSection(st(), view));
  assert.ok(out.includes('This browser'));
  assert.ok(!out.includes('data-id="aaaaaaaaaaaa"'), 'own session has no revoke button');
  assert.ok(out.includes('data-act="srevoke" data-id="bbbbbbbbbbbb"'));
  assert.ok(out.includes('100.64.0.9') && out.includes(' ago'));
  assert.ok(out.includes('A PIN is set.'));
  assert.ok(out.includes('data-keep="acct-pw"') && out.includes('data-keep="acct-pin"'), 'forms survive re-renders');
  assert.ok(out.includes('data-form="password"') && out.includes('data-form="pin"') && out.includes('data-act="pinclear"'));
  assert.ok(String(signinSection(st(), { sessions: [], pinEnabled: false })).includes('No PIN set.'));
  assert.ok(String(signinSection(st(), { err: 500 })).includes('Could not load the session list.'));
  assert.ok(!String(signinSection(st(), null)).includes('No PIN set.'), 'nothing claimed before loading');
});
test('sign-in section escapes device labels', () => {
  const out = String(signinSection(st(), { pinEnabled: false, sessions: [{ id: 'cccccccccccc', device: '<b>x</b>', ip: '10.0.0.3', createdMs: NOW, lastSeenMs: NOW, current: false }] }));
  assert.ok(!out.includes('<b>x</b>') && out.includes('&lt;b&gt;x&lt;/b&gt;'));
});
