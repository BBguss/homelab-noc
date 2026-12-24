import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { alertKey, hintFor } from '../lib/hints.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));

test('alertKey', () => {
  assert.equal(alertKey({ id: 'forge/pm2-api' }), 'pm2');
  assert.equal(alertKey({ id: 'atlas/disk' }), 'disk');
  assert.equal(alertKey({ id: 'forge/sshfail-1.2.3.4' }), 'sshfail');
  assert.equal(alertKey({ id: 'forge/gpu1-temp' }), 'gputemp');
  assert.equal(alertKey({ id: 'forge/gpu0-vram' }), 'gpuvram');
  assert.equal(alertKey({ id: 'web1/gpulost-0000:01:00.0' }), 'gpulost');
});

const ALERT_KEYS = ['stale', 'disk', 'mem', 'load', 'wifi', 'route', 'units', 'nopid', 'pm2', 'sshfail'];
const CODES = ['kernel.oom', 'kernel.io_error', 'kernel.fault', 'nfs.down', 'link.down', 'nm.offline', 'nm.device_down',
  'wifi.down', 'unit.failed', 'ssh.login_failed', 'ssh.invalid_user', 'ssh.max_auth', 'sudo.auth_failed',
  'apparmor.denied', 'gpu.driver', 'usb.disconnect', 'docker.died', 'docker.oom', 'docker.unhealthy'];

test('hintFor covers alert keys and codes, with real i18n keys', () => {
  const all = [
    ...ALERT_KEYS.map((k) => ({ id: 'h/' + k })),
    { id: 'h/pm2-x', title: 'PM2 x tanpa PID', detail: 'status online tetapi proses tidak ada' },
    { id: 'h/gpu0-temp' }, { id: 'h/gpu1-vram' }, { id: 'h/gpulost-0000:01:00.0' },
    ...CODES.map((code) => ({ code })),
  ];
  for (const x of all) {
    const hint = hintFor(x);
    assert.ok(hint, JSON.stringify(x));
    assert.ok(en[hint.why], hint.why);
    assert.ok(en[hint.fix], hint.fix);
    if (hint.cmd) assert.ok(!/\b(rm|restart|kill|reboot|stop|start|enable|disable)\b/.test(hint.cmd), hint.cmd);
  }
  assert.equal(hintFor({ id: 'h/units' }).cmd, 'systemctl --failed');
  assert.equal(hintFor({ id: 'h/disk' }).cmd, 'df -h /');
  assert.equal(hintFor({ id: 'h/stale' }).cmd, 'systemctl status noc-agent');
  assert.equal(hintFor({ id: 'h/sshfail-1.1.1.1' }).cmd, 'journalctl -u ssh --since -1h');
});

test('alert.* events resolve via fields.alert; unknown gives null', () => {
  assert.ok(hintFor({ code: 'alert.raised', fields: { alert: 'forge/disk' } }));
  assert.equal(hintFor({ id: 'forge/zzz' }), null);
  assert.equal(hintFor({ code: 'ssh.log' }), null);
  assert.equal(hintFor({}), null);
  assert.equal(hintFor(null), null);
});

test('nopid detected from title (sig never reaches the UI)', () => {
  assert.equal(hintFor({ id: 'a/pm2-x', title: 'PM2 x tanpa PID' }).why, 'hint.nopid.why');
  assert.equal(hintFor({ id: 'a/pm2-x', title: 'PM2 x errored' }).why, 'hint.pm2.why');
});

test('failed services on macOS get launchctl commands', () => {
  const mac = (desc) => ({ state: { platform: 'darwin' }, inv: { units: [{ name: 'org.example.tunnel', desc }] } });
  const a = { id: 'mini/units', code: 'units.failed', params: { n: '1', units: 'org.example.tunnel' } };
  assert.equal(hintFor(a, mac('launchd system')).cmd, 'sudo launchctl print system/org.example.tunnel');
  assert.equal(hintFor(a, mac('launchd gui/501')).cmd, 'launchctl print gui/501/org.example.tunnel');
  assert.equal(hintFor(a, mac('')).cmd, 'sudo launchctl print system/org.example.tunnel');
  assert.equal(hintFor({ id: 'mini/units' }, mac('')).cmd, 'sudo launchctl list');
  assert.equal(hintFor({ code: 'unit.failed', fields: { unit: 'org.example.tunnel' } }, mac('launchd system')).cmd, 'sudo launchctl print system/org.example.tunnel');
  assert.equal(hintFor({ code: 'unit.failed' }).cmd, 'systemctl --failed');
});
