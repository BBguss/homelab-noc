import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import {
  ruleAction, shareAction, forwardAction, normPorts, isCidr, actionSummary, msgText, stateLevel, stepLines,
  enableCmd, hostMode, currentRules, runError, PRESETS, VERDICTS, POLICIES, PROTOS,
} from '../lib/actions.js';
import { configureSection, dialogBody, setView } from '../components/configure.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const id = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', id);
setLang('en');

const NOW = 1_800_000_000_000;
const ctx = (o = {}) => ({
  os: 'linux', supported: true, groups: ['firewall', 'sharing'], allowFile: '/etc/noc/actions.allow',
  backend: 'ufw', fwActive: true, defaultIn: 'deny', sshPorts: [22],
  ufwRules: [{ verdict: 'allow', proto: 'tcp', ports: '22' }, { verdict: 'allow', proto: 'tcp', ports: '443', from: '192.168.1.0/24', comment: 'web' }],
  ufwOther: ['ufw allow in on wg0'],
  ifaces: [{ name: 'eth0', v4: ['192.0.2.10/24'], up: true }, { name: 'eth1', v4: [], up: true }],
  uplink: 'eth0', managed: { fw: { enabled: false, policy: 'allow', rules: [] }, forwards: [] }, dnsmasq: false,
  ...o,
});
const hv = (o = {}, c = {}) => ({ name: 'pi', ctx: ctx(c), seenMs: NOW - 5000, connected: true, ...o });
const state = { now: NOW, hosts: {} };

test('rule form → fw_add action, with client-side checks', () => {
  assert.deepEqual(ruleAction({ verdict: 'allow', proto: 'tcp', ports: '22', from: '', comment: '' }),
    { action: { kind: 'fw_add', rule: { verdict: 'allow', proto: 'tcp', ports: '22' } } });
  assert.deepEqual(ruleAction({ verdict: 'deny', proto: 'udp', ports: '6000-6007', from: '10.0.0.0/8', comment: 'x' }).action.rule,
    { verdict: 'deny', proto: 'udp', ports: '6000:6007', from: '10.0.0.0/8', comment: 'x' });
  const err = (f) => ruleAction({ verdict: 'allow', proto: 'tcp', ports: '22', from: '', comment: '', ...f }).err;
  assert.equal(err({ ports: '22; rm -rf /' }), 'act.err.ports');
  assert.equal(err({ ports: '70000' }), 'act.err.ports');
  assert.equal(err({ ports: '10:5' }), 'act.err.ports');
  assert.equal(err({ from: 'example.com' }), 'act.err.from');
  assert.equal(err({ ports: '', from: '' }), 'act.err.target');
  assert.equal(err({ ports: '1:9', proto: 'any' }), 'act.err.range_proto');
  assert.equal(err({ verdict: 'limit', proto: 'udp' }), 'act.err.limit');
  assert.equal(err({ comment: '$(id)' }), 'act.err.comment');
  assert.equal(err({ verdict: 'drop' }), 'act.err.form');
});

test('ports and CIDR parsing', () => {
  assert.equal(normPorts(' 0022 '), '22');
  assert.equal(normPorts(''), '');
  assert.equal(normPorts('0'), null);
  assert.ok(isCidr('192.168.1.0/24') && isCidr('192.0.2.7') && isCidr('fd00::/8'));
  assert.ok(!isCidr('192.168.1.0/33') && !isCidr('300.1.1.1') && !isCidr('a b'));
});

test('share and forward forms', () => {
  const c = ctx();
  assert.equal(shareAction({ uplink: 'eth0', lan: 'eth0' }, c).err, 'act.err.same_iface');
  assert.equal(shareAction({ uplink: 'eth0', lan: 'eth1', addr: '' }, c).err, 'act.err.lan_needs_addr', 'eth1 has no IPv4');
  assert.equal(shareAction({ uplink: 'eth0', lan: 'eth1', addr: '192.168.50.1' }, c).err, 'act.err.lan_addr', 'prefix needed');
  assert.deepEqual(shareAction({ uplink: 'eth0', lan: 'eth1', addr: '192.168.50.1/24', dhcp: true }, c).action,
    { kind: 'share_on', share: { uplink: 'eth0', lan: 'eth1', dhcp: true, addr: '192.168.50.1/24' } });
  assert.deepEqual(forwardAction({ proto: 'tcp', port: '8080', iface: 'eth0', to: '192.168.50.20', toPort: '80', comment: '' }).action,
    { kind: 'forward_add', fwd: { proto: 'tcp', port: 8080, iface: 'eth0', to: '192.168.50.20', to_port: 80 } });
  assert.equal(forwardAction({ proto: 'tcp', port: '8080', iface: 'eth0', to: 'host.lan' }).err, 'act.err.to');
  assert.equal(forwardAction({ proto: 'tcp', port: 'x', iface: 'eth0', to: '192.168.50.20' }).err, 'act.err.ports');
});

test('summaries in both languages', () => {
  const a = { kind: 'fw_add', rule: { verdict: 'allow', proto: 'tcp', ports: '22', from: '192.168.1.0/24' } };
  assert.equal(actionSummary(a), 'Allow SSH (22/tcp) from 192.168.1.0/24');
  assert.equal(actionSummary({ kind: 'fw_default', policy: 'deny' }), 'Default for incoming connections: Block');
  assert.equal(actionSummary({ kind: 'forward_add', fwd: { proto: 'tcp', port: 8080, iface: 'eth0', to: '192.168.50.20', to_port: 0 } }),
    'Forward HTTP-alt (8080/tcp) on eth0 to 192.168.50.20:8080');
  assert.equal(actionSummary({ kind: 'fw_add', rule: { verdict: 'deny', proto: 'any', from: '203.0.113.0/24' } }), 'Block all ports from 203.0.113.0/24');
  setLang('id');
  try {
    assert.equal(actionSummary(a), 'Izinkan SSH (22/tcp) dari 192.168.1.0/24');
    assert.equal(msgText({ code: 'deny_ssh', msg: 'x', params: { port: 22 } }), 'Memblokir port 22 dari mana saja akan memutus SSH.');
  } finally { setLang('en'); }
  assert.equal(msgText({ code: 'brand_new', msg: 'Server text' }), 'Server text', 'unknown codes fall back to the server text');
});

test('every refusal / note code the backend emits has a translation in both languages', () => {
  const src = ['guard.rs', 'types.rs', 'plan.rs'].map((f) => fs.readFileSync(new URL('../../crates/noc-domain/src/action/' + f, import.meta.url), 'utf8')).join('\n')
    + fs.readFileSync(new URL('../../crates/noc-agent/src/actions/mod.rs', import.meta.url), 'utf8')
    + ['mod.rs', 'trial.rs', 'verify.rs', 'files.rs'].map((f) => fs.readFileSync(new URL('../../crates/noc-agent/src/update/' + f, import.meta.url), 'utf8')).join('\n')
    + fs.readFileSync(new URL('../../crates/noc-agent/src/actions/exec.rs', import.meta.url), 'utf8')
    + fs.readFileSync(new URL('../../crates/noc-web/src/actions.rs', import.meta.url), 'utf8');
  const codes = new Set([...src.matchAll(/(?:Msg::new|need|note)\(\s*"([a-z_]+)"/g)].map((m) => m[1]));
  assert.ok(codes.size > 20, [...codes].join(','));
  for (const c of codes) {
    if (c === 'bad_request') continue; // shown with the server's parser message
    assert.ok(en['act.msg.' + c], 'en act.msg.' + c);
    assert.ok(id['act.msg.' + c], 'id act.msg.' + c);
  }
  for (const k of Object.keys(en).filter((x) => /^(cfg|act|ev\.action)\./.test(x))) assert.ok(id[k], 'id ' + k);
  for (const v of VERDICTS) assert.ok(en['act.verdict.' + v]);
  for (const p of POLICIES) assert.ok(en['act.policy.' + p]);
  for (const p of PROTOS) assert.ok(en['act.proto.' + p]);
  for (const s of ['pending', 'running', 'applied', 'done', 'failed', 'rolled_back', 'refused', 'lost']) assert.ok(en['cfg.state.' + s] && id['cfg.state.' + s]);
  assert.ok(PRESETS.find((p) => p.id === 'ssh' && p.ports === '22'));
});

test('state colours follow the status palette', () => {
  assert.deepEqual(['pending', 'running', 'applied', 'done', 'failed', 'rolled_back', 'refused', 'lost'].map(stateLevel),
    ['info', 'info', 'info', 'good', 'crit', 'warn', 'warn', 'warn']);
});

test('steps are shown exactly, files with their contents', () => {
  const l = stepLines([
    { op: 'run', argv: ['/usr/sbin/ufw', 'allow', 'from', '192.168.1.0/24', 'to', 'any', 'port', '22', 'proto', 'tcp', 'comment', 'my box'], check: true },
    { op: 'write', path: '/etc/noc/actions/noc.nft', content: 'table inet noc {}\n', mode: 0o600 },
    { op: 'input', argv: ['/usr/sbin/nft', '-f', '-'], input: 'flush ruleset' },
    { op: 'remove', path: '/etc/sysctl.d/90-noc-forward.conf' },
    { op: 'run', argv: ['/usr/bin/systemctl', 'disable', 'x'], check: false },
  ]);
  assert.equal(l[0].line, "/usr/sbin/ufw allow from 192.168.1.0/24 to any port 22 proto tcp comment 'my box'");
  assert.deepEqual(l[1], { line: 'write /etc/noc/actions/noc.nft (mode 0600)', body: 'table inet noc {}\n' });
  assert.equal(l[2].line, '/usr/sbin/nft -f - <<EOF');
  assert.equal(l[3].line, 'delete /etc/sysctl.d/90-noc-forward.conf');
  assert.ok(l[4].line.endsWith('(allowed to fail)'));
});

test('enable command writes the allow file and a ReadWritePaths drop-in', () => {
  const c = enableCmd(ctx());
  assert.ok(c.startsWith('echo firewall,sharing | sudo tee /etc/noc/actions.allow && '));
  assert.ok(c.includes('ReadWritePaths=-/etc/noc -/etc/ufw') && c.includes('noc-agent.service.d/actions.conf'));
  assert.ok(c.endsWith('sudo systemctl restart noc-agent'));
});

test('host modes and rules by backend', () => {
  assert.equal(hostMode(null), 'none');
  assert.equal(hostMode(hv({}, { supported: false, os: 'windows' })), 'unsupported');
  assert.equal(hostMode(hv({}, { groups: [] })), 'off');
  assert.equal(hostMode(hv({ connected: false })), 'stale');
  assert.equal(hostMode(hv()), 'ready');
  assert.equal(currentRules(ctx()).length, 2);
  assert.deepEqual(currentRules(ctx({ backend: 'nft', managed: { fw: { rules: [{ verdict: 'deny', proto: 'tcp', ports: '23' }] }, forwards: [] } })),
    [{ verdict: 'deny', proto: 'tcp', ports: '23' }]);
});

test('run errors map to dialog messages', () => {
  assert.equal(runError(403, { error: 'invalid' }).key, 'act.err.reauth');
  assert.equal(runError(401, null).then, 'login');
  assert.equal(runError(409, { error: 'changed', msg: { code: 'changed' } }).then, 'repreview');
  assert.equal(runError(422, { error: 'refused', msg: { code: 'deny_ssh' } }).msg.code, 'deny_ssh');
  assert.equal(runError(500, null).params.status, 500);
});

test('configure section: off host shows the enable command, ready host the cards', () => {
  const off = String(configureSection(state, { hosts: [hv({}, { groups: [] })], jobs: [] }, 'pi'));
  assert.ok(off.includes('Configuration changes are off on pi') && off.includes('sudo tee /etc/noc/actions.allow'));
  assert.ok(String(configureSection(state, { hosts: [], jobs: [] }, 'pi')).includes('does not take configuration changes'));
  const v = { hosts: [hv()], jobs: [{ id: 'j1', host: 'pi', action: { kind: 'fw_enable' }, plan: { undo: { kind: 'fw_disable' } }, state: 'done', createdMs: NOW, by: 'Firefox', output: 'Firewall is active' }] };
  const out = String(configureSection(state, v, 'pi', { picker: ['pi', 'nas'] }));
  for (const s of ['Firewall', 'data-cfg="policy"', 'aria-pressed="true"', 'data-cfg="rule_del"', '192.168.1.0/24', '1 other rule managed',
    'data-cfg-form="rule"', 'Internet sharing', 'data-cfg-form="share"', 'Port forwarding', 'data-cfg-form="forward"',
    'Recent changes', 'sev good', 'data-cfg="undo"', 'data-cfg-host', 'SSH port 22 is always kept open']) {
    assert.ok(out.includes(s), s);
  }
  assert.ok(out.includes('name="dhcp" disabled'), 'no dnsmasq → DHCP off');
  const stale = String(configureSection(state, { hosts: [hv({ connected: false })], jobs: [] }, 'pi'));
  assert.ok(stale.includes('note warn') && stale.includes('disabled'));
  const fwOnly = String(configureSection(state, { hosts: [hv({}, { groups: ['firewall'] })], jobs: [] }, 'pi'));
  assert.ok(fwOnly.includes('Changing the sharing &amp; port forwards is off') && !fwOnly.includes('data-cfg-form="share"'));
  setView(null);
});

test('confirm dialog: summary, notes, exact steps, re-auth field; refusals explained', () => {
  const plan = { summary: 'x', steps: [{ op: 'run', argv: ['/usr/sbin/ufw', 'allow', '22/tcp'], check: true }], rules: ['allow 22/tcp'],
    notes: [{ code: 'dhcp_skipped', msg: '' }], fingerprint: 'f' };
  const a = { kind: 'fw_add', rule: { verdict: 'allow', proto: 'tcp', ports: '22' } };
  const d = String(dialogBody({ host: 'pi', action: a, plan, unlocked: false, pinHere: true }));
  for (const s of ['Change on pi', 'Allow SSH (22/tcp) from anywhere', 'note info', '/usr/sbin/ufw allow 22/tcp', 'allow 22/tcp', 'password or PIN', 'data-cfg-apply']) assert.ok(d.includes(s), s);
  assert.ok(!String(dialogBody({ host: 'pi', action: a, plan, unlocked: true })).includes('name="secret"'), 'unlocked: no password');
  const r = String(dialogBody({ host: 'pi', action: a, err: { msg: { code: 'ssh_needed', params: { port: 22 } } } }));
  assert.ok(r.includes('Cannot change pi') && r.includes('SSH (22/tcp) would be blocked') && !r.includes('data-cfg-apply'));
});

test('action audit events are summarised in the viewer language', async () => {
  const { eventMsg } = await import('../lib/i18n.js');
  const ev = { code: 'action.done', msg: 'Change on pi done: Stop internet sharing', params: { summary: 'Stop internet sharing', action: '{"kind":"share_off"}' } };
  setLang('id');
  try {
    assert.equal(eventMsg(ev), 'Perubahan diterapkan: Hentikan berbagi internet');
    assert.equal(eventMsg({ ...ev, params: { summary: 'x', action: '{bad' } }), 'Perubahan diterapkan: x');
  } finally { setLang('en'); }
});
