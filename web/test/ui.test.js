import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import { h } from '../lib/dom.js';
import { sevPill, meter, issueRow, cmdCopy, hostTag, table, empty, hostColor } from '../components/ui.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
setDict('en', en);
setLang('en');
const s = (x) => String(x);
const EVIL = '<img src=x onerror=alert(1)>';

test('sevPill: class and localised text', () => {
  const out = s(sevPill('crit'));
  assert.ok(out.includes('class="sev crit"'), out);
  assert.ok(out.includes(en['sev.crit']));
  assert.ok(s(sevPill('ok')).includes('class="sev ok"'));
  // Unknown/hostile severities never reach the class attribute.
  const bad = s(sevPill('"><script>'));
  assert.ok(!bad.includes('<script>'), bad);
  assert.ok(bad.includes('class="sev info"'), bad);
});

test('issueRow escapes, is a details element, carries hint and command', () => {
  const a = { id: 'forge/disk', sev: 'warn', host: 'forge', title: EVIL, detail: 'root ' + EVIL, since: Date.UTC(2026, 10, 16, 8, 41) };
  const out = s(issueRow(a, { why: 'hint.disk.why', fix: 'hint.disk.fix', cmd: 'df -h /' }));
  assert.ok(out.startsWith('<details'), out);
  assert.ok(out.includes('class="issue"'));
  assert.ok(out.includes('<summary'));
  assert.ok(!out.includes('<img'), out);
  assert.ok(out.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(out.includes('df -h /'));
  assert.ok(out.includes(en['hint.disk.why']));
  assert.ok(out.includes(en['hint.disk.fix']));
  assert.ok(out.includes('data-copy'));
  assert.ok(out.includes('data-key="forge/disk"'));
});

test('issueRow without hint or command still renders the detail', () => {
  const a = { id: 'x/y', sev: 'crit', host: 'x', title: 'T', detail: 'D', since: 0 };
  const out = s(issueRow(a, null));
  assert.ok(out.includes('D'));
  assert.ok(!out.includes('data-copy'));
  const noCmd = s(issueRow(a, { why: 'hint.disk.why', fix: 'hint.disk.fix' }));
  assert.ok(!noCmd.includes('data-copy'));
});

test('cmdCopy escapes the command', () => {
  const out = s(cmdCopy("journalctl -g 'a<b'"));
  assert.ok(out.includes('<div class="cmd"><code>journalctl -g &#39;a&lt;b&#39;</code>'), out);
  assert.ok(out.includes('data-copy'));
  assert.ok(out.includes(en['cmd.copy']));
});

test('table escapes cell values, passes nested h, renders row attributes', () => {
  const cols = [{ key: 'name', label: 'Name' }, { key: 'v', label: 'V', cls: 'n' }, { key: 'x', label: 'X' }];
  const rows = [{ name: EVIL, v: 3, x: h`<b>${'ok'}</b>` }];
  const out = s(table(cols, rows, (r) => ({ 'data-go': '#host/' + r.name })));
  assert.ok(!out.includes('<img'), out);
  assert.ok(out.includes('&lt;img'));
  assert.ok(out.includes('<td class="n">3</td>'), out);
  assert.ok(out.includes('<th class="n">V</th>'), out);
  assert.ok(out.includes('<b>ok</b>'));
  assert.ok(out.includes('data-go="#host/&lt;img'), out);
});

test('table: null cells render a dash', () => {
  const out = s(table([{ key: 'a', label: 'A' }], [{ a: null }]));
  assert.ok(out.includes('<td>—</td>'), out);
});

test('hostColor: 5 hosts get 5 distinct slots, stable when a host joins', () => {
  const mk = (names) => ({ hosts: Object.fromEntries(names.map((n) => [n, { name: n }])) });
  const five = ['echo', 'alpha', 'delta', 'charlie', 'bravo'];
  const st = mk(five);
  const got = five.map((n) => hostColor(st, n));
  assert.equal(new Set(got).size, 5);
  for (const c of got) assert.match(c, /^--s[1-5]$/);
  assert.equal(hostColor(st, 'nope'), '--muted');
  // Each host keeps its slot when another joins, unless the newcomer wants a taken slot first.
  const two = mk(['forge', 'atlas']);
  const a = hostColor(two, 'forge'), k = hostColor(two, 'atlas');
  const three = mk(['forge', 'atlas', 'NAS-Home']);
  const moved = [hostColor(three, 'forge') !== a, hostColor(three, 'atlas') !== k].filter(Boolean).length;
  assert.ok(moved <= 1);
});

test('hostTag whitelists the colour variable and escapes the name', () => {
  const out = s(hostTag(EVIL, '--s2'));
  assert.ok(out.includes('var(--s2)'));
  assert.ok(!out.includes('<img'));
  const bad = s(hostTag('a', 'red;background:url(x)'));
  assert.ok(!bad.includes('url('), bad);
});

test('meter: label, percentage, level colour', () => {
  const out = s(meter('Disk', 91.4, 'crit'));
  assert.ok(out.includes('class="meter"'));
  assert.ok(out.includes('91%'));
  assert.ok(out.includes('--v:91.4%'), out);
  assert.ok(out.includes('var(--crit)'));
  const none = s(meter('Disk', null));
  assert.ok(none.includes('—'));
  assert.ok(none.includes('--v:0%'));
});

test('empty uses an i18n key', () => {
  assert.ok(s(empty('hosts.none')).includes(en['hosts.none']));
});

test('table rowAttrs: event handlers and style are dropped', () => {
  const out = String(table([{ key: 'a', label: 'A' }], [{ a: 1 }], () => ({ onclick: 'alert(1)', ONMOUSEOVER: 'x', style: 'color:red', 'data-go': '#hosts' })));
  assert.ok(!/onclick|onmouseover|style=/i.test(out), out);
  assert.ok(out.includes('data-go="#hosts"'));
});

test('isRecovery: cleared alerts and *.recovered / pulih events', async () => {
  const { isRecovery } = await import('../components/ui.js');
  assert.equal(isRecovery({ code: 'alert.cleared' }), true);
  assert.equal(isRecovery({ code: 'docker.recovered' }), true);
  assert.equal(isRecovery({ code: 'unit.state', fields: { state: 'pulih' } }), true);
  assert.equal(isRecovery({ code: 'unit.failed', sev: 'crit' }), false);
  assert.equal(isRecovery(null), false);
});
