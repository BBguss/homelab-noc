// Daily report, incident, maintenance, noise, NAS / PVE and agent versions.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang, eventMsg } from '../lib/i18n.js';
import { createStore } from '../lib/store.js';
import { alertWords } from '../lib/altext.js';
import { getJson, postJson } from '../lib/api.js';
import { eventRef, incidentHref, incidentView, chartsFor, coverage } from '../lib/incident.js';
import { shiftDay, pickDay, reportView } from '../lib/report.js';
import { windows, minutesOf } from '../lib/maint.js';
import { diskFailures, volumeLevel, guestBackup, guestLevel, guestCounts, packageLevel } from '../lib/platform.js';
import { updateRows, reasonText, jobOf, manualCmd } from '../lib/agentupd.js';
import { actionSummary } from '../lib/actions.js';
import * as M from '../components/maint.js';
import * as N from '../components/noise.js';
import { nasSection } from '../components/nas.js';
import { pveSection } from '../components/pve.js';
import { agentVersions, updateForm } from '../components/agentupd.js';
import * as report from '../pages/report.js';
import * as incident from '../pages/incident.js';
import * as alerts from '../pages/alerts.js';

for (const l of ['en', 'id']) setDict(l, JSON.parse(fs.readFileSync(new URL(`../i18n/${l}.json`, import.meta.url), 'utf8')));
setLang('en');
const NOW = new Date('2026-12-22T14:00').getTime(), M1 = 60_000;
const alert = (o) => ({ id: 'mini/disk:/', host: 'mini', sev: 'crit', title: 'Disk <full>', detail: '96%', since: NOW - 20 * M1, ...o });
function state(o = {}) {
  const s = createStore();
  const host = (name, x = {}) => ({ name, lastSeen: NOW, online: true, ...x });
  s.dispatch({ type: 'snapshot', snap: { now: NOW, build: 'abc1234', built: NOW, hosts: [host('mini', o.mini), host('nas', o.nas)], events: [], alerts: o.alerts || [], ...o.snap } });
  return s.get();
}

test('snapshot and host updates carry build, link and maintenance', () => {
  const m = { since: NOW, until: NOW + M1, by: 'x', reason: '' };
  const s = state({ mini: { link: 'late', maintenance: m } });
  assert.equal(s.build, 'abc1234');
  assert.equal(s.hosts.mini.link, 'late');
  assert.deepEqual(s.hosts.mini.maintenance, m);
  assert.equal(s.hosts.nas.maintenance, null);
});
test('alertWords: helper wins only with a code; hub text otherwise', () => {
  const help = (a) => ({ title: 'T ' + a.code });
  assert.deepEqual(alertWords({ code: 'disk.full', title: 'a', detail: 'b' }, help), { title: 'T disk.full', detail: 'b' });
  assert.deepEqual(alertWords({ title: 'a', detail: 'b' }, help), { title: 'a', detail: 'b' });
  assert.deepEqual(alertWords({ code: 'x', title: 'a' }, () => { throw new Error('x'); }), { title: 'a', detail: '' });
});
test('api: a hub without the endpoint is told from a missing thing and a lost connection', async () => {
  const f = (status, text) => async () => ({ ok: status < 400, status, text: async () => text });
  assert.deepEqual((await getJson('/x', f(200, '[1]'))).data, [1]);
  assert.equal((await getJson('/x', f(404, 'not found'))).err, 'old');
  assert.equal((await getJson('/x', f(404, '{"error":{"code":"A","message":"b"}}'))).err, 'missing');
  assert.equal((await postJson('/x', {}, f(405, ''))).err, 'old');
  const r = await postJson('/x', {}, f(409, '{"error":{"code":"A","message":"b"}}'));
  assert.deepEqual([r.err, r.code, r.msg], ['http', 'A', 'b']);
  assert.equal((await getJson('/x', async () => { throw new Error('x'); })).err, 'net');
});

test('incident: links from alert events', () => {
  assert.deepEqual(eventRef({ code: 'alert.raised', ts: 9, fields: { alert: 'a' } }), { id: 'a', ts: 9 });
  assert.deepEqual(eventRef({ code: 'alert.cleared', ts: 900, fields: { alert: 'a', active_ms: '300' } }), { id: 'a', ts: 600 });
  assert.equal(eventRef({ code: 'ssh.login_ok', ts: 9, fields: { alert: 'a' } }), null);
  assert.equal(eventRef({ code: 'alert.raised', ts: 9 }), null);
  assert.equal(incidentHref('mini/disk:/', 5), '#incident?id=mini%2Fdisk%3A%2F&ts=5');
});
const S = NOW - 40 * M1;
const inc = (o = {}) => ({
  alert: { id: 'mini/disk:/', host: 'mini', sev: 'crit', title: 'Disk <full>', detail: '96%', since: S, cleared: S + 10 * M1, active: false, ...o.alert },
  from: S - 10 * M1, to: S + 15 * M1, truncated: false,
  items: [
    { ts: S, kind: 'alert', id: 'mini/disk:/', host: 'mini', sev: 'crit', code: 'alert.raised', params: { title: 'Disk <full>', detail: '96%' }, msg: 'x' },
    { ts: S - M1, kind: 'event', id: 'e1', host: 'mini', sev: 'info', code: '', params: {}, msg: 'backup <b>started</b>' },
    { ts: S + M1, kind: 'alert', id: 'nas/x', host: 'nas', sev: 'warn', code: 'alert.raised', params: { title: 'Slow', detail: '' }, msg: 'y' },
    { ts: S + 2 * M1, kind: 'alert', id: 'mini/disk:/', host: 'mini', sev: 'info', code: 'alert.acked', params: { title: 'Disk', by: 'sam', mode: 'ack' }, msg: 'z' },
    { ts: S + 10 * M1, kind: 'alert', id: 'mini/disk:/', host: 'mini', sev: 'info', code: 'alert.cleared', params: { title: 'Disk', active_ms: '600000' }, msg: 'z' },
  ], ...o.top });
test('incident: order, duration, who acked, unknown end is not "recovered"', () => {
  const v = incidentView(inc(), NOW);
  assert.deepEqual([v.status, v.dur, v.acks[0].by, v.others], ['cleared', 10 * M1, 'sam', ['nas']]);
  assert.deepEqual(v.rows.map((r) => r.i.ts), [...v.rows.map((r) => r.i.ts)].sort());
  const noEnd = inc({ alert: { cleared: undefined } }); noEnd.items.pop();
  assert.deepEqual([incidentView(noEnd, NOW).status, incidentView(noEnd, NOW).dur], ['unknown', null]);
  noEnd.alert.active = true;
  assert.deepEqual([incidentView(noEnd, NOW).status, incidentView(noEnd, NOW).dur], ['active', 40 * M1]);
});
test('incident: charts follow the rule and the history that exists', () => {
  const hist = { ts: Array.from({ length: 20 }, (_, i) => S + i * 1000), ctemp: [50], dtemp: [], gutil: [], gtemp: [] };
  assert.deepEqual(chartsFor({ id: 'mini/temp:cpu', host: 'mini' }, { hist }), ['temp', 'cpu']);
  assert.equal(chartsFor({ id: 'mini/gputemp:0', host: 'mini' }, { hist }).includes('gpu'), false);
  assert.equal(coverage({ hist }, S, S + M1, S), 'full');
  assert.equal(coverage({ hist }, S - M1, S + M1, S - M1), 'part');
  assert.equal(coverage({ hist }, S - 9 * M1, S - M1, S - 5 * M1), 'none');
  assert.equal(coverage(null, 0, 1, 0), 'none');
});
test('incident page: escapes, says when cut, explains 404 kinds', () => {
  const p = { id: 'mini/disk:/', ts: String(S) }, st = state();
  assert.match(String(incident.render(st, {})), /Timeline button/);
  incident._set(p, { data: inc({ top: { truncated: true } }) });
  const x = String(incident.render(st, p));
  assert.ok(!x.includes('<full>') && !x.includes('<b>started'));
  assert.match(x, /Not everything is shown/);
  assert.match(x, /sam at /);
  assert.match(x, /No measurements for this period/);
  assert.match(x, /class="inc-i warn other"/);
  incident._set(p, { err: 'old' }); assert.match(String(incident.render(st, p)), /too old to show timelines/);
  incident._set(p, { err: 'missing' }); assert.match(String(incident.render(st, p)), /no longer in the event log/);
});

const item = (o) => ({ id: 'mini/disk:/', host: 'mini', code: '', params: {}, title: 'Disk full', detail: '96%', sev: 'crit', ts: NOW - 20 * M1, times: 1, ...o });
const rep = (o = {}) => ({ day: '2026-12-22', hosts: [{ host: 'mini', downMs: 0, raised: 0, cleared: 0 }, { host: 'nas', downMs: 0, raised: 0, cleared: 0 }], broke: [], recovered: [], action: [], quiet: ['mini', 'nas'], ...o });
test('report: days', () => {
  assert.equal(shiftDay('2026-03-01', -1), '2026-02-28');
  assert.equal(shiftDay('2026-12-31', 1), '2027-01-01');
  assert.equal(pickDay('2026-12-20', '2026-12-22'), '2026-12-20');
  for (const bad of ['2026-12-23', '2026-02-31', 'x', undefined]) assert.equal(pickDay(bad, '2026-12-22'), '2026-12-22');
});
test('report: outcome of what broke', () => {
  const v = reportView(rep({ broke: [item({ id: 'a', sev: 'warn' }), item({ id: 'b' })], recovered: [item({ id: 'a', activeMs: M1 }), item({ id: 'z' })] }), { alerts: [{ id: 'b' }] });
  assert.deepEqual(v.broke.map((x) => [x.id, x.still, x.back]), [['b', true, false], ['a', false, true]]);
  assert.equal(v.earlier, 1);
});
test('report page: "nothing needs action" only when that is known', () => {
  const p = {};
  report._set('2026-12-22', { data: rep() });
  let x = String(report.render(state(), p));
  assert.match(x, /Nothing needs action/); assert.match(x, /Quiet so far/);
  x = String(report.render(state({ nas: { online: false, lastSeen: NOW - 9 * M1 } }), p));
  assert.ok(!x.includes('Nothing needs action')); assert.match(x, /state is unknown: nas/);
  x = String(report.render(state({ alerts: [alert({ ack: { mode: 'ack', by: 'x', at: NOW } })] }), p));
  assert.match(x, /Not counted: 1 still active/);
  report._set('2026-12-22', { data: rep({ action: [item()], broke: [item({ times: 3 })], quiet: ['nas'] }) });
  x = String(report.render(state({ alerts: [alert()] }), p));
  assert.match(x, /1 thing needs action/); assert.match(x, /×3/); assert.match(x, /data-ack-act="ack"/);
  for (const [err, re] of [['old', /too old for the daily report/], ['net', /could not be loaded/]]) {
    report._set('2026-12-22', { err }); x = String(report.render(state(), p));
    assert.match(x, re); assert.ok(!x.includes('Nothing needs action'));
  }
});

test('maintenance: windows, minutes', () => {
  const w = (host, until) => ({ host, since: NOW - M1, until, by: 'sam', reason: 'disk <swap>' });
  assert.deepEqual(windows({ now: NOW }, [w('b', NOW + 9), w('a', NOW + 5), w('c', NOW)]).map((m) => m.host), ['a', 'b']);
  assert.deepEqual(windows(state({ mini: { maintenance: { until: NOW + 9 } } }), null).map((m) => m.host), ['mini']);
  assert.deepEqual(minutesOf('60'), { minutes: 60 });
  assert.deepEqual(minutesOf('custom', '2', 'd'), { minutes: 2880 });
  for (const [n, u] of [['4', 'm'], ['8', 'd'], ['', 'h'], ['x', 'h']]) assert.ok(minutesOf('custom', n, u).err);
});
test('maintenance: bar, banner, buttons; nothing on an old hub', () => {
  const st = state();
  M._set([{ host: 'mini', since: NOW - M1, until: NOW + 30 * M1, by: 'sam', reason: 'disk <swap>' }]);
  assert.match(String(M.maintBar(st)), /30 m/); assert.equal(M.maintBar(st, 'mini'), '');
  const b = String(M.maintBanner(st, 'mini'));
  assert.match(b, /data-maint-end="mini"/); assert.match(b, /still recorded/); assert.ok(!b.includes('<swap>'));
  assert.equal(M.maintButton(st, 'mini'), ''); assert.match(String(M.maintButton(st, 'nas')), /data-maint-start="nas"/);
  assert.match(String(M.maintSection(st)), /disk &lt;swap&gt;/);
  assert.match(String(M.startForm(['mini'], 'mini')), /maxlength="200"/);
  M._set(null, false);
  assert.equal(M.maintSection(st), ''); assert.equal(M.maintButton(st, 'nas'), '');
});
test('noise: advice in plain words, no invented figures', () => {
  const r = (o) => ({ id: 'mini/x', host: 'mini', code: '', title: 'CPU <hot>', raised: 10, shortLived: 9, medianMs: M1, maxMs: M1, acked: 0, score: 80, advice: 'short', ...o });
  N._set({ data: { days: 7, alerts: [r(), r({ id: 'nas/y', medianMs: null, advice: 'new_code', lastTs: 5 })] } });
  const x = String(N.noiseSection(state()));
  assert.match(x, /90% gone within 2 min/); assert.match(x, /clears by itself/); assert.match(x, /has not cleared yet/);
  assert.ok(!x.includes('<hot>')); assert.equal(x.split('href="#incident').length, 2);
  N._set({ data: { days: 7, alerts: [] } }); assert.match(String(N.noiseSection(state())), /no noise/);
  N._set({ err: 'old' }); assert.equal(N.noiseSection(state()), '');
  assert.match(String(alerts.render(state(), {})), /Timeline/i);
});

test('platform levels: unknown is never healthy', () => {
  assert.deepEqual(['raid0', 'SHR', 'raid_6', 'single', '', 'odd'].map(diskFailures), [0, 1, 2, 0, null, null]);
  assert.deepEqual(['normal', 'crashed', 'degraded', '', 'odd'].map(volumeLevel), ['good', 'crit', 'crit', 'muted', 'warn']);
  assert.equal(packageLevel({ status: 'stopped', enabled: false }), 'muted');
  assert.equal(guestBackup({}).level, 'muted');
  assert.equal(guestBackup({ lastBackup: 0, backupJob: false }).key, 'pve.bk.none');
  assert.equal(guestBackup({ lastBackup: 5, backupJob: false }).level, 'warn');
  assert.equal(guestLevel({ status: 'stopped', onboot: true }), 'crit');
  assert.deepEqual(guestCounts([{ template: true }, { status: 'stopped', onboot: true, backupJob: false }]), { total: 1, running: 0, down: 1, nobackup: 1, noboot: 0 });
});
test('NAS and PVE sections only where the facts exist', () => {
  const none = { name: 'mini', inv: {} };
  assert.equal(nasSection(none, NOW), ''); assert.equal(pveSection(none, NOW), '');
  assert.equal(pveSection({ name: 'm', inv: { virt: { kind: 'libvirt', guests: [] } } }, NOW), '');
  const x = String(nasSection({ name: 'nas', inv: { syno: { model: 'DS1', dsm: '7.2', volumes: [{ path: '/volume1', status: 'normal', raid: 'raid0', fs: 'btrfs', total: 100, used: 50 }], packages: [], backups: [{ name: 'b', result: 'failed', lastOk: 0, lastRun: 1, err: '<e>' }] } } }, NOW));
  assert.match(x, /One disk failure loses \/volume1/); assert.match(x, /No successful run known/); assert.ok(!x.includes('<e>'));
  const y = String(pveSection({ name: 'pve', inv: { virt: { kind: 'pve', version: '8', guests: [{ id: 1, name: 'db', kind: 'lxc', status: 'stopped', onboot: true, mem: 0, memMax: 5, lastBackup: 0, backupJob: false }] } } }, NOW));
  assert.match(y, /1 should be running/); assert.match(y, /No backup job/);
});

test('agent versions: nothing on an old hub, reasons, manual command, progress', () => {
  const st = state();
  assert.equal(agentVersions(st, { agents: [{ host: 'mini' }] }, 'https://hub'), '');
  const rows = [{ host: 'nas', status: 'current', build: 'n', built: NOW }, { host: 'mini', status: 'old', build: 'o', built: 1, canUpdate: true, updateTo: 'n' }, { host: 'pi', status: 'unknown', build: '', built: 0, canUpdate: false, updateReason: { code: 'agent_too_old', msg: 'x' } }];
  assert.deepEqual(updateRows({ hosts: rows }).map((a) => a.host), ['mini', 'pi', 'nas']);
  const v = { hosts: rows, jobs: [{ id: 'j', host: 'mini', state: 'running', action: { kind: 'agent_update' }, createdMs: 1 }], ids: {} };
  const x = String(agentVersions(st, v, 'https://hub'));
  assert.match(x, /1 outdated/); assert.match(x, /too old to update itself/); assert.match(x, /Installing/);
  assert.equal(x.split('data-agu="').length, 2); assert.match(x, /aria-busy/);
  assert.match(x, /curl -fsSL https:\/\/hub\/install\.sh \| sudo sh/);
  assert.match(manualCmd('https://hub', 'windows'), /install\.ps1/);
  const nc = { updateReason: { code: 'not_connected', msg: 'x' } };
  assert.match(reasonText(nc), /older build.*by hand/); assert.match(reasonText(nc, true), /not reporting/);
  assert.equal(reasonText({ updateReason: { code: 'new', msg: 'Because' } }), 'Because');
  assert.equal(jobOf([{ id: 'a', host: 'mini', action: { kind: 'fw_add' } }], 'mini'), null);
  assert.ok(!String(updateForm({ host: 'mini', unlocked: true })).includes('type="password"'));
  assert.equal(actionSummary({ kind: 'agent_update', build: 'n' }), 'Update the agent to build n');
});
test('every page renders in Indonesian without missing keys', () => {
  setLang('id');
  report._set('2026-12-22', { data: rep({ action: [item()], broke: [item()], recovered: [item({ activeMs: M1 })] }) });
  const p = { id: 'mini/disk:/', ts: String(S) };
  incident._set(p, { data: inc() });
  M._set([]); N._set({ data: { alerts: [] } });
  const x = [report.render(state(), {}), incident.render(state(), p), alerts.render(state(), {})].join('');
  assert.ok(!/>\s*(rep|inc|mnt|noi)\.[a-z_.]+\s*</.test(x));
  setLang('en');
});
test('incident page: the current ack is named once', () => {
  const p = { id: 'mini/disk:/', ts: String(S) };
  incident._set(p, { data: inc({ alert: { cleared: undefined, active: true }, top: { items: [] } }) });
  const x = String(incident.render(state({ alerts: [alert({ ack: { mode: 'ack', by: 'sam', at: NOW } })] }), p));
  assert.match(x, />sam at /);
});
test('report: a day without data is not an error and not a quiet day', () => {
  report._set('2026-12-01', { err: 'missing', status: 404, code: 'NO_DATA' });
  const x = String(report.render(state(), { day: '2026-12-01' }));
  assert.match(x, /No data for this day/);
  assert.ok(!/could not be loaded|Nothing needs action|quiet day/.test(x));
});
test('maintenance events in both languages', () => {
  const e = (code, params) => eventMsg({ code, params, msg: 'hub text' });
  assert.equal(e('maint.started', { host: 'mini', by: 'sam', reason: 'disk' }), 'Maintenance started by sam: disk');
  assert.equal(e('maint.started', { host: 'mini', by: 'sam', reason: '' }), 'Maintenance started by sam');
  assert.equal(e('maint.ended', { host: 'mini', reason: 'manual', by: 'sam' }), 'Maintenance ended early by sam');
  assert.equal(e('maint.ended', { host: 'mini', reason: 'expired' }), 'Maintenance ended: the time was up');
  setLang('id');
  assert.equal(e('maint.ended', { host: 'mini', reason: 'expired' }), 'Pemeliharaan berakhir: waktunya habis');
  setLang('en');
});
