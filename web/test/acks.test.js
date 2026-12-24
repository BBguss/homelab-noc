import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang, eventMsg } from '../lib/i18n.js';
import { createStore, overall, hostStatus, hostRow } from '../lib/store.js';
import { activeAlerts, ackedAlerts, isAcked, withAck } from '../lib/alerts.js';
import { urgency } from '../lib/urgency.js';
import { todayFacts } from '../widgets/today.js';
import { pickAlerts } from '../widgets/alerts.js';
import { renderRail } from '../components/rail.js';
import { alertRow, staleChip, resolve, renderInspector, areaAlerts } from '../components/inspect.js';
import { ackControls, runAck, ackError, _reset } from '../components/ackctl.js';
import * as alertsPage from '../pages/alerts.js';

setDict('en', JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8')));
setDict('id', JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8')));
setLang('en');

const NOW = new Date(2026, 11, 9, 12, 0, 0).getTime();
const H = 3600e3;
const HOSTS = [
  { name: 'forge', online: true, lastSeen: NOW, metrics: { ts: NOW }, state: {} },
  { name: 'nas', online: false, lastSeen: NOW - 7 * 60000, metrics: { ts: NOW - 7 * 60000 }, state: {} },
];
const ALERTS = [
  { id: 'forge/disk', host: 'forge', sev: 'crit', title: 'Disk full', detail: '99%', since: NOW - 5000 },
  { id: 'forge/units', host: 'forge', sev: 'warn', title: 'Unit failed', detail: 'x.service', since: NOW - 5000, ack: { mode: 'ack', by: 'Firefox', at: NOW - 1000 } },
  { id: 'nas/units', host: 'nas', sev: 'warn', title: 'Synology unit', detail: 'synoindex', since: NOW - 9000, ack: { mode: 'mute', by: 'Firefox', at: NOW - 2000 } },
  { id: 'nas/pm2-x', host: 'nas', sev: 'crit', title: 'PM2 x stopped', detail: '', since: NOW - 9000, ack: { mode: 'snooze', until: NOW + H, by: 'me', at: NOW - 3000 } },
  { id: 'nas/stale', host: 'nas', sev: 'crit', title: 'Agent not reporting', detail: '', since: NOW - 60000 },
];

function mk(alerts = ALERTS) {
  const store = createStore();
  store.dispatch({ type: 'snapshot', snap: { version: 'v', now: NOW, hosts: HOSTS, events: [], alerts } });
  return store;
}

test('isAcked: ack and mute hold, snooze until it runs out', () => {
  assert.equal(isAcked(ALERTS[0], NOW), false);
  assert.equal(isAcked(ALERTS[1], NOW), true);
  assert.equal(isAcked(ALERTS[2], NOW), true);
  assert.equal(isAcked(ALERTS[3], NOW + H - 1), true);
  assert.equal(isAcked(ALERTS[3], NOW + H), false);
  assert.equal(isAcked({ ack: {} }, NOW), false);
});

test('activeAlerts / ackedAlerts split the list', () => {
  const s = mk().get();
  assert.deepEqual(activeAlerts(s).map((a) => a.id), ['forge/disk', 'nas/stale']);
  assert.deepEqual(ackedAlerts(s).map((a) => a.id), ['forge/units', 'nas/units', 'nas/pm2-x']);
  assert.deepEqual(activeAlerts({}), []);
  // A run-out snooze counts again on the hub clock.
  assert.equal(activeAlerts({ ...s, now: NOW + H }).length, 3);
});

test('withAck sets and removes one alert ack without touching others', () => {
  const out = withAck(ALERTS, 'forge/disk', { mode: 'ack', by: 'x', at: 1 });
  assert.equal(out[0].ack.mode, 'ack');
  assert.equal(ALERTS[0].ack, undefined);
  const back = withAck(out, 'forge/disk', null);
  assert.equal('ack' in back[0], false);
  assert.equal(back[1], out[1]);
});

test('acked alerts count nowhere: status, urgency, host, today, widget, rail', () => {
  const s = mk().get();
  const o = overall(s);
  assert.equal(o.crit, 2); // forge/disk + nas/stale; the snoozed crit is out
  assert.equal(o.warn, 0);
  const u = urgency(s);
  assert.equal(u.crit, 2);
  assert.equal(u.warn, 0);
  assert.equal(u.areas.services, undefined, 'acked unit/pm2 alerts leave the services badge');
  assert.equal(hostStatus(s, 'forge'), 'crit');
  assert.equal(hostRow(s, 'forge').problems, 1);
  const fact = todayFacts(s).find((f) => f.key === 'alerts');
  assert.equal(fact.level, 'crit');
  assert.ok(fact.text.includes('2'));
  assert.deepEqual(pickAlerts(s, { host: '', min: 'all', rows: 50 }).map((a) => a.id).sort(), ['forge/disk', 'nas/stale']);
  const rail = String(renderRail(s));
  assert.ok(!rail.includes('Unit failed'));
  assert.ok(rail.includes('Disk full'));
  assert.equal(String(areaAlerts(s, 'services')), '');
});

test('all acked: overall is good', () => {
  const all = ALERTS.slice(1, 4);
  const o = overall(mk(all).get());
  assert.equal(o.crit + o.warn, 0);
});

test('alert row: buttons for open alerts, grey + undo for acked ones', () => {
  _reset();
  const s = mk().get();
  const open = String(alertRow(s, ALERTS[0]));
  assert.ok(open.includes('data-ack-act="ack"'));
  assert.ok(open.includes('Mark handled'));
  assert.ok(open.includes('data-ack-act="snooze"'));
  assert.ok(open.includes('data-ack-ms="3600000"'));
  assert.ok(open.includes('data-ack-ms="604800000"'));
  assert.ok(open.includes('data-ack-act="mute"'));
  assert.ok(!open.includes('ackd'));
  assert.ok(!/ on\w+=/.test(open), 'no inline handlers (CSP)');
  const acked = String(alertRow(s, ALERTS[1]));
  assert.ok(acked.includes('arow selable ackd'));
  assert.ok(acked.includes('data-ack-act="unack"'));
  assert.ok(acked.includes('Handled by Firefox'));
  assert.ok(!acked.includes('data-ack-act="ack"'));
  const snoozed = String(alertRow(s, ALERTS[3]));
  assert.ok(snoozed.includes('Snoozed until'));
});

test('ack controls escape the id and render in Indonesian', () => {
  _reset();
  setLang('id');
  const a = { id: 'h/"><img>', host: 'h', sev: 'warn', title: 't' };
  const html = String(ackControls({ now: NOW }, a, { full: true }));
  assert.ok(!html.includes('"><img>'));
  assert.ok(html.includes('Tandai ditangani'));
  assert.ok(html.includes('Tunda'));
  assert.ok(html.includes('Abaikan permanen'));
  assert.ok(String(ackControls({ now: NOW }, ALERTS[1])).includes('Batalkan'));
  setLang('en');
});

test('stale chip on carried alerts of an offline host, not on its stale alert', () => {
  const s = mk().get();
  const chip = String(staleChip(s, ALERTS[3]));
  assert.ok(chip.includes('host offline'));
  assert.ok(chip.includes('7'));
  assert.equal(String(staleChip(s, ALERTS[4])), '');
  assert.equal(String(staleChip(s, ALERTS[0])), '');
});

test('inspector shows the full control set and who acked', () => {
  _reset();
  const s = mk().get();
  const d = resolve(s, 'al|forge/units', null, {});
  const html = String(renderInspector(s, d));
  assert.ok(html.includes('data-ack-act="unack"'));
  assert.ok(html.includes('Acknowledged'));
  const d2 = resolve(s, 'al|forge/disk', null, {});
  const h2 = String(renderInspector(s, d2));
  assert.ok(h2.includes('ackctl full'));
  assert.ok(h2.includes('Ignore permanently'));
});

test('alerts page: acked group collapsed below the active list', () => {
  const s = mk().get();
  const html = String(alertsPage.render(s, {}));
  assert.ok(html.includes('acked-group'));
  assert.ok(!/<details class="card acked-group"[^>]* open/.test(html));
  assert.ok(html.indexOf('Disk full') < html.indexOf('acked-group'));
  assert.ok(html.indexOf('acked-group') < html.indexOf('Unit failed'));
});

test('eventMsg for ack events localises mode and reason', () => {
  setLang('id');
  assert.equal(eventMsg({ code: 'alert.acked', params: { title: 'Disk', mode: 'snooze', by: 'Firefox' }, msg: 'raw' }), 'Ditunda: Disk — oleh Firefox');
  assert.equal(eventMsg({ code: 'alert.unacked', params: { title: 'Disk', mode: 'ack', reason: 'changed' }, msg: 'raw' }), 'Disk: pengakuan dicabut (masalahnya berubah)');
  setLang('en');
});

const res = (status, body) => ({ ok: status >= 200 && status < 300, status, statusText: '', text: async () => body, json: async () => JSON.parse(body) });

test('runAck: optimistic, then the hub answer', async () => {
  _reset();
  const store = mk();
  const calls = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const fetchFn = async (url, opt) => {
    calls.push([url, opt]);
    if (url === '/api/alerts/mutes') return res(200, '[]');
    await gate;
    return res(200, JSON.stringify({ id: 'forge/disk', ack: { mode: 'snooze', until: NOW + H, by: 'Firefox', at: NOW } }));
  };
  const p = runAck(store, 'forge/disk', 'snooze', H, fetchFn);
  assert.equal(store.get().alerts[0].ack.mode, 'snooze', 'applied before the answer');
  assert.equal(activeAlerts(store.get()).length, 1);
  const [url, opt] = calls[0];
  assert.equal(url, '/api/alerts/ack');
  assert.equal(opt.headers['X-NOC-CSRF'], '1');
  assert.deepEqual(JSON.parse(opt.body), { id: 'forge/disk', mode: 'snooze', until: NOW + H });
  release();
  assert.equal(await p, '');
  assert.equal(store.get().alerts[0].ack.by, 'Firefox');
});

test('runAck: refused → reverted, error text kept and shown', async () => {
  _reset();
  const store = mk();
  const fetchFn = async () => res(404, 'no active alert with that id\n');
  const err = await runAck(store, 'forge/units', 'unack', 0, fetchFn);
  assert.equal(err, '404 no active alert with that id');
  assert.equal(store.get().alerts[1].ack.mode, 'ack', 'previous ack restored');
  assert.equal(ackError('forge/units'), err);
  const html = String(alertRow(store.get(), store.get().alerts[1]));
  assert.ok(html.includes('Not saved: 404 no active alert with that id'));
  // Network failure is reported too.
  const e2 = await runAck(store, 'forge/disk', 'ack', 0, async () => { throw new Error('offline'); });
  assert.equal(e2, 'offline');
  assert.equal(store.get().alerts[0].ack, undefined);
});
