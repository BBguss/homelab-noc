// Inspector: the detail panel on the right. Any element with data-sel="<key>" opens it (app.js
// puts the key in the URL as ?sel=, so a detail survives reloads and can be shared).
//   ev|<id>   an event (any page)        al|<id>   an active alert (any page)
//   anything else is resolved by the current page module's inspect(state, sel, params).
// A resolver returns a Detail:
//   { sev, kind, title, host?, kv?: [[label, value]], hint?, cmds?: [cmd], body?: Raw,
//     related?: [event], relatedTitle?, links?: [[label, href]] }
import { h } from '../lib/dom.js';
import { t, eventMsg, dur, ago } from '../lib/i18n.js';
import { dash, hhmm, hhmmss, day } from '../lib/fmt.js';
import { href } from '../lib/router.js';
import { alertKey } from '../lib/hints.js';
import { memInfo, MEM_ALERT_KEYS } from '../lib/mem.js';
import { procTable } from './mem.js';
import { todayEvents, getDay } from '../lib/dayevents.js';
import { areaOf } from '../lib/urgency.js';
import { sevPill, sevMark, evPill, isRecovery, hostTag, hostColor, cmdCopy, recurChip } from './ui.js';
import { isOnline } from '../lib/store.js';
import { activeAlerts, isAcked, alertText, textFor } from '../lib/alerts.js';
import { hostOf } from '../lib/alerttext.js';
import { ackControls, ackLabel } from './ackctl.js';
import { icon } from './icons.js';
import { fmtWhen } from '../lib/alerttext.js';
import { eventRef, incidentHref } from '../lib/incident.js';

const RANK = { crit: 3, warn: 2, notice: 1, info: 0 };
const RELATED = 8;

// The selection currently shown; rows compare against it to mark themselves.
let current = '';
export const setSel = (s) => { current = s || ''; };
export const getSel = () => current;
/** ` sel` when `key` is the open item (append to a class list). */
export const selCls = (key) => (key && key === current ? ' sel' : '');
/** Attributes that make a row open `key` in the inspector. */
export const selAttrs = (key) => h` data-sel="${key}" tabindex="0"`;

/** Urgency class for a row: crit/warn rows are tinted so they stand out in long tables. */
export const urg = (level) => (level === 'crit' ? ' u-crit' : level === 'warn' ? ' u-warn' : '');

const catLabel = (c) => { const k = 'cat.' + String(c || '').toLowerCase(); const v = t(k); return v === k ? String(c || dash) : v; };
const val = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
const stamp = (ts) => (ts ? day(ts) + ' ' + hhmmss(ts) : dash);

/** Every event the dashboard knows right now (live ring, today's file, a loaded other day). */
export function eventPool(state, params = {}) {
  const out = new Map();
  const add = (list) => { for (const e of list || []) if (e && e.id) out.set(e.id, e); };
  if (params.day) { const d = getDay(params.day); if (d && d.evs) add(d.evs); }
  add(todayEvents(state));
  add(state.events);
  return [...out.values()];
}

export function findEvent(state, id, params) {
  return eventPool(state, params).find((e) => e.id === id) || null;
}

/** Events of `host` near `ts` (±window), most urgent first, excluding `skip`. */
export function eventsNear(pool, host, ts, { window = 15 * 60000, skip = '', min = 'notice', n = RELATED } = {}) {
  return pool.filter((e) => e.id !== skip && (!host || e.host === host) && Math.abs((e.ts || 0) - ts) <= window
      && (RANK[e.sev] ?? 0) >= (RANK[min] ?? 0))
    .sort((a, b) => (RANK[b.sev] ?? 0) - (RANK[a.sev] ?? 0) || b.ts - a.ts)
    .slice(0, n);
}

/** Today's events matching `pred`, newest first. */
export function eventsWhere(state, pred, n = RELATED) {
  return todayEvents(state).filter(pred).sort((a, b) => b.ts - a.ts).slice(0, n);
}

function eventDetail(state, id, params) {
  const pool = eventPool(state, params);
  const ev = pool.find((e) => e.id === id);
  if (!ev) return null;
  const kv = [
    [t('events.f.host'), ev.host ? hostTag(ev.host, hostColor(state, ev.host)) : dash],
    [t('events.f.cat'), catLabel(ev.cat)],
    [t('events.f.ts'), stamp(ev.ts)],
    [t('events.f.last'), stamp(ev.last)],
    [t('events.f.count'), String(ev.count || 1)],
    [t('events.f.code'), ev.code || dash],
    ...Object.entries(ev.params || {}).map(([k, v]) => [k, val(v)]),
    ...Object.entries(ev.fields || {}).map(([k, v]) => [k, val(v)]),
  ];
  const same = ev.code ? pool.filter((e) => e.id !== ev.id && e.code === ev.code && e.host === ev.host) : [];
  const links = [];
  const inc = eventRef(ev);
  if (inc) links.push([t('inc.link'), incidentHref(inc.id, inc.ts)]);
  if (ev.host) links.push([t('insp.open_host'), href('host', { name: ev.host })]);
  links.push([t('insp.host_events'), href('events', { host: ev.host || '', sel: 'ev|' + ev.id })]);
  return {
    sev: isRecovery(ev) ? 'ok' : ev.sev,
    pill: evPill(ev),
    kind: t('insp.kind.event'),
    title: eventMsg(ev),
    kv,
    hint: alertText(ev, { now: ev.ts || state.now, host: hostOf(state, ev) }).hint,
    related: eventsNear(pool, ev.host, ev.ts, { skip: ev.id }),
    relatedTitle: t('insp.around', { time: hhmm(ev.ts) }),
    extra: same.length ? t('insp.same_code', { n: same.length }) : '',
    links,
  };
}

// Memory alerts: the processes holding the RAM now (live hosts only: never stale values).
function alertProcs(state, a) {
  if (!MEM_ALERT_KEYS.includes(alertKey(a))) return '';
  const host = Object.hasOwn(state.hosts || {}, a.host) ? state.hosts[a.host] : null;
  if (!host || !isOnline(state, host)) return '';
  const info = memInfo(host);
  return info && info.procs.length ? h`<h3 class="sec">${t('mem.top')}</h3>${procTable(info)}` : '';
}

function alertDetail(state, id, params) {
  const a = (state.alerts || []).find((x) => x.id === id);
  if (!a) return null;
  const now = state.now || Date.now();
  const x = textFor(state, a);
  const since = a.since > 0 ? a.since : 0;
  const pool = eventPool(state, params);
  const related = pool.filter((e) => e.host === a.host && (!since || e.ts >= since - 10 * 60000)
      && (RANK[e.sev] ?? 0) >= RANK.warn && !String(e.code || '').startsWith('alert.'))
    .sort((x, y) => y.ts - x.ts).slice(0, RELATED);
  return {
    sev: a.sev,
    kind: t('insp.kind.alert'),
    title: x.title,
    extra: x.recur ? recurChip(x) : '',
    pill: isAcked(a, now) ? h`<span class="sev muted">${t('ack.pill.' + a.ack.mode)}</span>` : '',
    actions: h`${staleChip(state, a)}${ackControls(state, a, { full: true })}`,
    kv: [
      [t('events.f.host'), hostTag(a.host, hostColor(state, a.host))],
      [t('insp.since'), since ? stamp(since) + ' · ' + t('insp.for', { d: dur(now - since) }) : dash],
      [t('insp.detail'), x.detail || dash],
      ...(x.hosts.length ? [[t('al.affected'), h`<span class="hlist">${x.hosts.map((n) => h`<a href="${href('host', { name: n })}">${hostTag(n, hostColor(state, n))}</a>`)}</span>`]] : []),
      [t('insp.id'), a.id],
      ...(isAcked(a, now) ? [[t('ack.kv'), ackLabel(a.ack, now)]] : []),
    ],
    hint: x.hint,
    body: alertProcs(state, a),
    related,
    relatedTitle: t('insp.alert_events'),
    links: [...(state.hosts && Object.hasOwn(state.hosts, a.host) ? [[t('insp.open_host'), href('host', { name: a.host })]] : []), [t('insp.all_alerts'), href('alerts', { sel: 'al|' + a.id })]],
  };
}

function hintBlock(hint) {
  if (!hint) return '';
  return h`<div class="why"><b>${t('hint.why')}</b> <span>${t(hint.why)}</span><b>${t('hint.fix')}</b> <span>${t(hint.fix)}</span>${hint.cmd ? cmdCopy(hint.cmd) : ''}</div>`;
}

function relatedList(state, evs) {
  return h`<div class="insp-rel">${evs.map((e) => h`<a class="rl ${e.sev || 'info'}${isRecovery(e) ? ' rec' : ''}${selCls('ev|' + e.id)}" href="${href('events', { sel: 'ev|' + e.id })}" data-sel="ev|${e.id}"><span class="t">${hhmmss(e.ts)}</span><span class="sw" style="background:var(${hostColor(state, e.host)})" title="${e.host || ''}"></span><span class="m">${eventMsg(e)}${e.count > 1 ? h` <b>×${String(e.count)}</b>` : ''}</span></a>`)}</div>`;
}

/** Resolve `sel` to a Detail (or null when the item is gone). */
export function resolve(state, sel, mod, params) {
  if (!sel) return null;
  if (sel.startsWith('ev|')) return eventDetail(state, sel.slice(3), params);
  if (sel.startsWith('al|')) return alertDetail(state, sel.slice(3), params);
  if (mod && typeof mod.inspect === 'function') {
    try { return mod.inspect(state, sel, params) || null; } catch (e) { console.error(e); }
  }
  return null;
}

/** Inspector markup for `d` (a Detail, or null = the item is gone). */
export function renderInspector(state, d) {
  const close = h`<button type="button" class="btn sm insp-x" data-insp-close aria-label="${t('events.close')}" title="${t('insp.close_hint')}">${icon('x')}</button>`;
  if (!d) {
    return h`<div class="insp-h"><span class="insp-k">${t('insp.title')}</span>${close}</div><p class="muted">${t('insp.gone')}</p>`;
  }
  const lvl = ['crit', 'warn', 'notice', 'info', 'ok', 'muted'].includes(d.sev) ? d.sev : 'info';
  return h`<div class="insp-h lvl-${lvl}"><span class="insp-k">${d.kind || t('insp.title')}</span>${close}</div>
    <div class="insp-top lvl-${lvl}">${d.pill || sevPill(lvl)}${d.host ? hostTag(d.host, hostColor(state, d.host)) : ''}<p class="insp-t">${d.title}</p>${d.extra ? h`<span class="muted insp-x2">${d.extra}</span>` : ''}</div>
    ${d.actions || ''}
    ${d.hint ? hintBlock(d.hint) : ''}
    ${(d.cmds || []).length ? h`<div class="insp-cmds"><h3 class="sec">${t('insp.commands')}</h3>${d.cmds.map((c) => cmdCopy(c))}</div>` : ''}
    ${d.body || ''}
    ${(d.kv || []).length ? h`<table class="insp-kv"><tbody>${d.kv.map(([k, v]) => h`<tr><th>${k}</th><td class="mono">${v === '' || v === null || v === undefined ? dash : v}</td></tr>`)}</tbody></table>` : ''}
    ${d.related ? h`<h3 class="sec">${d.relatedTitle || t('insp.related')}</h3>${d.related.length ? relatedList(state, d.related) : h`<p class="muted" style="margin:0">${t('insp.no_related')}</p>`}` : ''}
    ${(d.links || []).length ? h`<div class="insp-links">${d.links.map(([label, to]) => h`<a class="btn sm" href="${to}">${label}</a>`)}</div>` : ''}`;
}

/** Helpers for page resolvers. */
export const kvAgo = (ts, now) => (ts > 0 ? stamp(ts) + ' · ' + ago(ts, now) : dash);

/** Chip on an alert carried from the last report of a host that stopped reporting: the problem
 *  may be fixed already. '' while the host reports (and on the host's own "stale" alert). */
export function staleChip(state, a) {
  const host = state.hosts && state.hosts[a.host];
  if (!host || isOnline(state, host) || a.id === a.host + '/stale' || !(host.lastSeen > 0)) return '';
  return h`<span class="stale-chip" title="${t('ack.stale.title')}">${t('ack.stale', { ago: ago(host.lastSeen, state.now || Date.now()) })}</span>`;
}

/** One active alert as a selectable row (detail and fix hint open in the inspector), with its
 *  ack controls. An acked alert is greyed and says who acked it. */
export function alertRow(state, a) {
  const now = state.now || Date.now();
  const since = a.since > 0 ? a.since : 0;
  const acked = isAcked(a, now);
  const x = textFor(state, a);
  const lv = a.sev === 'crit' || a.sev === 'warn' ? a.sev : 'info';
  return h`<div class="arow selable${acked ? ' ackd' : ' s-' + lv}${selCls('al|' + a.id)}" data-sel="al|${a.id}" data-key="al-${a.id}" tabindex="0">
    ${acked ? h`<span class="sevm muted">${t('ack.pill.' + a.ack.mode)}</span>` : sevMark(a.sev)}<span class="at"><span class="ah">${hostTag(a.host, hostColor(state, a.host))}<span class="it">${x.title}</span>${recurChip(x)}</span>${x.detail ? h`<span class="det">${x.detail}</span>` : ''}${x.hint && !acked ? h`<span class="todo"><b>${t('al.todo')}</b> ${t(x.hint.fix)}</span>` : ''}${staleChip(state, a)}</span>
    <span class="ia muted num" title="${since ? stamp(since) : ''}">${since ? h`<span class="since">${t('alerts.since', { time: fmtWhen(since, now) })}</span><span> · ${dur(now - since)}</span>` : ''}</span>${ackControls(state, a)}</div>`;
}

/** The active alerts of one nav area (services/security/network), most urgent first, as a card
 *  at the top of that page; '' when there are none. */
export function areaAlerts(state, area) {
  const list = activeAlerts(state).filter((a) => areaOf(a) === area)
    .sort((a, b) => (RANK[b.sev] ?? 0) - (RANK[a.sev] ?? 0) || (a.since || 0) - (b.since || 0));
  if (!list.length) return '';
  return h`<section class="card issues area-alerts" data-key="area-alerts"><div class="ih"><h2 class="sec">${t('page.alerts')} <span class="r">${String(list.length)}</span></h2></div><div class="arows">${list.map((a) => alertRow(state, a))}</div></section>`;
}
