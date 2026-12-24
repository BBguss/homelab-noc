// Alert acknowledgement controls: "Mark handled", "Snooze" (1 h / 8 h / 24 h / 7 d),
// "Ignore permanently" and, on an acked alert, "Undo". In an alert row they are a compact group
// of icon buttons (check, clock menu, more menu); the inspector shows them as labelled buttons.
// Rendered in every alert row and in the alert inspector; one delegated document listener (installAckControls, called by app.js)
// handles them on every page, so rows need no per-page wiring (CSP: no inline handlers).
//
// Server contract (crates/noc-web/src/alertack.rs): POST /api/alerts/ack {id, mode, until?}
// → {id, ack}; POST /api/alerts/unack {id} → 204; GET /api/alerts/mutes → [{id, host, title,
// by, at}]. Errors are plain text. Changes need the session + X-NOC-CSRF (every dashboard
// session is an operator: there are no read-only accounts).
//
// Updates are optimistic: the alert changes at once and is put back if the hub refuses, with
// the hub's error shown next to the controls.
import { h, raw } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { icon } from './icons.js';
import { hhmm, day } from '../lib/fmt.js';
import { isAcked, withAck, SNOOZES } from '../lib/alerts.js';
import { incidentHref } from '../lib/incident.js';

const busy = new Set();
const errors = new Map(); // alert id -> error text
let mutes = null;         // [{id, host, title, by, at}] once loaded

const invalidate = () => {
  if (typeof document !== 'undefined' && typeof Event === 'function') document.dispatchEvent(new Event('noc:invalidate'));
};

export const ackError = (id) => errors.get(id) || '';
export const getMutes = () => mutes;
/** For tests. */
export function _reset() { busy.clear(); errors.clear(); mutes = null; }

const when = (ts, now) => (day(ts) === day(now) ? hhmm(ts) : day(ts) + ' ' + hhmm(ts));

/** One line saying who acked and until when, e.g. "Snoozed until 18:00 · by Firefox". */
export function ackLabel(ack, now) {
  if (!ack) return '';
  const by = ack.by || '?';
  if (ack.mode === 'snooze') return t('ack.label.snooze', { until: when(ack.until, now), by });
  if (ack.mode === 'mute') return t('ack.label.mute', { by, at: when(ack.at, now) });
  return t('ack.label.ack', { by, at: when(ack.at, now) });
}

const dis = (id) => (busy.has(id) ? raw(' disabled aria-busy="true"') : '');

const snoozeBtns = (a) => SNOOZES.map(([k, ms]) => h`<button type="button" class="btn sm" data-ack-act="snooze" data-ack-id="${a.id}" data-ack-ms="${String(ms)}"${dis(a.id)}>${t('ack.snooze.' + k)}</button>`);
const muteBtn = (a, cls = 'btn sm ack-mute') => h`<button type="button" class="${cls}" data-ack-act="mute" data-ack-id="${a.id}"${dis(a.id)}>${t('ack.mute')}</button>`;

// Inspector: a labelled "Snooze" menu.
function snoozeMenu(a) {
  return h`<details class="ack-menu" data-key="ackm-${a.id}"><summary class="btn sm" aria-label="${t('ack.snooze.aria')}">${icon('clock', 14)}${t('ack.snooze')}${icon('chevron-down', 14)}</summary>
    <div class="ack-pop" role="group" aria-label="${t('ack.snooze.aria')}">${snoozeBtns(a)}</div></details>`;
}

// Row: an icon-only menu (clock = snooze, more = ignore permanently).
function iconMenu(a, kind, ico, label, items) {
  return h`<details class="ack-menu" data-key="ack${kind}-${a.id}"><summary class="ibtn" aria-label="${label}" title="${label}">${icon(ico)}</summary>
    <div class="ack-pop" role="group" aria-label="${label}">${items}</div></details>`;
}

// Link to the incident view: what happened around this alert.
const timelineBtn = (a, full) => (full
  ? h`<a class="btn sm" href="${incidentHref(a.id, a.since)}">${icon('timeline', 14)}${t('inc.link')}</a>`
  : h`<a class="ibtn tl-link" href="${incidentHref(a.id, a.since)}" aria-label="${t('inc.link.aria')}" title="${t('inc.link.aria')}">${icon('timeline')}</a>`);

/** Controls for alert `a`. `full`: the inspector layout (every action as its own button).
 *  `timeline: false` leaves out the link to the incident view (on that page itself). */
export function ackControls(state, a, { full = false, timeline = true } = {}) {
  const now = (state && state.now) || Date.now();
  const err = errors.get(a.id);
  const errEl = err ? h`<span class="ack-err" role="alert">${t('ack.err', { msg: err })}</span>` : '';
  if (isAcked(a, now)) {
    if (!full) {
      return h`<div class="ackctl acked"><span class="ack-by">${ackLabel(a.ack, now)}</span>${timelineBtn(a)}
        <button type="button" class="ibtn" data-ack-act="unack" data-ack-id="${a.id}" aria-label="${t('ack.unack')}" title="${t('ack.unack')}"${dis(a.id)}>${icon('undo')}</button>${errEl}</div>`;
    }
    return h`<div class="ackctl acked full"><span class="ack-by">${ackLabel(a.ack, now)}</span>
      <button type="button" class="btn sm" data-ack-act="unack" data-ack-id="${a.id}"${dis(a.id)}>${icon('undo', 14)}${t('ack.unack')}</button>${timeline ? timelineBtn(a, true) : ''}${errEl}</div>`;
  }
  if (!full) {
    return h`<div class="ackctl">${timelineBtn(a)}
      <button type="button" class="ibtn ack-go" data-ack-act="ack" data-ack-id="${a.id}" aria-label="${t('ack.ack')}" title="${t('ack.ack')}"${dis(a.id)}>${icon('check')}</button>
      ${iconMenu(a, 'm', 'clock', t('ack.snooze.aria'), snoozeBtns(a))}
      ${iconMenu(a, 'x', 'more', t('ack.more'), muteBtn(a))}${errEl}</div>`;
  }
  return h`<div class="ackctl full"><button type="button" class="btn sm ack-go" data-ack-act="ack" data-ack-id="${a.id}"${dis(a.id)}>${icon('check', 14)}${t('ack.ack')}</button>${snoozeMenu(a)}
    ${muteBtn(a)}${timeline ? timelineBtn(a, true) : ''}
    <p class="muted ack-help">${t('ack.help')}</p>${errEl}</div>`;
}

async function errText(r) {
  let body = '';
  try { body = (await r.text()).trim(); } catch { /* none */ }
  return (r.status + ' ' + (body || r.statusText || '')).trim();
}

const HEADERS = { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' };

/** Reload the muted list (alerts page). */
export async function loadMutes(fetchFn = fetch) {
  try {
    const r = await fetchFn('/api/alerts/mutes', { cache: 'no-store' });
    if (r.ok) { mutes = await r.json(); invalidate(); }
  } catch { /* offline: keep the last list */ }
}

/** Ack/snooze/mute/unack `id`. `store`: {get, dispatch}. Resolves to '' or the error text. */
export async function runAck(store, id, act, ms = 0, fetchFn = fetch) {
  if (!id || busy.has(id)) return '';
  const s = store.get();
  const a = (s.alerts || []).find((x) => x.id === id);
  const prev = a && a.ack ? a.ack : null;
  const now = s.now || Date.now();
  const until = act === 'snooze' ? now + ms : undefined;
  const optimistic = act === 'unack' ? null : { mode: act, ...(until ? { until } : {}), by: t('ack.you'), at: now };
  busy.add(id);
  errors.delete(id);
  if (a) store.dispatch({ type: 'alerts', alerts: withAck(store.get().alerts, id, optimistic) });
  let out = '';
  try {
    const unack = act === 'unack';
    const r = await fetchFn(unack ? '/api/alerts/unack' : '/api/alerts/ack', {
      method: 'POST', headers: HEADERS,
      body: JSON.stringify(unack ? { id } : { id, mode: act, ...(until ? { until } : {}) }),
    });
    if (!r.ok) throw new Error(await errText(r));
    if (!unack) {
      const j = await r.json().catch(() => null);
      if (j && j.ack && a) store.dispatch({ type: 'alerts', alerts: withAck(store.get().alerts, id, j.ack) });
    }
    if (act === 'mute' || unack) loadMutes(fetchFn);
  } catch (e) {
    out = String((e && e.message) || e);
    errors.set(id, out);
    if (a) store.dispatch({ type: 'alerts', alerts: withAck(store.get().alerts, id, prev) });
  } finally {
    busy.delete(id);
    invalidate();
  }
  return out;
}

/** One delegated click listener for every ack control in the document. It also closes an
 *  open ack menu on a click outside it or on Escape. */
export function installAckControls(store, doc = document) {
  const closeMenus = (except) => {
    if (typeof doc.querySelectorAll !== 'function') return;
    for (const d of doc.querySelectorAll('details.ack-menu[open]')) if (d !== except) d.open = false;
  };
  const onClick = (e) => {
    const el = e.target instanceof Element ? e.target : null;
    closeMenus(el ? el.closest('details.ack-menu') : null);
    const b = el ? el.closest('[data-ack-act]') : null;
    if (!b || b.disabled) return;
    e.preventDefault();
    const menu = b.closest('details');
    if (menu) menu.open = false;
    runAck(store, b.getAttribute('data-ack-id'), b.getAttribute('data-ack-act'), Number(b.getAttribute('data-ack-ms')) || 0);
  };
  const onKey = (e) => { if (e.key === 'Escape') closeMenus(null); };
  doc.addEventListener('click', onClick);
  doc.addEventListener('keydown', onKey);
  return () => { doc.removeEventListener('click', onClick); doc.removeEventListener('keydown', onKey); };
}
