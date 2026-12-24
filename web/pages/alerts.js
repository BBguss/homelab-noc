// Alerts: active (one row each, most severe first; detail + fix in the inspector), the acked
// ones in a collapsed group, muted ids, recovered today, raised/cleared timeline. The two day
// lists fold repeats (same host + title) into one row with a ×N count and show the latest
// LIST_FIRST rows, each "Show more" adding LIST_STEP.
import { h } from '../lib/dom.js';
import { t, eventMsg, dur } from '../lib/i18n.js';
import { hhmm, day, todayOf } from '../lib/fmt.js';
import { hostTag, hostColor, sevMark, isRecovery, empty } from '../components/ui.js';
import { alertRow, selCls } from '../components/inspect.js';
import { todayEvents } from '../lib/dayevents.js';
import { activeAlerts, ackedAlerts, collapseRepeats, LIST_FIRST, LIST_STEP, alertText, textFor } from '../lib/alerts.js';
import { getMutes, loadMutes } from '../components/ackctl.js';
import { eventRef, incidentHref } from '../lib/incident.js';
import { icon } from '../components/icons.js';
import { maintSection } from '../components/maint.js';
import { noiseSection, loadNoise } from '../components/noise.js';

export const title = () => t('page.alerts');

const evMark = (e) => sevMark(isRecovery(e) ? 'ok' : e.sev);

const isAlertEv = (e) => typeof e.code === 'string' && e.code.startsWith('alert.');
const activeMs = (e) => {
  const v = Number((e.params && e.params.active_ms) ?? (e.fields && e.fields.active_ms));
  return Number.isFinite(v) && v >= 0 ? v : null;
};

// A mute stores the hub's title; while the alert is active its own text is better.
const mutedTitle = (state, m) => { const a = (state.alerts || []).find((x) => x.id === m.id); return a ? textFor(state, a).title : m.title || m.id; };

// Muted alert ids (also those not active now) with "Enable again".
function mutedList(state) {
  const m = getMutes();
  if (!m || !m.length) return '';
  return h`<section class="card pad muted-list" data-key="muted-list"><h2 class="sec">${t('ack.muted')} <span class="r">${String(m.length)}</span></h2>
    <p class="muted sec-sub">${t('ack.muted.sub')}</p>
    <div class="tbl-wrap"><table><tbody>${m.map((x) => h`<tr data-key="mu-${x.id}"><td>${hostTag(x.host, hostColor(state, x.host))}</td><td class="msg">${mutedTitle(state, x)}<br><span class="muted mono">${x.id}</span></td><td class="t">${t('ack.muted.by', { by: x.by, at: day(x.at) + ' ' + hhmm(x.at) })}</td><td><button type="button" class="btn sm" data-ack-act="unack" data-ack-id="${x.id}">${t('ack.unmute')}</button></td></tr>`)}</tbody></table></div></section>`;
}

// Rows shown per list (not in the URL; reset when the page is opened again).
const shown = { rec: LIST_FIRST, tl: LIST_FIRST };

const evTitle = (e) => alertText(e, { now: e.ts }).title || (e.fields && e.fields.title) || eventMsg(e);
const recKey = (e) => (e.host || '') + '|' + evTitle(e);
const tlKey = (e) => (e.host || '') + '|' + (e.code || '') + '|' + evTitle(e);

const count = (n) => (n > 1 ? h` <span class="cnt num" title="${t('alerts.repeat', { n })}">×${String(n)}</span>` : '');

// Icon link to the incident view of an alert event.
function tlLink(e) {
  const r = eventRef(e);
  return h`<td class="tlc">${r ? h`<a class="ibtn sm tl-link" href="${incidentHref(r.id, r.ts)}" aria-label="${t('inc.link.aria')}" title="${t('inc.link.aria')}">${icon('timeline')}</a>` : ''}</td>`;
}

function moreBtn(which, left) {
  if (left <= 0) return '';
  return h`<div class="list-more"><button type="button" class="btn sm" data-alist-more="${which}" data-key="more-${which}">${t('alerts.show_more', { n: left })}</button></div>`;
}

export function mount(root) {
  shown.rec = LIST_FIRST;
  shown.tl = LIST_FIRST;
  loadMutes();
  if (!root || typeof root.addEventListener !== 'function') return undefined;
  loadNoise();
  const onClick = (e) => {
    const b = e.target instanceof Element ? e.target.closest('[data-alist-more]') : null;
    if (!b || !root.contains(b)) return;
    const k = b.getAttribute('data-alist-more');
    if (k in shown) { shown[k] += LIST_STEP; document.dispatchEvent(new Event('noc:invalidate')); }
  };
  root.addEventListener('click', onClick);
  return () => root.removeEventListener('click', onClick);
}

export function render(state) {
  const today = todayOf(state);
  const evs = todayEvents(state).filter((e) => isAlertEv(e) && day(e.ts) === today).sort((a, b) => b.ts - a.ts);
  const cleared = evs.filter((e) => e.code === 'alert.cleared');
  const RANK = { crit: 0, warn: 1, notice: 2, info: 3 };
  const bySev = (a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9);
  const alerts = activeAlerts(state).sort(bySev);
  const rec = collapseRepeats(cleared, recKey);
  const tl = collapseRepeats(evs, tlKey);
  const acked = ackedAlerts(state).sort(bySev);
  return h`<p class="sub">${t('page.alerts.sub')}</p>
  <section class="card issues"><div class="ih"><h2 class="sec">${t('alerts.active')}${alerts.length ? h` <span class="r">${String(alerts.length)}</span>` : ''}</h2></div>
    ${alerts.length ? h`<div class="arows">${alerts.map((a) => alertRow(state, a))}</div>` : empty(acked.length ? 'ack.none_left' : 'alerts.none')}</section>
  ${acked.length ? h`<details class="card acked-group" data-key="acked-group"><summary><h2 class="sec">${t('ack.group')} <span class="r">${String(acked.length)}</span></h2><span class="muted">${t('ack.group.sub')}</span></summary>
    <div class="arows">${acked.map((a) => alertRow(state, a))}</div></details>` : ''}
  ${mutedList(state)}
  ${maintSection(state)}
  <section class="card pad"><h2 class="sec">${t('alerts.recovered')}${rec.length ? h` <span class="r">${String(cleared.length)}</span>` : ''}</h2>
    ${rec.length ? h`<div class="tbl-wrap"><table class="alist"><tbody>${rec.slice(0, shown.rec).map(({ e, n }) => {
    const ms = activeMs(e);
    return h`<tr class="rec selable${selCls('ev|' + e.id)}" data-sel="ev|${e.id}" tabindex="0" data-key="rc-${e.id}"><td class="t">${hhmm(e.ts)}</td><td class="h">${hostTag(e.host, hostColor(state, e.host))}</td><td class="msg">${evTitle(e)}${count(n)}</td><td class="t r">${ms === null ? '' : t('alerts.lasted', { dur: dur(ms) })}</td>${tlLink(e)}</tr>`;
  })}</tbody></table></div>${moreBtn('rec', rec.length - shown.rec)}` : h`<p class="muted" style="margin:0">${t('alerts.none_recovered')}</p>`}</section>
  <section class="card pad"><h2 class="sec">${t('alerts.timeline')}${evs.length ? h` <span class="r">${String(evs.length)}</span>` : ''}</h2>
    ${tl.length ? h`<div class="tbl-wrap"><table class="alist"><tbody>${tl.slice(0, shown.tl).map(({ e, n }) => h`<tr class="selable${selCls('ev|' + e.id)}" data-sel="ev|${e.id}" tabindex="0" data-key="tl-${e.id}"><td class="t">${hhmm(e.ts)}</td><td class="s">${evMark(e)}</td><td class="h">${hostTag(e.host, hostColor(state, e.host))}</td><td class="msg">${eventMsg(e)}${count(n)}</td>${tlLink(e)}</tr>`)}</tbody></table></div>${moreBtn('tl', tl.length - shown.tl)}` : h`<p class="muted" style="margin:0">${t('alerts.none_timeline')}</p>`}</section>
  ${noiseSection(state)}`;
}
