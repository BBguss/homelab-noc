// Right rail on wide screens (≥ RAIL_MIN px): active alerts + a live log tail of every host.
// Rendered by app.js next to the page; hidden by CSS below the breakpoint (and not rendered then).
import { displayName } from '../lib/hostprefs.js';
import { h } from '../lib/dom.js';
import { t, eventMsg } from '../lib/i18n.js';
import { hhmmss, hhmm } from '../lib/fmt.js';
import { href } from '../lib/router.js';
import { hostColor, isRecovery, recurChip } from './ui.js';
import { selCls } from './inspect.js';
import { activeAlerts, textFor } from '../lib/alerts.js';

export const RAIL_MIN = 1560;
export const RAIL_ROWS = 120;
const SEVS = ['info', 'notice', 'warn', 'crit'];
const RANK = { crit: 0, warn: 1, notice: 2, info: 3 };

// Events for the tail, newest first, at or above `min` severity.
export function tailEvents(events, min = 'info', n = RAIL_ROWS) {
  const lo = Math.max(0, SEVS.indexOf(min));
  return (events || []).filter((e) => Math.max(0, SEVS.indexOf(e.sev)) >= lo)
    .sort((a, b) => b.ts - a.ts).slice(0, n);
}

const dot = (state, host) => h`<span class="sw" style="background:var(${hostColor(state, host)})" title="${displayName(host) || ''}"></span>`;

export function renderRail(state, opts = {}) {
  const min = SEVS.includes(opts.min) ? opts.min : 'info';
  const alerts = activeAlerts(state).sort((a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9));
  const evs = tailEvents(state.events, min);
  return h`<section class="rail-sec" data-key="rail-alerts">
    <h2 class="sec"><a href="#alerts">${t('rail.alerts')}</a> <span class="r">${alerts.length ? String(alerts.length) : t('rail.none')}</span></h2>
    ${alerts.slice(0, 6).map((a) => ({ a, x: textFor(state, a) })).map(({ a, x }) => h`<a class="ra ${RANK[a.sev] === undefined ? 'info' : a.sev}${selCls('al|' + a.id)}" href="${href('alerts', { sel: 'al|' + a.id })}" data-sel="al|${a.id}" data-key="ra-${a.id}">${dot(state, a.host)}<span class="m">${x.title}${x.recur ? h` ${recurChip(x)}` : ''}${x.detail ? h`<span class="rd">${x.detail}</span>` : ''}</span><span class="t">${a.since > 0 ? hhmm(a.since) : ''}</span></a>`)}
    ${alerts.length > 6 ? h`<a class="more" href="#alerts">${t('rail.more', { n: alerts.length - 6 })}</a>` : ''}
  </section>
  <section class="rail-sec rail-log" data-key="rail-log">
    <h2 class="sec"><a href="#events">${t('rail.log')}</a>
      <span class="seg sm" role="group" aria-label="${t('events.filter.sev')}">${['info', 'warn'].map((s) => h`<button type="button" data-rail-min="${s}" class="${s === min ? 'on' : ''}">${t(s === 'info' ? 'rail.all' : 'rail.warn')}</button>`)}</span></h2>
    <div class="rlog">${evs.length ? evs.map((e) => h`<a class="rl ${e.sev || 'info'}${isRecovery(e) ? ' rec' : ''}${selCls('ev|' + e.id)}" href="${href('events', { sel: 'ev|' + e.id })}" data-sel="ev|${e.id}" data-key="rl-${e.id}"><span class="t">${hhmmss(e.ts)}</span>${dot(state, e.host)}<span class="m">${eventMsg(e)}${e.count > 1 ? h` <b>×${String(e.count)}</b>` : ''}</span></a>`) : h`<div class="empty">${t('events.none')}</div>`}</div>
  </section>`;
}
