// Live event log: newest events first, filtered by host and minimum severity.
import { h } from '../lib/dom.js';
import { t, eventMsg } from '../lib/i18n.js';
import { hhmmss } from '../lib/fmt.js';
import { href } from '../lib/router.js';
import { hostColor, isRecovery } from '../components/ui.js';
import { tailEvents } from '../components/rail.js';
import { selCls } from '../components/inspect.js';
import { hostField, sevField, rowsField, scope, head, missingHost } from './common.js';

export const LOG_PX = { 1: 220, 2: 340, 3: 520 };

export function logEvents(state, { host, min, rows }) {
  const evs = host ? (state.events || []).filter((e) => e.host === host) : state.events;
  return tailEvents(evs, min, rows);
}

export default {
  type: 'log',
  title: 'widget.log.title',
  desc: 'widget.log.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  heights: [1, 2, 3],
  height: 2,
  settings: [hostField(), sevField(['info', 'notice', 'warn', 'crit'], 'info'), rowsField(40, 5, 120)],
  render(state, s, ctx) {
    const { missing } = scope(state, s.host);
    const evs = missing ? [] : logEvents(state, s);
    return h`<section class="card wlog">${head(state, t('widget.log.title'), { host: s.host && !missing ? s.host : '', link: href('events', s.host ? { host: s.host } : {}), linkText: t('widget.log.all') })}
      ${missing ? missingHost(missing) : h`<div class="rlog" data-scroll data-key="wlog-${ctx.id}" style="max-height:${String(LOG_PX[ctx.h] || 340)}px">${evs.length ? evs.map((e) => h`<a class="rl ${e.sev || 'info'}${isRecovery(e) ? ' rec' : ''}${selCls('ev|' + e.id)}" href="${href('events', { sel: 'ev|' + e.id })}" data-sel="ev|${e.id}"><span class="t">${hhmmss(e.ts)}</span><span class="sw" style="background:var(${hostColor(state, e.host)})" title="${e.host || ''}"></span><span class="m">${eventMsg(e)}${e.count > 1 ? h` <b>×${String(e.count)}</b>` : ''}</span></a>`) : h`<div class="empty">${t('events.none')}</div>`}</div>`}</section>`;
  },
};
