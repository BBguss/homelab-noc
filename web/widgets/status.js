// Status summary: one quiet line of counts (critical, warnings, hosts online, events today).
// The overall verdict already lives in the topbar chip, so this strip only gives the numbers;
// a number is coloured only when it means something (red critical, yellow warnings, red hosts
// offline), zero stays plain ink.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { overall, lostHosts } from '../lib/store.js';
import { todayEvents } from '../lib/dayevents.js';

const item = (key, href, value, label, level) => h`<a class="sum-i${level ? ' ' + level : ''}" data-key="${key}" href="${href}"><span class="tn">${value}</span><span class="tl">${label}</span></a>`;

export default {
  type: 'status',
  title: 'widget.status.title',
  desc: 'widget.status.desc',
  sizes: [6, 8, 12],
  size: 12,
  render(state) {
    const o = overall(state);
    const evsToday = todayEvents(state);
    return h`<section class="card summary" aria-label="${t('overview.summary.aria')}">
      ${item('tile-crit', '#alerts', String(o.crit), t('overview.tile.crit'), o.crit > 0 ? 'crit' : '')}
      ${item('tile-warn', '#alerts', String(o.warn), t('overview.tile.warn'), o.warn > 0 ? 'warn' : '')}
      ${item('tile-hosts', '#hosts', o.online + '/' + o.total, t('overview.tile.hosts'), lostHosts(state).length ? 'crit' : '')}
      ${item('tile-events', '#events', String(evsToday.length), t('overview.tile.events'), '')}
    </section>`;
  },
};
