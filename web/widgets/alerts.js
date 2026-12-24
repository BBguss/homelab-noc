// Active alerts ("Needs your attention"), critical first; a row opens its why/fix in the inspector.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { empty } from '../components/ui.js';
import { alertRow } from '../components/inspect.js';
import { activeAlerts } from '../lib/alerts.js';
import { hostField, sevField, rowsField, scope, head, missingHost } from './common.js';

const SEV_ORDER = { crit: 0, warn: 1 };
const RANK = { info: 0, notice: 1, warn: 2, crit: 3 };

export function pickAlerts(state, { host, min, rows }) {
  const lo = min === 'all' ? 0 : RANK[min] ?? 0;
  return activeAlerts(state)
    .filter((a) => (!host || a.host === host) && (RANK[a.sev] ?? 0) >= lo)
    .sort((a, b) => (SEV_ORDER[a.sev] ?? 2) - (SEV_ORDER[b.sev] ?? 2) || (a.since || 0) - (b.since || 0))
    .slice(0, rows);
}

export default {
  type: 'alerts',
  title: 'overview.needs',
  desc: 'widget.alerts.desc',
  sizes: [4, 6, 8, 12],
  size: 12,
  settings: [hostField(), sevField(['all', 'warn', 'crit'], 'all'), rowsField(50, 1, 50)],
  render(state, s) {
    const { missing } = scope(state, s.host);
    const list = pickAlerts(state, s);
    const total = activeAlerts(state).length;
    return h`<section class="card issues">${head(state, t('overview.needs'), { host: s.host && !missing ? s.host : '', link: '#alerts', linkText: t('overview.all') })}
      ${missing ? missingHost(missing) : list.length ? h`<div class="arows">${list.map((a) => alertRow(state, a))}</div>` : empty(total && (s.host || s.min !== 'all') ? 'widget.alerts.none_filtered' : 'alerts.none')}</section>`;
  },
};
