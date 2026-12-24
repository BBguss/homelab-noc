// Disks & temperatures: every physical disk of the chosen hosts (all by default) with temperature,
// SMART health and size, from the hardware inventory.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { icon } from '../components/icons.js';
import { hosts } from '../lib/store.js';
import { hwOf } from '../lib/hw.js';
import { diskTable } from '../components/hw.js';
import { tag } from './common.js';
import { liveness } from '../lib/liveness.js';
import { offLine } from '../components/offline.js';

export default {
  type: 'hwdisks',
  title: 'widget.hwdisks.title',
  desc: 'widget.hwdisks.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  settings: [{ key: 'hosts', type: 'hosts', label: 'wset.hosts', default: [] }],
  render(state, s) {
    const all = hosts(state);
    const chosen = s.hosts && s.hosts.length ? all.filter((x) => s.hosts.includes(x.name)) : all;
    const gone = (s.hosts || []).filter((n) => !all.some((x) => x.name === n));
    const withHw = chosen.filter((x) => (hwOf(x) && (hwOf(x).disks || []).length));
    return h`<section class="card"><div class="ih"><h2 class="sec">${t('widget.hwdisks.title')}</h2><a href="#hosts" class="wg-link">${t('widget.more')}${icon('arrow-right', 14)}</a></div>
      ${withHw.length ? h`<div class="whw">${withHw.map((x) => { const lv = liveness(state, x); return h`<div class="whw-host${lv.offline ? ' offline' : ''}"><div class="whw-h"><a href="#host/${encodeURIComponent(x.name)}" style="text-decoration:none">${tag(state, x.name)}</a></div>${lv.offline ? offLine(lv) : ''}${diskTable(hwOf(x), { compact: true, stale: lv.offline })}</div>`; })}</div>`
        : h`<div class="empty">${t('widget.hwdisks.none')}</div>`}
      ${gone.length ? h`<div class="wg-note muted">${t('widget.hosts.gone', { hosts: gone.join(', ') })}</div>` : ''}</section>`;
  },
};
