// Disk usage: one meter per mounted filesystem (root first), per host.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hostRow } from '../lib/store.js';
import { mountMeters } from '../pages/host.js';
import { hostField, scope, head, missingHost, tag } from './common.js';
import { liveness } from '../lib/liveness.js';
import { offChip } from '../components/offline.js';

export default {
  type: 'disks',
  title: 'widget.disks.title',
  desc: 'widget.disks.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  settings: [hostField()],
  render(state, s) {
    const { list, missing } = scope(state, s.host);
    const withM = list.filter((x) => x.metrics || (x.inv && (x.inv.mounts || []).length));
    return h`<section class="card">${head(state, t('widget.disks.title'), { host: s.host && !missing ? s.host : '' })}
      ${missing ? missingHost(missing) : withM.length ? h`<div class="wdisks">${withM.map((x) => { const lv = liveness(state, x); return h`<div class="wdisk">${s.host && lv.online ? '' : h`<div>${tag(state, x.name)}${offChip(lv)}</div>`}${mountMeters(x, hostRow(state, x.name).diskPct, { stale: lv.offline })}</div>`; })}</div>` : h`<div class="empty">${t('hosts.none')}</div>`}</section>`;
  },
};
