// Temperatures: the hottest CPUs, disks and GPUs across all hosts, ranked by how close each is to
// its own warning limit (an NVMe at 60 °C is cooler than a hard disk at 55 °C). Offline hosts are
// not ranked (their readings are old): each gets one grey row "offline · last: 54 °C" at the end.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hosts } from '../lib/store.js';
import { hostTemps, fmtTemp } from '../lib/hw.js';
import { liveness } from '../lib/liveness.js';
import { offChip, lastVal } from '../components/offline.js';
import { rowsField, tag } from './common.js';

export function hottest(state, n) {
  const out = [];
  for (const x of hosts(state)) if (liveness(state, x).online) for (const r of hostTemps(x)) out.push({ ...r, host: x.name });
  out.sort((a, b) => (b.temp - b.lim.warn) - (a.temp - a.lim.warn));
  return out.slice(0, n);
}

// Offline hosts that had temperatures: [{host, lv, top (their last hottest reading)}].
export function offlineTemps(state) {
  const out = [];
  for (const x of hosts(state)) {
    const lv = liveness(state, x);
    const ts = lv.offline ? hostTemps(x) : [];
    if (ts.length) out.push({ host: x.name, lv, top: ts[0] });
  }
  return out;
}

const what = (r) => (r.kind === 'cpu' ? t('hw.cpu') : r.name);

export default {
  type: 'temps',
  title: 'widget.temps.title',
  desc: 'widget.temps.desc',
  sizes: [3, 4, 6, 8, 12],
  size: 4,
  settings: [rowsField(8, 3, 30)],
  render(state, s) {
    const rows = hottest(state, s.rows || 8);
    const offs = offlineTemps(state);
    return h`<section class="card"><div class="ih"><h2 class="sec">${t('widget.temps.title')}</h2></div>
      ${rows.length || offs.length ? h`<div class="wtemps">${rows.map((r) => {
        const bar = Math.max(0, Math.min(100, (100 * r.temp) / r.lim.crit));
        return h`<a class="wtemp" href="#host/${encodeURIComponent(r.host)}" title="${t('hw.limits', { w: r.lim.warn, c: r.lim.crit })}">${tag(state, r.host)}<span class="wt-what"><b class="mono">${what(r)}</b>${r.model ? h` <span class="muted">${r.model}</span>` : ''}</span><i class="bar ${r.level === 'good' ? '' : r.level}" style="--v:${String(bar)}%"></i><b class="tv ${r.level}">${fmtTemp(r.temp)}</b></a>`;
      })}${offs.map((o) => h`<a class="wtemp off" href="#host/${encodeURIComponent(o.host)}" data-key="wt-off-${o.host}">${tag(state, o.host)}<span class="wt-what">${offChip(o.lv)}</span>${lastVal(what(o.top) + ' ' + fmtTemp(o.top.temp))}</a>`)}</div>` : h`<div class="empty">${t('widget.temps.none')}</div>`}</section>`;
  },
};
