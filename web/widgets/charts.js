// Telemetry: the classic chart set (throughput, CPU, memory or GPU utilisation/temperature) for
// every host or one host, with the shared 5 min / 15 min / 1 h range.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hosts } from '../lib/store.js';
import { rangeSeg } from '../components/ui.js';
import { CHART_DEFS, chartWanted } from '../components/chart.js';
import { hostField, scope, missingHost, tag } from './common.js';

const CHARTS = ['net', 'cpu', 'memx', 'gpu', 'gtemp'];
const hasGpu = (list) => list.some((x) => x.metrics && (x.metrics.gpus || []).length > 0);
const safe = (s) => String(s).replace(/[^A-Za-z0-9_.-]/g, '_');

// Placeholder for a live chart; the overview mounts uPlot into it (see pages/overview.js).
// key must be unique per widget + configuration; range '' = the shared range.
export function chartSlot(key, { metric, host = '', range = '', height = 160 }) {
  return h`<div data-keep="wch-${safe(key)}" data-metric="${metric}" data-host="${host}" data-range="${range}" data-height="${String(height)}"></div>`;
}

export default {
  type: 'charts',
  title: 'overview.charts',
  desc: 'widget.charts.desc',
  sizes: [6, 8, 12],
  size: 12,
  settings: [hostField()],
  render(state, s, ctx) {
    const { list, missing } = scope(state, s.host);
    const gpu = hasGpu(s.host ? list : hosts(state));
    return h`<section class="card pad" style="display:grid;gap:12px;align-content:start"><h2 class="sec" style="margin:0;display:flex;align-items:center;gap:10px;justify-content:space-between"><span class="wg-title">${t('overview.charts')}${s.host && !missing ? tag(state, s.host) : ''}</span>${rangeSeg()}</h2>
    ${missing ? missingHost(missing) : h`<div class="charts">${CHARTS.map((id) => {
      const m = CHART_DEFS[id].metric;
      return h`<figure class="ch"${chartWanted(id, gpu) ? '' : h` hidden`}><figcaption>${t('chart.title.' + m)}<span class="u">${t('chart.note.' + m)}</span></figcaption>${chartSlot(ctx.id + '-' + id + '-' + s.host, { metric: m, host: s.host })}</figure>`;
    })}</div>`}</section>`;
  },
};
