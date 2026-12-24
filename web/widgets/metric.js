// One metric chart (CPU, memory, load, throughput, GPU) for every host or one host, with its own
// range or the shared one, in three heights.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hostField, scope, missingHost, tag } from './common.js';
import { chartSlot } from './charts.js';

const METRICS = ['cpu', 'mem', 'load', 'net', 'gpu', 'gtemp', 'temp'];
export const CHART_PX = { 1: 110, 2: 160, 3: 240 };

export default {
  type: 'chart',
  title: 'widget.chart.title',
  desc: 'widget.chart.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  heights: [1, 2, 3],
  height: 2,
  settings: [
    hostField(),
    { key: 'metric', type: 'select', label: 'wset.metric', default: 'cpu', options: METRICS.map((v) => ({ v, label: 'chart.title.' + v })) },
    { key: 'range', type: 'select', label: 'wset.range', default: 'shared', options: ['shared', '5m', '15m', '1h'].map((v) => ({ v, label: v === 'shared' ? 'wopt.range.shared' : 'range.' + v })) },
  ],
  render(state, s, ctx) {
    const { missing } = scope(state, s.host);
    const range = s.range === 'shared' ? '' : s.range;
    const px = CHART_PX[ctx.h] || 160;
    return h`<section class="card pad wchart"><figure class="ch bare"><figcaption><span class="wg-title">${t('chart.title.' + s.metric)}${s.host && !missing ? tag(state, s.host) : ''}</span><span class="u">${t('chart.note.' + s.metric)}${range ? ' · ' + t('range.' + range) : ''}</span></figcaption>
      ${missing ? missingHost(missing) : chartSlot([ctx.id, s.metric, s.host, s.range, ctx.h].join('-'), { metric: s.metric, host: s.host, range, height: px })}</figure></section>`;
  },
};
