// Reachability: gateway / internet / DNS (and custom probes) per host, round trip or failure.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash } from '../lib/fmt.js';
import { reachMatrix, internetState } from '../lib/inv.js';
import { isOnline } from '../lib/store.js';
import { rowState } from '../lib/summary.js';
import { hostField, scope, head, missingHost, tag } from './common.js';
import { liveness } from '../lib/liveness.js';
import { offChip } from '../components/offline.js';

const num = (v) => typeof v === 'number' && Number.isFinite(v);
const ms = (v) => (num(v) && v >= 0 ? (v < 10 ? v.toFixed(1) : Math.round(v)) + ' ms' : dash);
const label = (r) => (r.id === 'gateway' ? t('widget.reach.gateway') : r.id === 'internet' ? t('widget.reach.internet') : r.id === 'dns' ? t('network.reach.dns') : r.targets.join(', '));

export default {
  type: 'reach',
  title: 'widget.reach.title',
  desc: 'widget.reach.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  settings: [hostField()],
  render(state, s) {
    const { list, missing } = scope(state, s.host);
    const cols = list.filter((x) => x.inv && (x.inv.reach || []).length);
    const rows = reachMatrix(cols);
    const inet = internetState(list.filter((x) => isOnline(state, x)));
    const row = rowState(state, 'internet', { level: inet.ok < inet.known ? 'crit' : 'good', has: inet.known > 0, list });
    const verdict = !inet.known ? '' : row.note ? h`<span class="sev ${row.level}">${row.note}</span>` : inet.ok === inet.known ? h`<span class="sev ok">${t('network.k.online', { ok: inet.ok, n: inet.known })}</span>`
      : h`<span class="sev crit">${t(inet.ok ? 'network.k.partial' : 'network.k.offline', { ok: inet.ok, n: inet.known })}</span>`;
    return h`<section class="card">${head(state, t('widget.reach.title'), { host: s.host && !missing ? s.host : '', extra: verdict, link: '#network', linkText: t('widget.open', { page: t('nav.network') }) })}
      ${missing ? missingHost(missing) : rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.target')}</th>${cols.map((x) => h`<th>${tag(state, x.name)}${offChip(liveness(state, x))}</th>`)}</tr></thead><tbody>
      ${rows.map((r) => h`<tr><td>${label(r)}</td>${cols.map((x) => {
        const p = r.cells[x.name];
        if (!p) return h`<td class="mono muted">${dash}</td>`;
        if (!isOnline(state, x)) return h`<td class="mono"><span class="lastv">${t('off.last', { v: p.ok ? ms(p.ms) : t('network.reach.fail') })}</span></td>`;
        return p.ok ? h`<td class="mono" style="color:var(--good)">${ms(p.ms)}</td>` : h`<td class="mono" style="color:var(--${p.fails >= 2 ? 'crit' : 'warn'})" title="${p.err || ''}">${t('network.reach.fail')}</td>`;
      })}</tr>`)}</tbody></table></div>` : h`<div class="empty">${t('network.none_reach')}</div>`}</section>`;
  },
};
