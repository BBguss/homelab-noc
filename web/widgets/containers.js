// Docker containers: status, CPU and memory per container, problems first.
import { h } from '../lib/dom.js';
import { t, dur } from '../lib/i18n.js';
import { dash, pct, bytes } from '../lib/fmt.js';
import { ctrLevel, ctrName, memNearLimit } from '../lib/inv.js';
import { hostField, rowsField, scope, head, missingHost, tag } from './common.js';
import { liveness } from '../lib/liveness.js';
import { offChip } from '../components/offline.js';
import { rowState } from '../lib/summary.js';

export function containerRows(list, only) {
  return list.flatMap((x) => ((x.inv && x.inv.containers) || []).map((c) => ({ host: x.name, ...c })))
    .filter((c) => only !== 'problems' || ctrLevel(c) === 'crit' || ctrLevel(c) === 'warn')
    .sort((a, b) => (ctrLevel(a) === 'ok') - (ctrLevel(b) === 'ok') || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0) || (a.name < b.name ? -1 : 1));
}

export default {
  type: 'containers',
  title: 'widget.containers.title',
  desc: 'widget.containers.desc',
  sizes: [4, 6, 8, 12],
  size: 6,
  settings: [hostField(), { key: 'only', type: 'select', label: 'wset.only', default: 'all', options: [{ v: 'all', label: 'wopt.only.all' }, { v: 'problems', label: 'wopt.only.problems' }] }, rowsField(10, 3, 50)],
  render(state, s) {
    const { list, missing } = scope(state, s.host);
    const now = state.now || Date.now();
    const withD = list.filter((x) => x.inv && Array.isArray(x.inv.containers));
    const rows = containerRows(withD, s.only);
    const shown = rows.slice(0, s.rows);
    const many = !s.host && withD.length > 1;
    // Containers of an offline host: last known state in grey, no running time / CPU / memory.
    const lvs = new Map(withD.map((x) => [x.name, liveness(state, x)]));
    const offOf = (c) => { const l = lvs.get(c.host); return l && l.offline ? l : null; };
    return h`<section class="card">${head(state, t('widget.containers.title'), { host: s.host && !missing ? s.host : '', link: '#services', linkText: t('widget.open', { page: t('nav.services') }) })}
      ${missing ? missingHost(missing) : !withD.length ? h`<div class="empty">${t('widget.containers.none')}</div>` : !rows.length ? h`<div class="empty">${s.only === 'problems' ? rowState(state, 'containers', { list }).note || t('widget.containers.all_ok') : t('services.none_docker')}</div>`
        : h`<div class="tbl-wrap"><table><thead><tr>${many ? h`<th>${t('col.host')}</th>` : ''}<th>${t('col.container')}</th><th>${t('col.status')}</th><th class="n">${t('col.cpu')}</th><th class="n">${t('col.mem')}</th></tr></thead><tbody>
        ${shown.map((c) => { const off = offOf(c); return off ? h`<tr class="offrow">${many ? h`<td>${tag(state, c.host)}</td>` : ''}<td class="mono wtrunc" title="${c.name}">${ctrName(c)}</td>
          <td>${offChip(off)} <span class="lastv">${t('off.last', { v: c.state || c.status || dash })}</span></td><td class="n">${dash}</td><td class="n">${dash}</td></tr>` : h`<tr>${many ? h`<td>${tag(state, c.host)}</td>` : ''}<td class="mono wtrunc" title="${c.name}">${ctrName(c)}</td>
          <td><span class="sev ${ctrLevel(c)}">${c.state === 'running' && c.started > 0 ? t('services.running_for', { d: dur(now - c.started) }) : (c.status || c.state || dash)}</span></td>
          <td class="n">${c.state === 'running' && c.cpu >= 0 ? pct(c.cpu) : dash}</td>
          <td class="n" style="white-space:nowrap${memNearLimit(c) ? ';color:var(--warn)' : ''}">${c.state === 'running' && c.mem > 0 ? bytes(c.mem) : dash}</td></tr>`; })}</tbody></table></div>
        ${rows.length > shown.length ? h`<a class="muted wg-more" href="#services">${t('rail.more', { n: rows.length - shown.length })}</a>` : ''}`}</section>`;
  },
};
