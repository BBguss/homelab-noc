// Server matrix: one row per host (CPU, load, memory, disk, GPU, network, uptime, problems).
import { h } from '../lib/dom.js';
import { t, dur } from '../lib/i18n.js';
import { dash, pct, rate, bytes } from '../lib/fmt.js';
import { hosts, hostRow, hostStatus, THRESH } from '../lib/store.js';
import { liveness } from '../lib/liveness.js';
import { offChip, hostPill } from '../components/offline.js';
import { hostTag, hostColor, stDot, table, lvl, empty } from '../components/ui.js';
import { icon } from '../components/icons.js';

const num = (v) => typeof v === 'number' && Number.isFinite(v);

function cell(v, sub, bar, level) {
  const l = level || '';
  return h`<div class="mc"><span class="mv ${l}">${v}</span>${bar != null ? h`<i class="bar ${l}" style="--v:${String(Math.max(0, Math.min(100, bar)))}%"></i>` : h`<i class="bar ghost"></i>`}<span class="ms">${sub}</span></div>`;
}

// Offline host: grey "—" with the last value under it, no bar and no level.
const offCell = (v) => h`<div class="mc off"><span class="mv muted">${dash}</span><i class="bar ghost"></i><span class="ms">${v === dash ? '' : t('off.last', { v })}</span></div>`;

export function serverRow(state, host) {
  const n = host.name;
  const r = hostRow(state, n);
  const st = hostStatus(state, n);
  const lv = liveness(state, host);
  if (lv.offline) {
    return {
      name: n,
      host: h`<div class="hcell">${stDot(lv.maint ? 'info' : 'crit')}${hostTag(n, hostColor(state, n))}${offChip(lv)}</div>`,
      cpu: offCell(pct(r.cpu)), load: offCell(num(r.load1) ? r.load1.toFixed(2) : dash), mem: offCell(pct(r.memPct)),
      disk: offCell(pct(r.diskPct)), gpu: dash, net: dash, uptime: dash,
      problems: hostPill(lv, st, state.now),
    };
  }
  const loadPct = num(r.load1) && r.cores > 0 ? (100 * r.load1) / r.cores : null;
  const util = r.gpus.map((g) => g.util).filter((u) => num(u) && u >= 0);
  const gmax = util.length ? Math.max(...util) : null;
  const gtemp = r.gpus.map((g) => g.temp).filter((v) => num(v) && v > 0);
  const cpuSub = [num(r.cpuTemp) ? Math.round(r.cpuTemp) + ' °C' : '', r.cores ? t('unit.cores', { n: r.cores }) : ''].filter(Boolean).join(' · ');
  const loadSub = num(r.load5) && num(r.load15) ? r.load5.toFixed(2) + ' · ' + r.load15.toFixed(2) : '';
  const gb = (b) => (b / 1e9).toFixed(b >= 1e10 ? 0 : 1);
  const memSub = num(r.memUsed) && r.memTotal > 0 ? gb(r.memUsed) + ' / ' + gb(r.memTotal) + ' GB' : '';
  const diskSub = num(r.diskFree) ? t('unit.free', { v: bytes(r.diskFree) }) : '';
  const gpuVal = util.length > 1 ? util.map((u) => u.toFixed(0)).join(' / ') + '%' : pct(gmax);
  const gpuSub = [gtemp.length ? gtemp.map((v) => Math.round(v) + '°').join(' / ') + 'C' : '', r.gpus.length > 1 ? t('unit.gpus', { n: r.gpus.length }) : ''].filter(Boolean).join(' · ');
  return {
    name: n,
    host: h`<div class="hcell">${stDot(lv.maint ? 'info' : lv.late ? 'muted' : st)}${hostTag(n, hostColor(state, n))}${lv.maint || lv.late ? hostPill(lv, st, state.now) : ''}</div>`,
    cpu: num(r.cpu) ? cell(pct(r.cpu), cpuSub, r.cpu, lvl(r.cpu, THRESH.cpu.warn, THRESH.cpu.crit)) : dash,
    load: num(r.load1) ? cell(r.load1.toFixed(2), loadSub, loadPct, lvl(loadPct, 50, 100)) : dash,
    mem: num(r.memPct) ? cell(pct(r.memPct), memSub, r.memPct, lvl(r.memPct, THRESH.mem.warn, THRESH.mem.crit)) : dash,
    disk: num(r.diskPct) ? cell(pct(r.diskPct), diskSub, r.diskPct, lvl(r.diskPct, THRESH.disk.warn, THRESH.disk.crit)) : dash,
    gpu: gmax === null ? dash : cell(gpuVal, gpuSub, gmax),
    net: num(r.rx) || num(r.tx) ? cell(h`<span class="nr">${icon('arrow-down', 12)}${rate(r.rx)}</span>`, h`<span class="nr">${icon('arrow-up', 12)}${rate(r.tx)}</span>`) : dash,
    uptime: dur(r.uptime),
    problems: lv.late && !r.problems ? dash : r.problems ? h`<span class="flag">${String(r.problems)}</span>` : h`<span class="ok-mark" title="${t('status.good')}">${icon('check', 14)}</span>`,
  };
}

const COLS = () => [
  { key: 'host', label: t('col.host') }, { key: 'cpu', label: t('col.cpu') }, { key: 'load', label: t('col.load') },
  { key: 'mem', label: t('col.mem') }, { key: 'disk', label: t('col.disk') }, { key: 'gpu', label: t('col.gpu') },
  { key: 'net', label: t('col.net') }, { key: 'uptime', label: t('col.uptime') }, { key: 'problems', label: t('col.problems') },
];

export default {
  type: 'hosts',
  title: 'overview.hosts',
  desc: 'widget.hosts.desc',
  sizes: [6, 8, 12],
  size: 12,
  settings: [{ key: 'hosts', type: 'hosts', label: 'wset.hosts', default: [] }],
  render(state, s) {
    const all = hosts(state);
    const pick = s.hosts && s.hosts.length ? all.filter((x) => s.hosts.includes(x.name)) : all;
    const gone = (s.hosts || []).filter((n) => !all.some((x) => x.name === n));
    return h`<section class="card"><div class="ih"><h2 class="sec">${t('overview.hosts')}</h2></div>
    ${pick.length ? table(COLS(), pick.map((x) => serverRow(state, x)), (r) => ({ 'data-go': '#host/' + encodeURIComponent(r.name), tabindex: '0' }), 'matrix') : empty(all.length ? 'widget.hosts.none_selected' : 'hosts.none')}
    ${gone.length ? h`<div class="wg-note muted">${t('widget.hosts.gone', { hosts: gone.join(', ') })}</div>` : ''}</section>`;
  },
};
