// Memory card of a live host (available, swap, PSI, locked memory, top processes) and the
// top-process table reused by the alert inspector. Offline hosts never get these: callers
// check liveness first (lib/liveness.js).
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { bytes, pct, dash } from '../lib/fmt.js';
import { table } from './ui.js';
import { memInfo, psiLevel, swapLevel, MLOCK_WARN } from '../lib/mem.js';

const chip = (k, v, level) => h`<span>${k} <b class="${level || ''}">${v}</b></span>`;
const p1 = (v) => (typeof v === 'number' && Number.isFinite(v) ? v.toFixed(v >= 10 ? 0 : 1) + '%' : dash);

export function procTable(info) {
  if (!info || !info.procs.length) return '';
  return table(
    [{ key: 'name', label: t('mem.col.proc') }, { key: 'pid', label: 'PID', cls: 'n' }, { key: 'user', label: t('mem.col.user') },
      { key: 'unit', label: t('mem.col.unit') }, { key: 'rss', label: 'RSS', cls: 'n' }],
    info.procs.map((p) => ({ name: h`<b>${p.name}</b>`, pid: String(p.pid), user: p.user || dash, unit: p.unit || dash, rss: bytes(p.rss) })));
}

// Section for the host page; '' for hosts without a memory sample.
export function memSection(host) {
  const info = memInfo(host);
  if (!info) return '';
  const psi = info.psi;
  const chips = [
    chip(t('mem.available'), bytes(info.avail) + ' · ' + pct(info.availP), info.availP !== null && info.availP < 5 ? 'crit' : info.availP !== null && info.availP < 10 ? 'warn' : ''),
    info.swapTotal > 0 ? chip(t('host.swap'), bytes(info.swapUsed) + ' / ' + bytes(info.swapTotal) + ' · ' + pct(info.swapP), swapLevel(info)) : chip(t('host.swap'), t('mem.no_swap')),
    psi ? chip(t('mem.psi_mem'), t('mem.psi_val', { some: p1(psi.memSome), full: p1(psi.memFull) }), psiLevel(psi.memFull)) : '',
    psi ? chip(t('mem.psi_cpu'), p1(psi.cpuSome)) : '',
    psi ? chip(t('mem.psi_io'), p1(psi.ioSome)) : '',
    info.mlocked > 0 ? chip(t('mem.locked'), bytes(info.mlocked) + ' · ' + pct(info.mlockP), info.mlockP >= MLOCK_WARN ? 'warn' : '') : '',
    info.shmem > 0 ? chip(t('mem.shmem'), bytes(info.shmem)) : '',
    info.oomKills !== null ? chip(t('mem.oom_kills'), String(info.oomKills)) : '',
  ].filter(Boolean);
  return h`<section class="card pad" data-key="mem"><h2 class="sec">${t('mem.title')}</h2>
    <div class="hf">${chips}</div>
    ${info.procs.length ? h`<h3 class="hwh">${t('mem.top')}</h3>${procTable(info)}` : h`<p class="muted" style="margin:8px 0 0">${t('mem.top_none')}</p>`}</section>`;
}
