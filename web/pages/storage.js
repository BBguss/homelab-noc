// Storage: per host, every volume with a "full in ~N days" forecast (linear fit of the last
// 7-14 days, GET /api/capacity) and the RAID / ZFS arrays with member health and rebuild progress.
import { h } from '../lib/dom.js';
import { pinBar } from '../lib/pin.js';
import { t } from '../lib/i18n.js';
import { bytes, dash } from '../lib/fmt.js';
import { hosts } from '../lib/store.js';
import { hostTag, hostColor, empty } from '../components/ui.js';
import { volumes, arrays, forecastView, sparkPoints } from '../lib/storage.js';
import { rowState } from '../lib/summary.js';
import { liveness } from '../lib/liveness.js';
import { offLine, offPill } from '../components/offline.js';
import { nasBody } from '../components/nas.js';
import { synoOf } from '../lib/platform.js';

let cap = {}; // host -> mount -> {forecast, series}, refreshed by mount()
const REFRESH_MS = 60_000;

function fcCell(v) {
  const f = forecastView(v.forecast);
  const lbl = t(f.key, f.params.rate !== undefined ? { rate: bytes(f.params.rate) } : f.params);
  const growth = v.forecast.kind === 'growing' ? h` <span class="muted">${t('sto.per_day', { n: bytes(v.forecast.bytesPerDay) })}</span>` : '';
  return h`<span class="sev ${f.level}">${lbl}</span>${growth}`;
}

function spark(v) {
  const pts = sparkPoints(v.series);
  if (!pts) return h`<span class="muted">${dash}</span>`;
  return h`<svg class="stospark" viewBox="0 0 120 28" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>`;
}

// stale (host offline): the last use in grey, no bar level, no forecast verdict.
function volRow(v, stale) {
  const lvl = stale ? 'muted' : v.pct >= 95 ? 'crit' : v.pct >= 90 ? 'warn' : '';
  const fl = stale ? '' : forecastView(v.forecast).level;
  return h`<tr class="${fl === 'crit' ? 'crit' : fl === 'warn' ? 'warn' : ''}${stale ? 'offrow' : ''}">
    <td class="mono">${v.path}${v.net ? h` <span class="chip">${t('sto.net')}</span>` : ''}</td>
    <td class="muted">${v.fs}</td>
    <td class="stouse"><i class="bar ${lvl}" style="--v:${String(Math.min(100, v.pct).toFixed(1))}%"></i><span class="muted">${bytes(v.used)} / ${bytes(v.total)} · ${v.pct.toFixed(0)}%</span></td>
    <td>${bytes(v.free)}</td>
    <td>${stale ? h`<span class="lastv">${t('off.pill')}</span>` : fcCell(v)}</td>
    <td class="stotrend">${spark(v)}</td>
  </tr>`;
}

function volTable(vols, stale = false) {
  return h`<div class="tbl-wrap"><table class="stotbl">
    <thead><tr><th>${t('sto.col.mount')}</th><th>${t('sto.col.fs')}</th><th>${t('sto.col.used')}</th><th>${t('sto.col.free')}</th><th>${t('sto.col.forecast')}</th><th>${t('sto.col.trend')}</th></tr></thead>
    <tbody>${vols.map((v) => volRow(v, stale))}</tbody></table></div>`;
}

function member(m) {
  const lvl = m.failed ? 'crit' : m.health.level;
  return h`<span class="stomem ${lvl}"><b class="mono">${m.name}</b> <span class="sev ${lvl}">${m.failed ? t('sto.member.failed') : t(m.health.key)}</span></span>`;
}

const SYNC = ['resync', 'recovery', 'reshape', 'check'];
const syncLabel = (s) => (SYNC.includes(s) ? t('sto.sync.' + s) : s);

function arrayCard(a, stale = false) {
  const levelTxt = a.kind === 'zfs' ? t('sto.zfs') : a.level || '?';
  const redundancy = a.redundancy === 'none' ? h`<span class="sev info" title="${t('sto.noredundancy.tip')}">${t('sto.noredundancy')}</span>` : '';
  const stLevel = stale ? 'muted' : a.state === 'failed' ? 'crit' : a.state === 'degraded' ? 'warn' : a.state === 'rebuilding' ? 'info' : 'good';
  const prog = a.state === 'rebuilding' || a.sync
    ? h`<div class="stosync"><i class="bar" style="--v:${String((a.syncPct ?? 0).toFixed(1))}%"></i><span class="muted">${syncLabel(a.sync)}${a.syncPct !== null ? ' ' + a.syncPct.toFixed(1) + '%' : ''}${a.syncEta !== null ? ' · ' + t('sto.eta', { n: Math.round(a.syncEta) }) : ''}</span></div>`
    : '';
  return h`<div class="hwtile ${stLevel === 'crit' || stLevel === 'warn' ? stLevel : ''} stoarr">
    <div class="hwtile-h"><b class="mono">${a.name}</b><span class="sev ${stLevel}">${t('sto.state.' + a.state)}</span></div>
    <div class="hwtile-s muted">${levelTxt}${a.status ? ' ' + a.status : ''}${a.size > 0 ? ' · ' + bytes(a.size) : ''}</div>
    ${redundancy ? h`<div class="hwtile-f">${redundancy}</div>` : ''}
    ${prog}
    <div class="stomembers">${a.members.length ? a.members.map((m) => (stale ? h`<span class="stomem"><b class="mono">${m.name}</b></span>` : member(m))) : h`<span class="muted">${dash}</span>`}</div>
    ${a.lastScrub ? h`<div class="hwsub muted">${t('sto.scrub', { s: a.lastScrub })}</div>` : ''}
  </div>`;
}

// Summary numbers for the strip (exported for tests). Offline hosts are listed but not counted:
// their last volume / array states are not current.
export function collect(state) {
  const rows = hosts(state).map((x) => ({ x, vols: volumes(x, cap), arrs: arrays(x), lv: liveness(state, x) }));
  let soon = 0; let crit = 0; let bad = 0; let noRed = 0;
  for (const r of rows) {
    if (r.lv.offline) continue;
    for (const v of r.vols) {
      const l = forecastView(v.forecast).level;
      if (l === 'crit') crit++; else if (l === 'warn') soon++;
    }
    for (const a of r.arrs) {
      if (a.state === 'failed' || a.state === 'degraded') bad++;
      if (a.redundancy === 'none') noRed++;
    }
  }
  return { rows, soon, crit, bad, noRed };
}

const stat = (k, v, d, lvl) => h`<div class="hwkv"><span class="k">${k}</span><span class="v ${lvl || ''}">${v}</span>${d ? h`<span class="d">${d}</span>` : ''}</div>`;

export function render(state) {
  const { rows, soon, crit, bad, noRed } = collect(state);
  if (!rows.length) return empty('hosts.none');
  const nVols = rows.reduce((n, r) => n + r.vols.length, 0);
  const nArr = rows.reduce((n, r) => n + r.arrs.length, 0);
  const dr = rowState(state, 'disk', { level: crit ? 'crit' : soon ? 'warn' : 'good', has: rows.some((r) => !r.lv.offline && r.vols.length) });
  const summary = h`<div class="hwsum hwtop">
    ${stat(t('sto.sum.volumes'), String(nVols), '')}
    ${stat(t('sto.sum.filling'), String(soon + crit), dr.note || (crit ? t('sto.sum.crit', { n: crit }) : soon ? t('sto.sum.warn', { n: soon }) : t('sto.sum.fine')), dr.level === 'good' ? '' : dr.level)}
    ${stat(t('sto.sum.arrays'), String(nArr), noRed ? t('sto.sum.nored', { n: noRed }) : '')}
    ${stat(t('sto.sum.degraded'), String(bad), bad ? t('sto.sum.degraded_bad') : t(nArr ? 'sto.sum.degraded_ok' : 'sto.sum.no_arrays'), bad ? 'crit' : '')}
  </div>`;
  const cards = rows
    .filter((r) => r.vols.length || r.arrs.length || synoOf(r.x))
    .map(({ x, vols, arrs, lv }) => h`<section class="card pad hwsec${lv.online ? '' : ' offline'}" data-key="sto-${x.name}">
      <div class="hd"><a href="#host/${encodeURIComponent(x.name)}" style="color:inherit;text-decoration:none">${hostTag(x.name, hostColor(state, x.name))}</a>${lv.online ? '' : offPill()}</div>
      ${lv.online ? '' : offLine(lv)}
      ${vols.length ? h`<h3 class="stoh">${t('sto.volumes')}</h3>${volTable(vols, lv.offline)}` : ''}
      ${arrs.length ? h`<h3 class="stoh">${t('sto.arrays')}</h3><div class="hwdisks stoarrs">${arrs.map((a) => arrayCard(a, lv.offline))}</div>` : ''}
      ${nasBody(x, state.now, { stale: lv.offline })}
    </section>`);
  if (!cards.length) return h`<p class="sub">${t('page.storage.sub')}</p>${empty('sto.none')}`;
  return h`<p class="sub">${t('page.storage.sub')}</p>${pinBar('storage', state)}${summary}${cards}`;
}

export function mount() {
  let stop = false;
  let timer = null;
  const load = async () => {
    try {
      const r = await fetch('/api/capacity', { credentials: 'same-origin', cache: 'no-store' });
      if (r.ok) cap = await r.json();
    } catch { /* keep the last data */ }
    if (stop) return;
    document.dispatchEvent(new Event('noc:invalidate'));
    timer = setTimeout(load, REFRESH_MS);
  };
  load();
  return () => { stop = true; clearTimeout(timer); };
}
