// Hardware: temperatures and every physical disk of every host on one page (NAS bays, mini PC,
// servers). One tile per disk with its own temperature gauge, SMART health, age and RAID/mount.
import { h } from '../lib/dom.js';
import { pinBar } from '../lib/pin.js';
import { t } from '../lib/i18n.js';
import { dash, bytes } from '../lib/fmt.js';
import { hosts } from '../lib/store.js';
import { rowState } from '../lib/summary.js';
import { liveness } from '../lib/liveness.js';
import { offLine, offPill } from '../components/offline.js';
import { hostTag, hostColor, empty } from '../components/ui.js';
import { createTempChart } from '../components/chart.js';
import { HIST_RANGES, histRange, histUrl, buildData, visibleLines, yRange } from '../lib/temphist.js';
import {
  hwOf, sortDisks, diskLimits, tempLevel, fmtTemp, serialTail, diskHealth, kindKey, ageText, wearPct, hostTemps, worst,
} from '../lib/hw.js';

const num = (v) => typeof v === 'number' && Number.isFinite(v);
const join = (xs) => xs.filter(Boolean).join(' · ');

// Gauge: bar filled to temp / crit, with a tick where the warning limit sits.
// stale (host offline): an empty grey gauge; the old value is only in the muted number.
function gauge(temp, lim, stale = false) {
  const lvl = stale ? 'muted' : tempLevel(temp, lim);
  const pct = !stale && num(temp) && temp > 0 ? Math.max(2, Math.min(100, (100 * temp) / lim.crit)) : 0;
  const tick = (100 * lim.warn) / lim.crit;
  return h`<i class="bar hwg ${lvl === 'good' ? '' : lvl}" style="--v:${String(pct)}%;--tick:${String(tick)}%" title="${t('hw.limits', { w: lim.warn, c: lim.crit })}"></i>`;
}

function tempBig(temp, lim, standby, stale = false) {
  const s = fmtTemp(temp);
  if (!s) return h`<span class="hwt muted">${standby ? t('hw.standby') : dash}</span>`;
  if (stale) return h`<span class="hwt lastv" title="${t('off.last', { v: s })}">${t('off.last', { v: s })}</span>`;
  return h`<b class="hwt tv ${tempLevel(temp, lim)}">${s}</b>`;
}

function diskTile(hw, d, stale = false) {
  const lim = diskLimits(d);
  const hl = diskHealth(d);
  const arr = (d.arrays || []).map((n) => {
    const a = (hw.arrays || []).find((x) => x.name === n);
    return a && a.level ? n + ' ' + a.level : n;
  });
  const where = [...arr, ...(d.mounts || [])];
  const w = wearPct(d);
  const bad = ['realloc', 'pending', 'uncorrect', 'mediaErrors'].filter((k) => num(d[k]) && d[k] > 0).map((k) => t('hw.bad.' + k, { n: d[k] })).join(' · ');
  const sub = join([t(kindKey(d)), d.rpm > 0 ? d.rpm + ' rpm' : '', d.size > 0 ? bytes(d.size) : '']);
  const lvl = stale ? '' : worst([tempLevel(d.temp, lim), hl.level === 'crit' ? 'crit' : hl.level === 'warn' ? 'warn' : '']);
  return h`<div class="hwtile ${lvl === 'crit' || lvl === 'warn' ? lvl : ''}${stale ? ' stale' : ''}">
    <div class="hwtile-h"><b class="mono">${d.name}</b>${tempBig(d.temp, lim, d.standby, stale)}</div>
    ${gauge(d.temp, lim, stale)}
    <div class="hwtile-m">${d.model || t('hw.unknown_model')}${serialTail(d.serial) ? h` <span class="muted">${t('hw.serial', { s: serialTail(d.serial) })}</span>` : ''}</div>
    <div class="hwtile-s muted">${sub}</div>
    <div class="hwtile-f"><span class="sev ${stale ? 'muted' : hl.level}">${t(hl.key)}</span>${num(d.hours) ? h`<span class="muted" title="${t('hw.hours', { n: d.hours })}">${ageText(d.hours)}</span>` : ''}${w !== null ? h`<span class="${w >= 90 ? 'warn' : 'muted'}">${t('hw.used_pct', { n: w })}</span>` : ''}</div>
    ${bad ? h`<div class="hwsub warn">${bad}</div>` : ''}
    ${d.note ? h`<div class="hwsub muted">${d.note}</div>` : ''}
    ${where.length ? h`<div class="hwtags">${where.map((x) => h`<span class="chip">${x}</span>`)}</div>` : ''}
  </div>`;
}

// CPU / GPU / other sensors as small tiles.
function procTiles(x, stale = false) {
  const ts = hostTemps(x).filter((r) => r.kind !== 'disk');
  if (!ts.length) return '';
  return h`<div class="hwprocs">${ts.map((r) => h`<div class="hwtile sm ${!stale && (r.level === 'crit' || r.level === 'warn') ? r.level : ''}${stale ? ' stale' : ''}"><div class="hwtile-h"><b class="mono">${r.kind === 'cpu' ? t('hw.cpu') : r.name}</b>${stale ? tempBig(r.temp, r.lim, false, true) : h`<b class="hwt tv ${r.level}">${fmtTemp(r.temp)}</b>`}</div>${gauge(r.temp, r.lim, stale)}${r.model ? h`<div class="hwtile-s muted">${r.model}</div>` : ''}</div>`)}</div>`;
}

// Per-host numbers for the summary strip. Offline hosts count their disks but none of their
// (old) temperatures or SMART results: those are not current. off = the offline hosts.
export function collect(state) {
  const rows = hosts(state).map((x) => {
    const hw = hwOf(x);
    const disks = sortDisks(hw && hw.disks);
    const temps = hostTemps(x);
    return { x, hw, disks, temps, lv: liveness(state, x) };
  });
  let diskN = 0; let warn = 0; let crit = 0; let smart = 0; let hot = null;
  const off = rows.filter((r) => r.lv.offline).map((r) => r.x.name);
  for (const r of rows) {
    diskN += r.disks.length;
    if (r.lv.offline) continue;
    for (const d of r.disks) {
      const lv = tempLevel(d.temp, diskLimits(d));
      if (lv === 'warn') warn++; else if (lv === 'crit') crit++;
      const hl = diskHealth(d);
      if (hl.level === 'warn' || hl.level === 'crit') smart++;
    }
    for (const q of r.temps) {
      const score = q.temp - q.lim.warn;
      if (!hot || score > hot.score) hot = { ...q, host: r.x.name, score };
    }
  }
  return { rows, diskN, warn, crit, smart, hot, off };
}

// Temperature history: a collapsible block per host; the chart is fetched when it is first opened.
const histRanges = new Map(); // host -> '24h' | '7d' (survives re-renders)
const histOf = (n) => histRange(histRanges.get(n));
function histSection(n, lv) {
  const r = histOf(n);
  return h`<details class="hist" data-key="hist-${n}" data-hist="${n}"><summary>${t('hist.title')}<span class="muted" style="font-weight:400">${t('hist.sub')}</span></summary>
    <div class="histbody"><div class="histbar"><span class="seg sm" role="group">${HIST_RANGES.map((k) => h`<button type="button" data-key="hr-${n}-${k}" data-hrange="${k}" class="${k === r ? 'on' : ''}">${t('hist.r' + k)}</button>`)}</span><span class="muted" style="font-size:12px">${t('hist.limits')}</span></div>
    <div class="histplot" data-keep="hist-${n}"${lv && lv.offline && lv.lastSeen ? h` data-off="${String(lv.lastSeen)}" data-offwhen="${lv.when}"` : ''}></div></div></details>`;
}

const stat = (k, v, d, lvl) => h`<div class="hwkv"><span class="k">${k}</span><span class="v ${lvl || ''}">${v}</span>${d ? h`<span class="d">${d}</span>` : ''}</div>`;

export function render(state) {
  const { rows, diskN, warn, crit, smart, hot, off } = collect(state);
  if (!rows.length) return empty('hosts.none');
  // "Fine" needs a reading, and no alert or unread source that says otherwise (lib/summary.js).
  const live = rows.filter((r) => !r.lv.offline).flatMap((r) => r.disks);
  const known = live.filter((d) => diskHealth(d).level !== 'muted').length;
  const temps = live.filter((d) => d.temp > 0).length;
  const sr = rowState(state, 'smart', { level: smart ? 'warn' : 'good', has: known > 0 });
  const hotLvl = hot ? tempLevel(hot.temp, hot.lim) : '';
  const summary = h`<div class="hwsum hwtop">
    ${stat(t('hwp.disks'), String(diskN), t('hwp.hosts', { n: rows.filter((r) => r.disks.length).length }))}
    ${stat(t('hwp.hottest'), hot ? fmtTemp(hot.temp) : dash, hot ? hot.host + ' · ' + (hot.kind === 'cpu' ? t('hw.cpu') : hot.name) : '', hotLvl === 'good' ? '' : hotLvl)}
    ${stat(t('hwp.hot_disks'), temps ? String(warn + crit) : dash, crit ? t('hwp.crit_n', { n: crit }) : warn ? t('hwp.warn_n', { n: warn }) : temps ? t('hwp.all_cool') : t('row.no_data'), crit ? 'crit' : warn ? 'warn' : '')}
    ${stat(t('hwp.smart'), known ? String(smart) : dash, sr.note || (smart ? t('hwp.smart_bad') : t('hwp.smart_ok')), sr.level === 'good' ? '' : sr.level)}
    ${off.length ? stat(t('off.hosts'), String(off.length), t('off.hosts_d', { hosts: off.join(', ') }), 'crit') : ''}
  </div>`;
  const cards = rows.map(({ x, hw, disks, lv }) => {
    const n = x.name;
    const on = lv.online;
    const procs = procTiles(x, !on);
    const body = disks.length || procs
      ? h`${procs}${disks.length ? h`<div class="hwdisks">${disks.map((d) => diskTile(hw, d, !on))}</div>` : ''}${hw && (hw.notes || []).length ? h`<div class="hwnotes muted">${t('hw.notes')} ${hw.notes.join(' · ')}</div>` : ''}`
      : h`<div class="empty">${t('hwp.nodata')}</div>`;
    return h`<section class="card pad hwsec${on ? '' : ' offline'}" data-key="hwp-${n}">
      <div class="hd"><a href="#host/${encodeURIComponent(n)}" style="color:inherit;text-decoration:none">${hostTag(n, hostColor(state, n))}</a><span class="muted">${join([hw && hw.system && (hw.system.product || hw.system.vendor), disks.length ? t('hw.disks', { n: disks.length }) : ''])}</span>${on ? '' : offPill()}</div>
      ${on ? '' : offLine(lv)}
      ${body}${disks.length || hw ? histSection(n, lv) : ''}</section>`;
  });
  return h`<p class="sub">${t('page.hardware.sub')}</p>${pinBar('hardware', state)}${summary}${cards}`;
}

// Load / draw the history of one host into its data-keep node.
// The node's data-off / data-offwhen (set for an offline host) shade the time since its last report.
export async function loadHistory(el, host, range, fetchFn = globalThis.fetch) {
  const offTs = Number(el.getAttribute && el.getAttribute('data-off'));
  const off = offTs > 0 ? { ts: offTs, when: el.getAttribute('data-offwhen') || '' } : null;
  el.innerHTML = '<div class="histmsg"></div>';
  const msg = (k) => { el.firstChild.textContent = t(k); };
  msg('hist.loading');
  let data;
  try {
    const r = await fetchFn(histUrl(host, range), { cache: 'no-store' });
    if (!r.ok) throw new Error(String(r.status));
    data = buildData(await r.json());
  } catch { msg('hist.error'); return null; }
  if (!data.series.length) { msg('hist.none'); return null; }
  el.textContent = '';
  return createTempChart(el, { data, lines: visibleLines(data.series), yr: yRange(data.series), off });
}

export function mount(root) {
  const charts = new Map(); // host -> chart handle
  const loaded = new Map(); // host -> range drawn
  let gone = false;
  const sync = async (d) => {
    const host = d.getAttribute('data-hist');
    const el = d.querySelector('[data-keep]');
    if (!d.open || !el) return;
    const range = histOf(host);
    if (loaded.get(host) === range) return;
    loaded.set(host, range);
    if (charts.has(host)) { charts.get(host).destroy(); charts.delete(host); }
    const c = await loadHistory(el, host, range);
    if (gone || loaded.get(host) !== range) { if (c) c.destroy(); return; }
    if (c) charts.set(host, c); else loaded.delete(host);
  };
  const onToggle = (e) => { const d = e.target; if (d && d.matches && d.matches('details[data-hist]')) sync(d); };
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('button[data-hrange]');
    const d = b && b.closest('details[data-hist]');
    if (!d || !root.contains(d)) return;
    histRanges.set(d.getAttribute('data-hist'), histRange(b.getAttribute('data-hrange')));
    d.querySelectorAll('button[data-hrange]').forEach((x) => x.classList.toggle('on', x === b));
    sync(d);
  };
  root.addEventListener('toggle', onToggle, true); // toggle does not bubble
  root.addEventListener('click', onClick);
  return {
    // A re-render may have emptied a node that was drawn: draw again.
    update() {
      for (const d of root.querySelectorAll('details[data-hist][open]')) {
        const host = d.getAttribute('data-hist');
        const el = d.querySelector('[data-keep]');
        if (el && !el.firstChild && loaded.get(host)) { loaded.delete(host); charts.delete(host); sync(d); }
      }
    },
    destroy() {
      gone = true;
      root.removeEventListener('toggle', onToggle, true);
      root.removeEventListener('click', onClick);
      for (const c of charts.values()) c.destroy();
    },
  };
}
