// Hardware markup shared by the host page and the hardware widgets: temperature badge, disk table,
// system summary, sensors. Data helpers live in lib/hw.js.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash, bytes } from '../lib/fmt.js';
import { table } from './ui.js';
import { smartTrendSection } from './smarttrend.js';
import {
  hwOf, sortDisks, diskLimits, tempLevel, fmtTemp, serialTail, diskHealth, kindKey, ageText, wearPct,
  sensorGroups, sensorLevel, hostTemps, TEMP,
} from '../lib/hw.js';

const num = (v) => typeof v === 'number' && Number.isFinite(v);
const join = (xs) => xs.filter(Boolean).join(' · ');

// "44 °C" coloured by level; title gives the limits. stale (host offline): grey, no level.
export function tempBadge(temp, lim, stale = false) {
  const s = fmtTemp(temp);
  if (!s) return h`<span class="muted">${dash}</span>`;
  if (stale) return h`<span class="tv lastv">${s}</span>`;
  return h`<b class="tv ${tempLevel(temp, lim)}" title="${t('hw.limits', { w: lim.warn, c: lim.crit })}">${s}</b>`;
}

// Arrays / pools a disk belongs to ("md2 raid0") plus its top-level mounts.
function membership(hw, d) {
  const arr = (d.arrays || []).map((n) => {
    const a = (hw.arrays || []).find((x) => x.name === n);
    return a && a.level ? n + ' ' + a.level : n;
  });
  const items = [...arr, ...(d.mounts || [])];
  return items.length ? h`<span class="hwtags">${items.map((x) => h`<span class="chip">${x}</span>`)}</span>` : h`<span class="muted">${dash}</span>`;
}

function wearCell(d) {
  const w = wearPct(d);
  if (w === null) return h`<span class="muted">${dash}</span>`;
  const lvl = w >= 100 ? 'crit' : w >= 90 ? 'warn' : '';
  return h`<span class="${lvl}">${t('hw.used_pct', { n: w })}</span>${num(d.spare) ? h`<span class="muted"> · ${t('hw.spare', { n: Math.round(d.spare) })}</span>` : ''}`;
}

function healthCell(d, stale) {
  const hl = diskHealth(d);
  if (stale) return h`<span class="sev muted">${t(hl.key)}</span>`;
  const bad = ['realloc', 'pending', 'uncorrect', 'mediaErrors'].filter((k) => num(d[k]) && d[k] > 0)
    .map((k) => t('hw.bad.' + k, { n: d[k] })).join(' · ');
  return h`<span class="sev ${hl.level}">${t(hl.key)}</span>${bad ? h`<div class="hwsub warn">${bad}</div>` : ''}`;
}

const typeText = (d) => join([t(kindKey(d)), d.rpm > 0 ? d.rpm + ' rpm' : '', d.bus && d.bus !== d.kind ? d.bus.toUpperCase() : '']);

// Full disk table (host page). compact = fewer columns (widgets). stale = the host is offline:
// last values in grey, no temperature or health levels.
export function diskTable(hw, { compact = false, stale = false } = {}) {
  const ds = sortDisks(hw && hw.disks);
  if (!ds.length) return h`<div class="empty">${t('hw.no_disks')}</div>`;
  const cols = compact
    ? [{ key: 'disk', label: t('hw.col.disk') }, { key: 'temp', label: t('hw.col.temp'), cls: 'n' }, { key: 'health', label: t('hw.col.health') }]
    : [
      { key: 'disk', label: t('hw.col.disk') }, { key: 'type', label: t('hw.col.type') }, { key: 'size', label: t('hw.col.size'), cls: 'n' },
      { key: 'temp', label: t('hw.col.temp'), cls: 'n' }, { key: 'health', label: t('hw.col.health') }, { key: 'hours', label: t('hw.col.hours'), cls: 'n' },
      { key: 'wear', label: t('hw.col.wear') }, { key: 'where', label: t('hw.col.where') },
    ];
  return table(cols, ds.map((d) => ({
    disk: h`<div class="hwdisk"><b class="mono">${d.name}</b><span class="muted">${join([d.model || t('hw.unknown_model'), compact ? bytes(d.size) : '', serialTail(d.serial) ? t('hw.serial', { s: serialTail(d.serial) }) : ''])}</span>${d.note ? h`<span class="hwsub muted">${d.note}</span>` : ''}</div>`,
    type: typeText(d),
    size: d.size > 0 ? bytes(d.size) : dash,
    temp: d.standby && !num(d.temp) ? h`<span class="muted">${t('hw.standby')}</span>` : tempBadge(d.temp, diskLimits(d), stale),
    health: healthCell(d, stale),
    hours: num(d.hours) ? h`<span title="${t('hw.hours', { n: d.hours })}">${ageText(d.hours)}</span>` : dash,
    wear: wearCell(d),
    where: membership(hw, d),
  })), null, 'hwtbl');
}

// One "label value" line for the summary grid.
const kv = (k, v, sub) => h`<div class="hwkv"><span class="k">${k}</span><span class="v">${v || dash}</span>${sub ? h`<span class="d">${sub}</span>` : ''}</div>`;

export function summary(hw, host, stale = false) {
  const s = hw.system || {};
  const c = hw.cpu || {};
  const m = hw.mem || {};
  const sys = [s.vendor, s.product].filter(Boolean).join(' ') || s.board;
  const sysSub = join([s.chassis ? t('hw.chassis.' + s.chassis) : '', s.board && s.board !== s.product && s.board !== sys ? s.board : '', s.bios ? 'BIOS ' + s.bios : '']);
  const cpuSub = join([
    c.sockets > 1 ? t('hw.sockets', { n: c.sockets }) : '',
    c.cores ? t('hw.cores', { c: c.cores, t: c.threads || c.cores }) : '',
    c.maxMhz > 0 ? (c.maxMhz / 1000).toFixed(1) + ' GHz' : c.mhz > 0 ? (c.mhz / 1000).toFixed(1) + ' GHz' : '',
  ]);
  const dimms = m.dimms || [];
  const memTotal = m.total > 0 ? m.total : host && host.metrics && host.metrics.memTotal;
  const kinds = [...new Set(dimms.map((d) => [d.kind, d.speed ? d.speed + ' MT/s' : ''].filter(Boolean).join(' ')).filter(Boolean))].join(', ');
  const memSub = dimms.length ? join([m.slots ? t('hw.slots', { n: dimms.length, of: m.slots }) : '', kinds]) : '';
  const gpus = (hw.gpus || []).map((g) => join([g.name, g.vram > 0 ? bytes(g.vram) : '', g.link]));
  const nics = (hw.nics || []).map((n) => join([n.name, n.driver, n.speed > 0 ? (n.speed >= 1000 ? n.speed / 1000 + ' Gbit/s' : n.speed + ' Mbit/s') : n.up ? '' : t('hw.link_down'), n.wireless ? t('hw.wireless') : '']));
  return h`<div class="hwsum">
    ${kv(t('hw.system'), sys, sysSub)}
    ${kv(t('hw.cpu'), c.model, h`${cpuSub}${num(c.temp) && c.temp > 0 ? h` · ${tempBadge(c.temp, TEMP.cpu, stale)}` : ''}`)}
    ${kv(t('hw.memory'), num(memTotal) && memTotal > 0 ? bytes(memTotal) : '', memSub)}
    ${gpus.length ? kv(t('hw.gpus'), gpus[0], gpus.slice(1).join(' / ')) : ''}
    ${nics.length ? kv(t('hw.nics'), nics[0], nics.slice(1).join(' / ')) : ''}
  </div>`;
}

function sensorValue(s) {
  if (s.kind === 'fan') return Math.round(s.value) + ' rpm';
  if (s.kind === 'volt') return s.value.toFixed(2) + ' V';
  return fmtTemp(s.value) || dash;
}

// Sensors grouped by chip; each reading coloured by its level.
export function sensorList(hw, stale = false) {
  const gs = sensorGroups(hw);
  if (!gs.length) return h`<div class="empty">${t('hw.no_sensors')}</div>`;
  return h`<div class="hwsens">${gs.map((g) => h`<div class="hwchip"><b class="mono">${g.chip}</b><div class="hf">${[...g.temps, ...g.fans, ...g.volts].map((s) => {
    const l = stale ? 'lastv' : sensorLevel(s);
    return h`<span>${s.label || s.kind} <b class="${l === 'good' ? '' : l}">${sensorValue(s)}</b></span>`;
  })}</div></div>`)}</div>`;
}

// Host page section. Returns '' when the agent sends no hardware inventory.
// stale = the host is offline: temperatures / health in grey, titled as the last report.
export function hardwareSection(host, { stale = false } = {}) {
  const hw = hwOf(host);
  if (!hw) return '';
  const notes = hw.notes || [];
  return h`<section class="card pad hwsec${stale ? ' stale' : ''}" data-key="hw"><h2 class="sec">${t('hw.title')}${stale ? h` <span class="lastv">${t('off.data.short')}</span>` : ''}</h2>
    ${summary(hw, host, stale)}
    <h3 class="hwh">${t('hw.disks', { n: (hw.disks || []).length })}</h3>
    ${diskTable(hw, { stale })}
    ${(hw.sensors || []).length ? h`<h3 class="hwh">${t('hw.sensors')}</h3>${sensorList(hw, stale)}` : ''}
    ${notes.length ? h`<div class="hwnotes muted">${t('hw.notes')} ${notes.join(' · ')}</div>` : ''}${smartTrendSection(host)}</section>`;
}

// Compact temperature chips for a host card: hottest first (relative to each limit), at most `max`.
export function tempChips(host, max = 4) {
  const ts = hostTemps(host);
  if (!ts.length) return '';
  const shown = ts.slice(0, max);
  return h`<div class="hf hwtemps" title="${t('hw.temps')}">${shown.map((x) => h`<span>${x.kind === 'cpu' ? t('hw.cpu') : x.name} <b class="tv ${x.level}">${fmtTemp(x.temp)}</b></span>`)}${ts.length > max ? h`<span class="muted">+${String(ts.length - max)}</span>` : ''}</div>`;
}
