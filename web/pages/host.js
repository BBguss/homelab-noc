// Host detail (mockup v6): meta line, 4 KPI cards, telemetry, disks + recent events, alerts, GPUs, interfaces.
import { h } from '../lib/dom.js';
import { t, eventMsg, dur, ago } from '../lib/i18n.js';
import { dash, pct, rate, hhmmss, bytes } from '../lib/fmt.js';
import { allAlertsFor, hostStatus, isOnline, THRESH } from '../lib/store.js';
import { liveness } from '../lib/liveness.js';
import { hostPill, maintText, offText, offMeter } from '../components/offline.js';
import { hostTag, hostColor, meter, empty, evPill, table, lvl, rangeSeg, osBadge, isRecovery } from '../components/ui.js';
import { alertRow, selCls, urg } from '../components/inspect.js';
import { isAcked } from '../lib/alerts.js';
import { createChart, CHART_DEFS, chartWanted, chartFigure } from '../components/chart.js';
import { readRange, setRange, rangeS } from '../lib/range.js';
import { configureSection, mountConfigure, getView } from '../components/configure.js';
import { hwOf, cpuTemp, hottestDisk, hostTemps, TEMP, fmtTemp } from '../lib/hw.js';
import { hardwareSection } from '../components/hw.js';
import { memSection } from '../components/mem.js';
import { maintBanner, maintButton } from '../components/maint.js';
import { nasSection } from '../components/nas.js';
import { pveSection } from '../components/pve.js';

const CHARTS = ['net', 'cpu', 'mem', 'load', 'gpu', 'gtemp', 'temp'];
const num = (v) => typeof v === 'number' && Number.isFinite(v);
const ratio = (a, b) => (num(a) && num(b) && b > 0 ? (100 * a) / b : null);
const gb = (v) => (num(v) ? bytes(v) : dash);
// GPU memory comes from nvidia-smi in MiB.
const mib = (v) => (num(v) ? v * 1048576 : v);
// A CPU or disk temperature now, or any in the history: show the temperature chart.
export const hasTemp = (host) => !!host && (cpuTemp(host) !== null || !!hottestDisk(host)
  || ['ctemp', 'dtemp'].some((k) => ((host.hist && host.hist[k]) || []).some((v) => v > 0)));

export const title = (state, params) => (params && params.name) || t('page.host');

function kpi(k, v, d, bar, level) {
  const l = level || '';
  return h`<div class="hk"><span class="k">${k}</span><span class="v ${l}">${v}</span><span class="d">${d}</span>${bar != null ? h`<i class="bar ${l}" style="--v:${String(Math.max(0, Math.min(100, bar)))}%"></i>` : ''}</div>`;
}
const chip = (k, v, level) => h`<span>${k} <b class="${level || ''}">${v}</b></span>`;

function gpuBlock(g, i) {
  const vp = ratio(g.memUsed, g.memTotal);
  const tl = lvl(g.temp, 80, 85);
  return h`<div class="gpu"><div class="gh"><b>GPU${String(num(g.index) ? g.index : i)}</b><span class="muted">${g.name}</span></div>
    <div class="gr"><span>${t('host.gpu.util')}</span><i class="bar" style="--v:${String(Math.max(0, Math.min(100, g.util || 0)))}%"></i><span class="num">${pct(g.util)}</span></div>
    <div class="gr"><span>${t('host.gpu.vram')}</span><i class="bar" style="--v:${String(vp || 0)}%"></i><span class="num">${gb(mib(g.memUsed))} / ${gb(mib(g.memTotal))}</span></div>
    <div class="gr"><span>${t('host.gpu.temp')}</span><i class="bar ${tl}" style="--v:${String(Math.max(0, Math.min(100, g.temp || 0)))}%"></i><span class="num">${num(g.temp) ? Math.round(g.temp) + ' °C' : dash} · ${num(g.power) ? Math.round(g.power) + ' W' : dash}</span></div></div>`;
}

// One meter per real mount from the inventory (root first), or just "/" from the metrics.
// stale = the host is offline: grey "—" meters with the last use under each, no levels.
export function mountMeters(host, diskP, { stale = false } = {}) {
  const ms = ((host.inv && host.inv.mounts) || []).filter((x) => x.total > 0 || x.net);
  if (stale) {
    if (!ms.length) return offMeter('/', diskP === null ? null : pct(diskP));
    return [...ms].sort((a, b) => (a.path === '/' ? -1 : b.path === '/' ? 1 : a.path < b.path ? -1 : 1))
      .map((x) => offMeter(x.path, x.total > 0 ? pct(ratio(x.used, x.total)) : null));
  }
  if (!ms.length) return meter('/', diskP, diskP === null ? '' : lvl(diskP, THRESH.disk.warn, THRESH.disk.crit));
  const sorted = [...ms].sort((a, b) => (a.path === '/' ? -1 : b.path === '/' ? 1 : a.path < b.path ? -1 : 1));
  return sorted.map((x) => {
    const p = ratio(x.used, x.total);
    const dev = String(x.dev || '').replace(/^\/dev\//, '');
    const label = x.path + (x.net ? ' (' + x.fs + ')' : dev ? ' (' + dev + ')' : '') + (x.total > 0 ? ' · ' + bytes(x.total - x.used) + ' ' + t('host.free') : ' · ' + t('host.no_answer'));
    return meter(label, p, p === null ? (x.net ? 'warn' : '') : lvl(p, THRESH.disk.warn, THRESH.disk.crit));
  });
}

// SMART per disk: "nvme0 OK 41 °C · 3% worn" chips.
export function smartLine(host) {
  const ds = (host.inv && host.inv.smart) || [];
  if (!ds.length) return '';
  return h`<div class="hf" style="margin-top:12px">${ds.map((d) => {
    const bad = !d.passed || d.realloc + d.pending + d.mediaErrors > 0;
    const parts = [d.passed ? 'SMART OK' : 'SMART FAIL'];
    if (d.temp > 0) parts.push(Math.round(d.temp) + ' °C');
    if (d.wear >= 0) parts.push(t('host.worn', { n: Math.round(d.wear) }));
    if (d.realloc + d.pending + d.mediaErrors > 0) parts.push(t('host.bad_sectors', { n: d.realloc + d.pending + d.mediaErrors }));
    return h`<span title="${d.model || ''}">${String(d.dev).replace(/^\/dev\//, '')} <b class="${bad ? 'crit' : ''}">${parts.join(' · ')}</b></span>`;
  })}</div>`;
}

const SEV_RANK = { crit: 0, warn: 1, notice: 2, info: 3 };

// Newest first by ts: a repeat-count update moves an event to the front of state.events.
const hostEvents = (state, name, n) => state.events.filter((e) => e.host === name).sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, n);
const eventTable = (evs) => table(
  [{ key: 'time', label: t('col.time'), cls: 't' }, { key: 'sev', label: t('col.severity') }, { key: 'msg', label: t('col.message'), cls: 'msg' }],
  evs.map((e) => ({ id: e.id, rowCls: 'selable' + (isRecovery(e) ? ' rec' : urg(e.sev)) + selCls('ev|' + e.id), time: hhmmss(e.ts), sev: evPill(e), msg: eventMsg(e) })),
  (r) => ({ class: r.rowCls, 'data-sel': 'ev|' + r.id, tabindex: '0' }));

export const LAST_EVENTS = 10;

// Offline host: everything it last reported, in grey, clearly labelled as the state before it
// stopped reporting (replaces the KPI cards and the recent-events card of a live host).
export function lastDataSection(state, host, lv) {
  const name = host.name;
  const m = host.metrics;
  const s = host.state;
  const evs = hostEvents(state, name, LAST_EVENTS);
  const evLink = h`<a class="more-link" href="#events?host=${encodeURIComponent(name)}">${t('off.data.events_all')}</a>`;
  const evBlock = h`<h3 class="hwh offdata-evh">${t('off.data.events', { n: evs.length })} ${evLink}</h3>${evs.length ? eventTable(evs) : empty('events.none')}`;
  if (!m && !host.inv && !s) {
    return h`<section class="card pad offdata" data-key="offdata"><h2 class="sec">${t('off.data.title')}</h2>${empty('off.data.none')}${evBlock}</section>`;
  }
  const memP = m ? ratio(m.memUsed, m.memTotal) : null;
  const diskP = m ? ratio(m.diskUsed, m.diskTotal) : null;
  const pm2 = (s && s.pm2) || [];
  const units = (host.inv && host.inv.units) || [];
  const failedN = units.length ? units.filter((u) => u.active === 'failed').length : ((s && s.failedUnits) || []).length;
  const ctrs = host.inv && Array.isArray(host.inv.containers) ? host.inv.containers : null;
  const svc = [
    t('off.data.units', { n: failedN }),
    pm2.length ? 'pm2 ' + pm2.filter((p) => p.status === 'online').length + '/' + pm2.length : '',
    ctrs ? t('off.data.ctrs', { n: ctrs.filter((c) => c.state === 'running').length, m: ctrs.length }) : '',
  ].filter(Boolean).join(' · ');
  const rows = [
    [t('col.last_seen'), lv.never ? t('off.never') : t('off.data.seen', { when: lv.when, ago: lv.ago })],
    [t('col.cpu'), m ? [pct(m.cpu), m.cores ? t('unit.cores', { n: m.cores }) : ''].filter(Boolean).join(' · ') : dash],
    [t('col.load'), m && num(m.load1) ? [m.load1, m.load5, m.load15].map((v) => (num(v) ? v.toFixed(2) : dash)).join(' / ') : dash],
    [t('col.mem'), m ? pct(memP) + ' · ' + gb(m.memUsed) + ' / ' + gb(m.memTotal) : dash],
    [t('host.disk_root'), m ? pct(diskP) + ' · ' + gb(m.diskTotal - m.diskUsed) + ' ' + t('host.free') : dash],
    [t('col.uptime'), m && num(m.uptime) ? dur(m.uptime * 1000) : dash],
    [t('off.data.services'), svc || dash],
  ];
  const temps = hostTemps(host);
  return h`<section class="card pad offdata" data-key="offdata"><h2 class="sec">${t('off.data.title')}</h2>
    <p class="offdata-sub muted">${lv.never ? '' : t('off.data.sub', { when: lv.when, ago: lv.ago })}</p>
    <div class="hwsum offkv">${rows.map(([k, v]) => h`<div class="hwkv"><span class="k">${k}</span><span class="v lastv">${v}</span></div>`)}</div>
    ${temps.length ? h`<h3 class="hwh">${t('off.data.temps')}</h3><div class="hf lasttemps">${temps.map((x) => h`<span>${x.kind === 'cpu' ? t('hw.cpu') : x.name}${x.model ? h` <span class="muted">${x.model}</span>` : ''} <b class="lastv">${fmtTemp(x.temp)}</b></span>`)}</div>` : ''}
    ${evBlock}</section>`;
}

export function render(state, params) {
  const name = params && params.name;
  const host = name !== undefined && Object.hasOwn(state.hosts, name) ? state.hosts[name] : null;
  if (!host) return h`${empty('host.unknown')}<a class="btn" href="#hosts" style="justify-self:start;text-decoration:none">${t('host.back')}</a>`;
  const m = host.metrics;
  const s = host.state;
  const st = hostStatus(state, name);
  const memP = m ? ratio(m.memUsed, m.memTotal) : null;
  const diskP = m ? ratio(m.diskUsed, m.diskTotal) : null;
  const swapP = m ? ratio(m.swapUsed, m.swapTotal) : null;
  const lp = m && m.cores > 0 ? m.load1 / m.cores : null;
  const gpus = m ? m.gpus || [] : [];
  const ifaces = m ? m.ifaces || [] : [];
  // Acked alerts stay listed (greyed, last) but do not count in the host status.
  const alerts = allAlertsFor(state, name);
  const ackd = (a) => (isAcked(a, state.now) ? 1 : 0);
  const events = hostEvents(state, name, 8);
  const failed = s ? s.failedUnits || [] : [];
  const pm2 = s ? s.pm2 || [] : [];
  const pm2Down = pm2.filter((p) => p.status !== 'online').length;
  const sessions = s ? (s.sessions || []).length : null;
  const lv = liveness(state, host);
  const off = lv.offline;
  const lastAgo = host.lastSeen ? ago(host.lastSeen, state.now) : dash;
  const meta = [s && s.os, s && s.kernel && t('host.kernel') + ' ' + s.kernel, !off && m && num(m.uptime) && t('host.up') + ' ' + dur(m.uptime * 1000), s && s.agentVer && t('host.agent') + ' ' + s.agentVer].filter(Boolean).join(' · ');
  const ct = cpuTemp(host);
  const hd = hottestDisk(host);
  const temp = !!m && ct !== null;
  const card = (k, v, d, level) => h`<div class="card kpi"><span class="k">${k}</span><span class="v ${level || ''}">${v}</span><span class="d">${d}</span></div>`;

  return h`<div class="hsub"><p class="sub">${meta || dash}</p><span class="hb">${osBadge(s)}${hostPill(lv, st, state.now)}${maintButton(state, name)}</span></div>
  ${maintBanner(state, name)}
  ${off ? h`<div class="card pad offbanner" data-key="offbanner"><b>${offText(lv)}</b>${lv.never ? '' : h`<span class="muted">${t('off.banner.sub')}</span>`}</div>` : ''}
  ${alerts.length ? h`<section class="card issues"><div class="ih"><h2 class="sec">${t('host.alerts')}</h2></div>
    <div class="arows">${[...alerts].sort((a, b) => ackd(a) - ackd(b) || (SEV_RANK[a.sev] ?? 9) - (SEV_RANK[b.sev] ?? 9)).map((a) => alertRow(state, a))}</div></section>` : ''}
  ${off ? lastDataSection(state, host, lv) : h`<div class="g4">
    ${card(t('col.cpu'), m ? pct(m.cpu) : dash, m ? t('host.cpu.sub', { n: m.cores, load: m.load1.toFixed(2) }) : '', m ? lvl(m.cpu, THRESH.cpu.warn, THRESH.cpu.crit) : '')}
    ${card(t('col.mem'), pct(memP), m ? gb(m.memUsed) + ' / ' + gb(m.memTotal) + (m.swapTotal > 0 ? ' · ' + t('host.swap') + ' ' + gb(m.swapUsed) : '') : '', memP === null ? '' : lvl(memP, THRESH.mem.warn, THRESH.mem.crit))}
    ${card(t('host.disk_root'), pct(diskP), m ? gb(m.diskTotal - m.diskUsed) + ' ' + t('host.free') + ' · ' + gb(m.diskTotal) : '', diskP === null ? '' : lvl(diskP, THRESH.disk.warn, THRESH.disk.crit))}
    ${temp ? card(t('host.cpu_temp'), Math.round(ct) + ' °C', hd ? h`${t('hw.hottest_disk', { d: hd.disk.name })} <b class="tv ${hd.level}">${fmtTemp(hd.temp)}</b>` : t('host.load_sub', { l5: m.load5.toFixed(2), l15: m.load15.toFixed(2) }), lvl(ct, TEMP.cpu.warn, TEMP.cpu.crit))
      : card(t('col.load'), m ? m.load1.toFixed(2) : dash, m ? t('host.load_sub', { l5: m.load5.toFixed(2), l15: m.load15.toFixed(2) }) : '', lp === null ? '' : lvl(lp, 0.5, 1))}
  </div>`}
  ${nasSection(host, state.now, { stale: off })}${pveSection(host, state.now, { stale: off })}
  ${off ? '' : memSection(host)}
  <section class="card pad" style="display:grid;gap:12px"><h2 class="sec" style="margin:0;display:flex;align-items:center;gap:10px;justify-content:space-between"><span>${t('host.metrics')}${off && !lv.never ? h` <span class="offchip">${t('off.chart', { when: lv.when })}</span>` : ''}</span>${rangeSeg()}</h2>
    <div class="charts">${CHARTS.map((id) => chartFigure(id, gpus.length > 0, hasTemp(host)))}</div></section>
  <div class="g2">
    <section class="card pad"><h2 class="sec">${t('host.disks')}</h2><div style="display:grid;gap:10px">
      ${mountMeters(host, diskP, { stale: off })}${m && m.swapTotal > 0 && !off ? meter(t('host.swap'), swapP, '') : ''}</div>
      ${hwOf(host) ? '' : smartLine(host)}
      <div class="hf" style="margin-top:12px">${chip(t('col.agent'), s && s.agentVer ? s.agentVer : dash)}${chip(t('col.last_seen'), lastAgo, off ? 'crit' : '')}${off ? '' : h`${chip(t('host.units'), String(failed.length), failed.length ? 'warn' : '')}${chip('pm2', pm2.length ? (pm2.length - pm2Down) + '/' + pm2.length : dash, pm2Down ? 'warn' : '')}${chip(t('host.ssh'), sessions === null ? dash : String(sessions))}`}${m && m.wifi && !off ? chip(t('host.wifi'), pct(m.wifi.quality) + ' · ' + Math.round(m.wifi.signal) + ' dBm') : ''}</div>
      ${failed.length && !off ? h`<div class="hf">${failed.map((u) => h`<span><b class="warn">${u}</b></span>`)}</div>` : ''}</section>
    ${off ? '' : h`<section class="card pad"><h2 class="sec">${t('host.events')} <a class="r" href="#events?host=${encodeURIComponent(name)}">${t('host.events_all')}</a></h2>
      ${events.length ? eventTable(events) : empty('events.none')}</section>`}
  </div>
  ${hardwareSection(host, { stale: off })}
  ${off ? '' : h`${gpus.length ? h`<section class="card pad"><h2 class="sec">${t('host.gpus')}</h2><div class="gpus">${gpus.map(gpuBlock)}</div></section>` : ''}
  ${ifaces.length ? h`<section class="card pad"><h2 class="sec">${t('network.interfaces')}</h2>${table(
    [{ key: 'name', label: t('col.iface') }, { key: 'kind', label: t('col.category') }, { key: 'up', label: t('col.state') }, { key: 'rx', label: 'RX', cls: 'n' }, { key: 'tx', label: 'TX', cls: 'n' }],
    ifaces.map((i) => ({ name: h`${i.name}${i.name === m.defIface ? h` <span class="chip">${t('host.default')}</span>` : ''}`, kind: i.kind, up: t(i.up ? 'status.online' : 'status.offline'), rx: rate(i.rx), tx: rate(i.tx) })))}</section>` : ''}`}
  ${configureSection(state, getView(), name)}`;
}

export function mount(root, state, params) {
  let cur = state;
  let p = params;
  const charts = {};
  const ensure = () => {
    const name = p && p.name;
    const host = name !== undefined && Object.hasOwn(cur.hosts, name) ? cur.hosts[name] : null;
    const hasGpu = !!(host && host.metrics && (host.metrics.gpus || []).length);
    const temps = hasTemp(host);
    for (const m of CHARTS) {
      const want = host && chartWanted(m, hasGpu, temps);
      const el = root.querySelector(`[data-keep="ch-${m}"]`);
      if (want && !charts[m] && el) charts[m] = createChart(el, { metric: CHART_DEFS[m].metric, rangeS: rangeS(readRange()), state: cur, host: name });
      else if (!want && charts[m]) { charts[m].destroy(); delete charts[m]; }
    }
  };
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('button[data-range]');
    if (!b || !root.contains(b)) return;
    setRange(b.getAttribute('data-range'));
    root.querySelectorAll('button[data-range]').forEach((x) => x.classList.toggle('on', x === b));
    for (const c of Object.values(charts)) c.update(cur, rangeS(readRange()));
  };
  root.addEventListener('click', onClick);
  ensure();
  const cfg = mountConfigure(root, { host: () => p && p.name });
  return {
    update(state2, params2) {
      cur = state2;
      if (params2) p = params2;
      ensure();
      for (const c of Object.values(charts)) c.update(cur, rangeS(readRange()));
    },
    destroy() {
      root.removeEventListener('click', onClick);
      for (const c of Object.values(charts)) c.destroy();
      cfg.destroy();
    },
  };
}
