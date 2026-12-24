// uPlot wrapper: per-host colour, dashed TX/GPU1, gradient fill, last-point dot,
// current values above the plot, crosshair + tooltip. Uses the global `uPlot` (classic script).
import { displayName, version as prefsVersion } from '../lib/hostprefs.js';
import { align, last } from '../lib/chart-data.js';
import { lastValue } from '../lib/temphist.js';
import { h, esc } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { pct, rate, hhmm, hhmmss, dash } from '../lib/fmt.js';
import { hosts as sortedHosts } from '../lib/store.js';
import { liveness } from '../lib/liveness.js';
import { hostColor } from './ui.js';

const HEIGHT = 160;
const pctTick = (v) => v + '%';
export const METRICS = {
  cpu: { fmt: pct, tick: pctTick, range: [0, 100], axis: 44 },
  mem: { fmt: pct, tick: pctTick, range: [0, 100], axis: 44 },
  gpu: { fmt: pct, tick: pctTick, range: [0, 100], axis: 44 },
  net: { fmt: rate, tick: rate, range: null, axis: 70 },
  load: { fmt: (v) => (typeof v === 'number' ? v.toFixed(2) : dash), tick: (v) => v.toFixed(2), range: null, axis: 44 },
  gtemp: { fmt: (v) => (typeof v === 'number' ? Math.round(v) + ' °C' : dash), tick: (v) => v + ' °C', range: null, axis: 54 },
  temp: { fmt: (v) => (typeof v === 'number' ? Math.round(v) + ' °C' : dash), tick: (v) => v + ' °C', range: null, axis: 54 },
};

// Chart catalogue shared by the overview and host pages: metric, caption key, unit note key,
// and when to show it (gpu: only with a GPU; nogpu: only without one).
export const CHART_DEFS = {
  net: { metric: 'net' }, cpu: { metric: 'cpu' }, mem: { metric: 'mem' }, load: { metric: 'load' },
  gpu: { metric: 'gpu', gpu: true }, gtemp: { metric: 'gtemp', gpu: true }, memx: { metric: 'mem', nogpu: true },
  temp: { metric: 'temp', temp: true },
};
// hasTemp: the host reports a CPU or disk temperature (the 'temp' chart is hidden otherwise).
export const chartWanted = (id, hasGpu, hasTemp) => { const d = CHART_DEFS[id]; return d.temp ? !!hasTemp : d.gpu ? hasGpu : d.nogpu ? !hasGpu : true; };
export function chartFigure(id, hasGpu, hasTemp) {
  const m = CHART_DEFS[id].metric;
  return h`<figure class="ch"${chartWanted(id, hasGpu, hasTemp) ? '' : h` hidden`}><figcaption>${t('chart.title.' + m)}<span class="u">${t('chart.note.' + m)}</span></figcaption><div data-keep="ch-${id}"></div></figure>`;
}

const isReal = (v) => v !== null && v !== undefined;
const realIdx = (values) => { const r = []; for (let i = 0; i < values.length; i++) if (isReal(values[i])) r.push(i); return r; };

// Median x distance between consecutive real (non-null) points; null with < 2 real points.
export function medianStep(x, values) {
  const real = realIdx(values);
  if (real.length < 2) return null;
  const d = [];
  for (let k = 1; k < real.length; k++) d.push(x[real[k]] - x[real[k - 1]]);
  d.sort((a, b) => a - b);
  const m = d.length >> 1;
  return d.length % 2 ? d[m] : (d[m - 1] + d[m]) / 2;
}

// Index pairs [i0, i1] of consecutive real points whose x distance exceeds `factor` × the
// median interval. Shorter null runs (other hosts' timestamps on the shared axis) are
// spanned; these long ones break the line.
export function longGaps(x, values, factor = 3) {
  const real = realIdx(values);
  if (real.length < 3) return [];
  const med = medianStep(x, values);
  const out = [];
  for (let k = 1; k < real.length; k++) {
    if (x[real[k]] - x[real[k - 1]] > factor * med) out.push([real[k - 1], real[k]]);
  }
  return out;
}

// longGaps memoised per data column: uPlot rebuilds paths (and calls gapsFn) on every redraw,
// while columns are only replaced on setData. Keyed by the values array, checked against x.
const gapCache = new WeakMap();
export function cachedLongGaps(x, values) {
  const c = gapCache.get(values);
  if (c && c.x === x) return c.gaps;
  const gaps = longGaps(x, values);
  gapCache.set(values, { x, gaps });
  return gaps;
}

// Index of the real point closest to x[i] (earlier wins a tie), or -1 if none within maxDx.
export function nearest(x, values, i, maxDx) {
  if (isReal(values[i])) return i;
  let best = -1, bd = Infinity;
  for (let j = i - 1; j >= 0 && x[i] - x[j] <= maxDx; j--) if (isReal(values[j])) { best = j; bd = x[i] - x[j]; break; }
  for (let j = i + 1; j < values.length && x[j] - x[i] <= maxDx; j++) if (isReal(values[j])) { if (x[j] - x[i] < bd) best = j; break; }
  return best;
}

export function withAlpha(color, a) {
  const c = String(color).trim();
  let r, g, b;
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(c);
  if (hex) {
    let s = hex[1];
    if (s.length === 3) s = s.split('').map((ch) => ch + ch).join('');
    [r, g, b] = [0, 2, 4].map((i) => parseInt(s.slice(i, i + 2), 16));
  } else {
    const m = /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)/i.exec(c);
    if (!m) return c;
    [r, g, b] = [m[1], m[2], m[3]].map(Number);
  }
  return `rgba(${r},${g},${b},${a})`;
}

const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

function labelFor(s0) {
  const s = { ...s0, host: displayName(s0.host) };
  if (s.key === 'rx') return s.host + ' ' + t('chart.rx');
  if (s.key === 'tx') return s.host + ' ' + t('chart.tx');
  if (s.key.startsWith('gpu')) return s.host + ' ' + t('chart.gpu', { n: s.key.slice(3) });
  if (s.key.startsWith('gt')) return s.host + ' ' + t('chart.gpu', { n: s.key.slice(2) });
  if (s.key === 'ctemp') return s.host + ' ' + t('chart.ctemp');
  if (s.key === 'dtemp') return s.host + ' ' + t('chart.dtemp');
  return s.host;
}

function nowMsOf(hs) {
  let n = Date.now();
  for (const x of hs) { const ts = x.hist && x.hist.ts; if (ts && ts.length && ts[ts.length - 1] > n) n = ts[ts.length - 1]; }
  return n;
}

function tooltipPlugin(fmt) {
  let tip;
  const steps = new WeakMap(); // data column -> median step (columns are replaced on setData)
  return {
    hooks: {
      init: (u) => { tip = document.createElement('div'); tip.className = 'u-tip'; tip.hidden = true; u.over.appendChild(tip); },
      setCursor: (u) => {
        const i = u.cursor.idx;
        if (i === null || i === undefined || u.cursor.left < 0) { tip.hidden = true; return; }
        const rows = [], x = u.data[0];
        for (let s = 1; s < u.series.length; s++) {
          const ser = u.series[s], vals = u.data[s];
          if (!ser.show) continue;
          // Hosts sample on their own clocks: show each series' closest point to the cursor.
          let step = steps.get(vals);
          if (step === undefined) { step = medianStep(x, vals); steps.set(vals, step); }
          const j = step === null ? (isReal(vals[i]) ? i : -1) : nearest(x, vals, i, step);
          if (j < 0) continue;
          const v = vals[j];
          rows.push(h`<div><i class="${ser._dashed ? 'd' : ''}" style="border-color:${ser._color}"></i>${ser.label} <b>${fmt(v)}</b></div>`);
        }
        if (!rows.length) { tip.hidden = true; return; }
        tip.innerHTML = String(h`<div class="t">${hhmmss(u.data[0][i] * 1000)}</div>${rows}`);
        tip.hidden = false;
        const ox = u.over.clientWidth, w = tip.offsetWidth;
        const left = u.cursor.left + 12 + w > ox ? u.cursor.left - w - 12 : u.cursor.left + 12;
        tip.style.left = Math.max(0, left) + 'px';
        tip.style.top = Math.max(0, u.cursor.top - 10) + 'px';
      },
    },
  };
}

// Draw a dot on the last real point of each visible series.
function lastDot(u) {
  const ctx = u.ctx, dpr = globalThis.devicePixelRatio || 1, ring = cssVar('--surface');
  ctx.save();
  for (let s = 1; s < u.series.length; s++) {
    const ser = u.series[s], d = u.data[s];
    if (!ser.show) continue;
    let i = d.length - 1;
    while (i >= 0 && (d[i] === null || d[i] === undefined)) i--;
    if (i < 0) continue;
    const cx = u.valToPos(u.data[0][i], 'x', true), cy = u.valToPos(d[i], 'y', true);
    ctx.beginPath();
    ctx.arc(cx, cy, 3.2 * dpr, 0, 2 * Math.PI);
    ctx.fillStyle = ser._color;
    ctx.fill();
    ctx.lineWidth = 1.5 * dpr;
    ctx.strokeStyle = ring;
    ctx.stroke();
  }
  ctx.restore();
}

// Offline hosts on a chart: [{host, ts (ms last report), when}] for hosts that stopped reporting.
export function offlineMarks(state, hs) {
  const out = [];
  for (const x of hs) {
    const lv = liveness(state, x);
    if (lv.offline && lv.lastSeen) out.push({ host: x.name, ts: lv.lastSeen, when: lv.when });
  }
  return out;
}

// x window end (ms) of a chart: now, except for a single offline host whose last report fell out
// of the window: then the window ends a little after that report, so its last data stays visible
// next to the shaded "offline since" region instead of an empty plot.
export function windowEnd(nowMs, rangeS, marks, single) {
  if (!single || marks.length !== 1) return nowMs;
  const ts = marks[0].ts;
  return ts < nowMs - rangeS * 500 ? ts + rangeS * 200 : nowMs;
}

// Draw hook: grey shading from each offline host's last report to the right edge, a dashed crit
// line at the report and an "offline since" label, so a line that stops is never read as current.
function offlineDraw(getMarks, label, win = false) {
  return (u) => {
    const marks = getMarks();
    if (!marks.length) return;
    const ctx = u.ctx, dpr = globalThis.devicePixelRatio || 1;
    const { left, top, width, height } = u.bbox;
    const crit = cssVar('--crit') || '#b92c2c', muted = cssVar('--muted') || '#65645d';
    ctx.save();
    marks.forEach((o, i) => {
      const x = Math.round(u.valToPos(o.ts / 1000, 'x', true));
      if (x > left + width) return;
      const x0 = Math.max(left, x);
      ctx.fillStyle = withAlpha(muted, 0.13);
      ctx.fillRect(x0, top, left + width - x0, height);
      if (x >= left) {
        ctx.strokeStyle = crit;
        ctx.lineWidth = dpr;
        ctx.setLineDash([4 * dpr, 3 * dpr]);
        ctx.beginPath();
        ctx.moveTo(x, top);
        ctx.lineTo(x, top + height);
        ctx.stroke();
      }
      ctx.setLineDash([]);
      if (win) return; // a fixed period: the gap and the shading say it
      ctx.fillStyle = crit;
      ctx.textAlign = 'left'; // uPlot leaves the alignment of its axis labels behind
      ctx.textBaseline = 'alphabetic';
      ctx.font = Math.round(11 * dpr) + 'px ' + (cssVar('--mono') || 'monospace');
      const txt = label(o);
      const w = ctx.measureText(txt).width;
      const gap = 4 * dpr;
      // Right of the line; left of it when that side is too narrow; else as far right as it fits.
      const tx = x0 + gap + w <= left + width ? x0 + gap
        : x0 - gap - w >= left ? x0 - gap - w : Math.max(left, left + width - w - gap);
      ctx.fillText(txt, tx, top + (12 + 13 * i) * dpr);
    });
    ctx.restore();
  };
}

// Keep only the null gaps that correspond to a long real-time gap.
function gapsFn(u, sidx, idx0, idx1) {
  const x = u.data[0], out = [];
  for (const [a, b] of cachedLongGaps(x, u.data[sidx])) {
    if (b < idx0 || a > idx1) continue;
    out.push([Math.round(u.valToPos(x[a], 'x', true)), Math.round(u.valToPos(x[b], 'x', true))]);
  }
  return out;
}

// Draw hook: the time an alert was active (end 0 = still) shaded on a fixed-window chart.
function spanDraw(getWin) {
  return (u) => {
    const w = getWin();
    if (!w || !w.start) return;
    const ctx = u.ctx, dpr = globalThis.devicePixelRatio || 1;
    const { left, top, width, height } = u.bbox;
    const at = (ms) => Math.max(left, Math.min(left + width, Math.round(u.valToPos(ms / 1000, 'x', true))));
    const x0 = at(w.start), x1 = at(w.end || w.to), crit = cssVar('--crit') || '#d03b3b';
    ctx.save();
    ctx.fillStyle = withAlpha(crit, 0.1);
    ctx.fillRect(x0, top, Math.max(x1 - x0, 2 * dpr), height);
    ctx.strokeStyle = crit;
    ctx.lineWidth = dpr;
    ctx.setLineDash([4 * dpr, 3 * dpr]);
    for (const x of w.end ? [x0, x1] : [x0]) { ctx.beginPath(); ctx.moveTo(x, top); ctx.lineTo(x, top + height); ctx.stroke(); }
    ctx.restore();
  };
}

// win: {from, to, start, end} (ms) shows that fixed period instead of the last `rangeS` seconds,
// with start..end shaded; the numbers above the plot are left out (they would read as current).
export function createChart(el, { metric, rangeS, state, host, height = HEIGHT, win = null }) {
  const M = METRICS[metric] || METRICS.cpu;
  el.innerHTML = '<div class="cur"></div><div class="plot"></div>';
  const cur = el.querySelector('.cur'), plot = el.querySelector('.plot');
  let u = null, sig = '', range = rangeS, st = state, xr = [0, 1], data = null, series = [], marks = [];

  const compute = () => {
    const all = sortedHosts(st);
    const hs = host ? all.filter((x) => x.name === host) : all;
    marks = offlineMarks(st, hs);
    if (win) range = Math.max(60, (win.to - win.from) / 1000);
    const nowMs = win ? win.to : windowEnd(nowMsOf(hs), range, marks, !!host);
    const a = align(hs, metric, { rangeS: range, nowMs });
    xr = [nowMs / 1000 - range, nowMs / 1000];
    const offHosts = new Set(marks.map((o) => o.host));
    series = a.series.map((s) => ({ ...s, cvar: hostColor(st, s.host), label: labelFor(s), off: offHosts.has(s.host) }));
    data = [a.x, ...series.map((s) => s.values)];
    return all.map((x) => x.name).join(',') + '|' + prefsVersion() + '|' + series.map((s) => s.host + '/' + s.key).join(',');
  };

  const header = () => {
    // An offline host's last value is labelled as such, in grey: never shown as the current value.
    if (win) { cur.innerHTML = String(h`${series.map((s) => h`<span><i class="${s.dashed ? 'd' : ''}" style="border-color:var(${s.cvar})"></i>${s.label}</span>`)}`); return; }
    cur.innerHTML = String(h`${series.map((s) => h`<span${s.off ? h` class="off"` : ''}><i class="${s.dashed ? 'd' : ''}" style="border-color:var(${s.cvar})"></i>${s.label} ${s.off ? h`<b class="lastv">${last(s) === null ? t('off.pill') : t('off.last', { v: M.fmt(last(s)) })}</b>` : h`<b>${M.fmt(last(s))}</b>`}</span>`)}`)
      || esc(dash);
  };

  const build = () => {
    if (u) { u.destroy(); u = null; }
    plot.textContent = '';
    const fg3 = cssVar('--fg-3'), line = cssVar('--line'), mono = cssVar('--mono') || 'monospace';
    // Integer px only: uPlot scales fonts by devicePixelRatio with /(\d+)px/, which turns '10.5px' into
    // '10.10px' on a 2x screen (axis labels drawn at half size).
    const axis = { stroke: fg3, grid: { stroke: line, width: 1 }, ticks: { stroke: line, width: 1, size: 4 }, font: '11px ' + mono };
    const opts = {
      width: plot.clientWidth || 400,
      height,
      legend: { show: false },
      cursor: { x: true, y: true, drag: { x: false, y: false, setScale: false }, points: { size: 7, width: 2 } },
      scales: {
        x: { time: true, range: () => xr },
        y: { range: M.range ? () => M.range : (_u, _lo, hi) => [0, Math.max((hi || 0) * 1.1, 1)] },
      },
      axes: [
        { ...axis, space: 70, values: (_u, vals) => vals.map((v) => ((vals.length > 1 ? vals[1] - vals[0] : 60) < 60 ? hhmmss(v * 1000) : hhmm(v * 1000))) },
        { ...axis, size: M.axis, values: (_u, vals) => vals.map(M.tick) },
      ],
      series: [{}, ...series.map((s) => {
        const color = cssVar(s.cvar) || fg3;
        return {
          label: s.label,
          stroke: color,
          width: 1.7,
          dash: s.dashed ? [4, 3] : undefined,
          fill: s.dashed ? undefined : (uu) => {
            const g = uu.ctx.createLinearGradient(0, uu.bbox.top, 0, uu.bbox.top + uu.bbox.height);
            g.addColorStop(0, withAlpha(color, 0.18));
            g.addColorStop(1, withAlpha(color, 0));
            return g;
          },
          points: { show: false },
          spanGaps: false, // nulls are spanned by gapsFn unless the real-time gap is long
          gaps: gapsFn,
          _color: color,
          _dashed: !!s.dashed,
        };
      })],
      hooks: { draw: [...(win ? [spanDraw(() => win)] : [lastDot]), offlineDraw(() => marks, (o) => (host ? '' : displayName(o.host) + ' ') + t('off.chart', { when: o.when }), !!win)] },
      plugins: [tooltipPlugin(M.fmt)],
    };
    u = new globalThis.uPlot(opts, data, plot);
  };

  sig = compute();
  header();
  build();

  const ro = new ResizeObserver(() => {
    const w = plot.clientWidth;
    if (u && w > 0 && w !== u.width) u.setSize({ width: w, height });
  });
  ro.observe(plot);
  // Rebuild only when the resolved colours really changed (e.g. 'system' → the theme the OS
  // already uses changes nothing), and once per frame however many triggers fire.
  const colourSig = () => [cssVar('--fg-3'), cssVar('--line'), ...series.map((s) => cssVar(s.cvar))].join('|');
  let lastSig = colourSig(), raf = 0;
  const rebuild = () => {
    if (!u || raf) return;
    raf = requestAnimationFrame(() => { raf = 0; const n = colourSig(); if (u && n !== lastSig) { lastSig = n; build(); } });
  };
  const mo = new MutationObserver(rebuild);
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  const mq = globalThis.matchMedia ? matchMedia('(prefers-color-scheme: dark)') : null;
  if (mq) mq.addEventListener('change', rebuild);

  return {
    update(state2, rangeS2, win2) {
      if (!u) return;
      if (win2) win = win2;
      st = state2 || st;
      if (rangeS2) range = rangeS2;
      const next = compute();
      header();
      if (next !== sig) { sig = next; build(); } else u.setData(data);
    },
    destroy() {
      ro.disconnect();
      mo.disconnect();
      if (mq) mq.removeEventListener('change', rebuild);
      if (u) { u.destroy(); u = null; }
      el.textContent = '';
    },
  };
}

// ---- temperature history (Hardware page): free-form series with warn/crit limit lines ----
const HIST_COLORS = ['--s1', '--s2', '--s3', '--s4', '--s5', '--info', '--good', '--warn'];
export const histColor = (i) => HIST_COLORS[i % HIST_COLORS.length];

// data: buildData() of lib/temphist.js; lines: [{y, level}]; yr: [lo, hi].
// off: {ts, when} when the host is offline: the x axis runs on to now and the time since its last
// report is shaded and labelled.
export function createTempChart(el, { data, lines, yr, height = HEIGHT, off = null }) {
  const fmt = (v) => (typeof v === 'number' ? v.toFixed(1) + ' °C' : dash);
  el.innerHTML = '<div class="cur"></div><div class="plot"></div>';
  const cur = el.querySelector('.cur'), plot = el.querySelector('.plot');
  let u = null;
  const limitDraw = (uu) => {
    const ctx = uu.ctx, dpr = globalThis.devicePixelRatio || 1;
    ctx.save();
    ctx.lineWidth = dpr;
    ctx.setLineDash([5 * dpr, 4 * dpr]);
    for (const l of lines) {
      const y = Math.round(uu.valToPos(l.y, 'y', true));
      ctx.strokeStyle = cssVar(l.level === 'crit' ? '--crit' : '--warn-fill') || cssVar('--fg-3');
      ctx.beginPath();
      ctx.moveTo(uu.bbox.left, y);
      ctx.lineTo(uu.bbox.left + uu.bbox.width, y);
      ctx.stroke();
    }
    ctx.restore();
  };
  const build = () => {
    if (u) { u.destroy(); u = null; }
    plot.textContent = '';
    const fg3 = cssVar('--fg-3'), line = cssVar('--line'), mono = cssVar('--mono') || 'monospace';
    const axis = { stroke: fg3, grid: { stroke: line, width: 1 }, ticks: { stroke: line, width: 1, size: 4 }, font: '11px ' + mono };
    cur.innerHTML = String(h`${data.series.map((s, i) => h`<span><i style="border-color:var(${histColor(i)})"></i>${s.label} <b>${fmt(lastValue(s.values))}</b></span>`)}`) || esc(dash);
    u = new globalThis.uPlot({
      width: plot.clientWidth || 400,
      height,
      legend: { show: false },
      cursor: { x: true, y: true, drag: { x: false, y: false, setScale: false }, points: { size: 7, width: 2 } },
      scales: { x: off ? { time: true, range: (_u, lo, hi) => [lo, Math.max(hi, Date.now() / 1000)] } : { time: true }, y: { range: () => yr } },
      axes: [
        { ...axis, space: 70, values: (_u, vals) => vals.map((v) => hhmm(v * 1000)) },
        { ...axis, size: 54, values: (_u, vals) => vals.map((v) => v + ' °C') },
      ],
      series: [{}, ...data.series.map((s, i) => {
        const color = cssVar(histColor(i)) || fg3;
        return { label: s.label, stroke: color, width: 1.6, points: { show: false }, spanGaps: false, gaps: gapsFn, _color: color };
      })],
      hooks: { draw: [limitDraw, lastDot, offlineDraw(() => (off ? [off] : []), (o) => t('off.chart', { when: o.when }))] },
      plugins: [tooltipPlugin(fmt)],
    }, [data.x, ...data.series.map((s) => s.values)], plot);
  };
  build();
  const ro = new ResizeObserver(() => { const w = plot.clientWidth; if (u && w > 0 && w !== u.width) u.setSize({ width: w, height }); });
  ro.observe(plot);
  let lastSig = [cssVar('--fg-3'), cssVar('--line')].join('|'), raf = 0;
  const rebuild = () => {
    if (!u || raf) return;
    raf = requestAnimationFrame(() => { raf = 0; const n = [cssVar('--fg-3'), cssVar('--line')].join('|'); if (u && n !== lastSig) { lastSig = n; build(); } });
  };
  const mo = new MutationObserver(rebuild);
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return {
    destroy() {
      ro.disconnect();
      mo.disconnect();
      if (u) { u.destroy(); u = null; }
      el.textContent = '';
    },
  };
}
