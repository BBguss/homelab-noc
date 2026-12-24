// Pure helpers for the temperature history chart on the Hardware page: turn the
// /api/history/temps response into aligned uPlot columns and pick the warn/crit limits per sensor.
import { t } from './i18n.js';
import { TEMP } from './hw.js';

export const HIST_RANGES = Object.freeze(['24h', '7d']);
export const histRange = (r) => (HIST_RANGES.includes(r) ? r : '24h');
export const histUrl = (host, range) => '/api/history/temps?host=' + encodeURIComponent(host) + '&range=' + histRange(range);

const num = (v) => typeof v === 'number' && Number.isFinite(v);

// Limits for a series, same split as the alert rules (hw.rs): NVMe, other disks, CPU, GPU.
export function limitsFor(s) {
  if (s.kind === 'cpu') return TEMP.cpu;
  if (s.kind === 'gpu') return TEMP.gpu;
  return /^nvme/i.test(String(s.name)) ? TEMP.nvme : TEMP.disk;
}

export function seriesLabel(s) {
  if (s.kind === 'cpu') return t('hw.cpu');
  if (s.kind === 'gpu') return 'GPU' + String(s.id).replace(/^gpu/, '');
  return String(s.name);
}

// Order: cpu, gpu, then disks in natural name order.
const KIND_RANK = { cpu: 0, gpu: 1, disk: 2 };
const natural = (a, b) => String(a).localeCompare(String(b), undefined, { numeric: true });

// -> {x: seconds[], series: [{id, kind, name, label, lim, values: (number|null)[]}]} on one shared x axis.
export function buildData(resp) {
  const raw = ((resp && resp.series) || []).filter((s) => s && Array.isArray(s.t) && Array.isArray(s.v) && s.t.length && s.t.length === s.v.length);
  const xs = [...new Set(raw.flatMap((s) => s.t))].filter(num).sort((a, b) => a - b);
  const idx = new Map(xs.map((v, i) => [v, i]));
  const series = raw
    .map((s) => {
      const values = new Array(xs.length).fill(null);
      s.t.forEach((tv, i) => { if (idx.has(tv) && num(s.v[i])) values[idx.get(tv)] = s.v[i]; });
      return { id: s.id, kind: s.kind, name: s.name, label: seriesLabel(s), lim: limitsFor(s), values };
    })
    .sort((a, b) => ((KIND_RANK[a.kind] ?? 3) - (KIND_RANK[b.kind] ?? 3)) || natural(a.name, b.name));
  return { x: xs, series };
}

// Distinct warn / crit values of the shown series, as [{y, level}].
export function limitLines(series) {
  const seen = new Set();
  const out = [];
  for (const s of series) {
    for (const [level, y] of [['warn', s.lim.warn], ['crit', s.lim.crit]]) {
      const k = level + y;
      if (!seen.has(k)) { seen.add(k); out.push({ y, level }); }
    }
  }
  return out;
}

// y axis [lo, hi]: the data with a margin, and at least up to the lowest warning limit.
export function yRange(series) {
  let lo = Infinity; let hi = -Infinity;
  for (const s of series) for (const v of s.values) if (num(v)) { if (v < lo) lo = v; if (v > hi) hi = v; }
  if (!Number.isFinite(lo)) return [0, 100];
  const warns = series.map((s) => s.lim.warn + 3);
  return [Math.max(0, Math.floor(lo - 5)), Math.ceil(Math.max(hi + 3, Math.min(...warns)))];
}

// Limit lines that fall inside the y range (a 95 °C CPU limit is not drawn on a 40 °C disk chart).
export function visibleLines(series) {
  const [lo, hi] = yRange(series);
  return limitLines(series).filter((l) => l.y >= lo && l.y <= hi);
}

// Latest real value of a column, or null.
export function lastValue(values) {
  for (let i = values.length - 1; i >= 0; i--) if (num(values[i])) return values[i];
  return null;
}
