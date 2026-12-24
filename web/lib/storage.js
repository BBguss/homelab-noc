// Pure helpers for the Storage page: capacity forecast labels and the RAID / pool view model.
// No DOM. Forecast shape comes from GET /api/capacity (crates/noc-domain/src/capacity.rs):
//   {kind:'unknown'|'stable'} | {kind:'shrinking', bytesPerDay} | {kind:'growing', bytesPerDay, daysToFull}
// Thresholds mirror the hub's alert rule (warn < 14 d, crit < 3 d).
import { diskHealth } from './hw.js';

export const WARN_DAYS = 14;
export const CRIT_DAYS = 3;

const num = (v) => typeof v === 'number' && Number.isFinite(v);

// Forecast -> {key (i18n), params, level (good|warn|crit|muted)}.
export function forecastView(fc) {
  const k = fc && fc.kind;
  if (k === 'stable') return { key: 'sto.fc.stable', params: {}, level: 'good' };
  if (k === 'shrinking') return { key: 'sto.fc.shrinking', params: { rate: fc.bytesPerDay }, level: 'good' };
  if (k === 'growing' && num(fc.daysToFull)) {
    const d = fc.daysToFull;
    const level = d < CRIT_DAYS ? 'crit' : d < WARN_DAYS ? 'warn' : 'good';
    if (d < 1) return { key: 'sto.fc.today', params: {}, level };
    if (d > 365) return { key: 'sto.fc.years', params: {}, level };
    return { key: 'sto.fc.days', params: { n: Math.round(d) }, level };
  }
  return { key: 'sto.fc.unknown', params: {}, level: 'muted' };
}

// Mount rows of one host (inventory mounts with a size), most used first.
export function volumes(host, capacity) {
  const ms = (host && host.inv && host.inv.mounts) || [];
  const cap = (capacity && capacity[host.name]) || {};
  return ms
    .filter((m) => num(m.total) && m.total > 0)
    .map((m) => {
      const c = cap[m.path] || {};
      return {
        path: m.path, dev: m.dev, fs: m.fs, net: !!m.net,
        total: m.total, used: m.used, free: Math.max(0, m.total - m.used),
        pct: (100 * m.used) / m.total,
        forecast: c.forecast || { kind: 'unknown' },
        series: c.series || [],
      };
    })
    .sort((a, b) => b.pct - a.pct);
}

// SVG polyline points (0..w, 0..h) of a series [[ts, used, total], ...] scaled to its total.
export function sparkPoints(series, w = 120, h = 28) {
  if (!Array.isArray(series) || series.length < 2) return '';
  const t0 = series[0][0];
  const span = series[series.length - 1][0] - t0 || 1;
  const total = Math.max(...series.map((s) => s[2])) || 1;
  return series
    .map((s) => `${((s[0] - t0) / span * w).toFixed(1)},${(h - (s[1] / total) * h).toFixed(1)}`)
    .join(' ');
}

const failedName = (d) => /\s\(F\)$/.test(d);

// One md array / ZFS pool -> display model.
//   redundancy: 'none' (raid0 / linear / mirror with one member), 'ok'
//   state: 'ok' | 'degraded' | 'rebuilding' | 'failed'
export function arrayView(arr, disks) {
  const level = arr.level || (arr.kind === 'zfs' ? 'zfs' : '');
  const byName = new Map((disks || []).map((d) => [d.name, d]));
  const members = (arr.disks || []).map((raw) => {
    const failed = failedName(raw);
    const name = raw.replace(/\s\(F\)$/, '');
    const d = byName.get(name);
    const hl = d ? diskHealth(d) : { key: 'hw.health.unknown', level: 'muted' };
    return { name, failed, health: hl, disk: d || null };
  });
  const st = String(arr.status || '');
  const slots = [...st].filter((c) => c === 'U' || c === '_').length;
  const up = [...st].filter((c) => c === 'U').length;
  const failed = members.filter((m) => m.failed).length;
  const missing = Math.max(0, slots - up);
  const count = Math.max(slots, members.length);
  let redundancy = 'ok';
  if (arr.kind === 'md') {
    if (['raid0', 'linear', ''].includes(level)) redundancy = 'none';
    else if (['raid1', 'mirror'].includes(level) && count < 2) redundancy = 'none';
  }
  let state = 'ok';
  const s = String(arr.state || '');
  if (arr.kind === 'zfs') {
    if (s && s !== 'ONLINE') state = s === 'DEGRADED' ? 'degraded' : 'failed';
  } else if (s === 'inactive' || (failed > 0 && up === 0 && slots > 0)) state = 'failed';
  else if (failed > 0 || missing > 0) state = 'degraded';
  const sync = arr.sync || '';
  if (sync && state === 'ok') state = 'rebuilding';
  const pct = num(arr.syncPct) ? arr.syncPct : null;
  return {
    name: arr.name, kind: arr.kind, level, size: arr.size || 0, status: st,
    redundancy, state, members, failed, missing,
    sync, syncPct: pct, syncEta: num(arr.syncEtaMin) ? arr.syncEtaMin : null,
    lastScrub: arr.lastScrub || '',
  };
}

// Arrays of one host, problems first, then by name.
export function arrays(host) {
  const hw = host && host.inv && host.inv.hardware;
  if (!hw) return [];
  const rank = { failed: 0, degraded: 1, rebuilding: 2, ok: 3 };
  return (hw.arrays || [])
    .map((a) => arrayView(a, hw.disks))
    .sort((a, b) => rank[a.state] - rank[b.state] || String(a.name).localeCompare(String(b.name), undefined, { numeric: true }));
}
