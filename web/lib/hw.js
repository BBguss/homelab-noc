// Pure helpers over the hardware inventory (host.inv.hardware): temperature levels, disk rows,
// hottest sensors per host. No DOM. Limits mirror crates/noc-domain/src/hw.rs.
import { t } from './i18n.js';

export const TEMP = Object.freeze({
  disk: Object.freeze({ warn: 50, crit: 60 }),
  nvme: Object.freeze({ warn: 70, crit: 80 }),
  cpu: Object.freeze({ warn: 85, crit: 95 }),
  gpu: Object.freeze({ warn: 80, crit: 85 }),
});

const num = (v) => typeof v === 'number' && Number.isFinite(v);

export const hwOf = (host) => (host && host.inv && host.inv.hardware) || null;
export const isNvme = (d) => d && (d.kind === 'nvme' || d.bus === 'nvme');
export const diskLimits = (d) => (isNvme(d) ? TEMP.nvme : TEMP.disk);

// good / warn / crit for a temperature, '' when unknown.
export function tempLevel(t, lim) {
  if (!num(t) || t <= 0 || !lim) return '';
  return t >= lim.crit ? 'crit' : t >= lim.warn ? 'warn' : 'good';
}

export const fmtTemp = (t) => (num(t) && t > 0 ? Math.round(t) + ' °C' : '');

// Only the last 4 characters of a serial are ever shown.
export const serialTail = (s) => {
  const v = String(s || '').trim();
  return v ? '…' + v.slice(-4) : '';
};

// SMART health → {key (i18n), level}.
export function diskHealth(d) {
  if (d.standby && !d.health) return { key: 'hw.health.standby', level: 'muted' };
  if (d.health === 'failed' || (num(d.critWarning) && d.critWarning !== 0)) return { key: 'hw.health.failed', level: 'crit' };
  if (d.health === 'passed') {
    const bad = badSectors(d);
    if (bad > 0 || (num(d.wear) && d.wear >= 90)) return { key: 'hw.health.attention', level: 'warn' };
    return { key: 'hw.health.ok', level: 'good' };
  }
  return { key: 'hw.health.unknown', level: 'muted' };
}

export const badSectors = (d) => ['realloc', 'pending', 'uncorrect', 'mediaErrors'].reduce((n, k) => n + (num(d[k]) ? d[k] : 0), 0);

// Disk sort: bay order the kernel gives (sata1 < sata2 < sata10, nvme last within its kind).
const natural = (a, b) => String(a).localeCompare(String(b), undefined, { numeric: true });
export const sortDisks = (ds) => [...(ds || [])].sort((a, b) => natural(a.name, b.name));

// Media type label key: hw.kind.hdd / ssd / nvme / mmc / virtual / unknown.
export const kindKey = (d) => 'hw.kind.' + (['hdd', 'ssd', 'nvme', 'mmc', 'virtual'].includes(d.kind) ? d.kind : 'unknown');

// Power-on hours as "1.4 y" / "52 d" / "7 h".
export function ageText(hours) {
  if (!num(hours)) return '';
  if (hours >= 24 * 365) return t('hw.age.y', { n: (hours / (24 * 365)).toFixed(1) });
  if (hours >= 48) return t('hw.age.d', { n: Math.round(hours / 24) });
  return t('hw.age.h', { n: hours });
}

// CPU temperature: hardware inventory first, the 2 s metric otherwise.
export function cpuTemp(host) {
  const hw = hwOf(host);
  if (hw && hw.cpu && num(hw.cpu.temp) && hw.cpu.temp > 0) return hw.cpu.temp;
  const m = host && host.metrics;
  return m && num(m.cpuTemp) && m.cpuTemp > 0 ? m.cpuTemp : null;
}

// Hottest disk as {disk, temp, level}, or null.
export function hottestDisk(host) {
  const hw = hwOf(host);
  let best = null;
  for (const d of (hw && hw.disks) || []) {
    if (!num(d.temp) || d.temp <= 0) continue;
    // Compare by how close to its own limit a disk is, so a 65 °C NVMe does not beat a 55 °C HDD.
    const score = d.temp - diskLimits(d).warn;
    if (!best || score > best.score) best = { disk: d, temp: d.temp, level: tempLevel(d.temp, diskLimits(d)), score };
  }
  return best;
}

const RANK = { crit: 3, warn: 2, good: 1, '': 0, muted: 0 };
export const worst = (levels) => levels.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), '');

// Temperatures of one host, hottest relative to its limit first:
// [{label, kind: cpu|disk|gpu, temp, level, name}].
export function hostTemps(host) {
  const out = [];
  const c = cpuTemp(host);
  if (c !== null) out.push({ kind: 'cpu', name: 'cpu', temp: c, level: tempLevel(c, TEMP.cpu), lim: TEMP.cpu });
  const hw = hwOf(host);
  for (const d of sortDisks(hw && hw.disks)) {
    if (num(d.temp) && d.temp > 0) out.push({ kind: 'disk', name: d.name, model: d.model || '', temp: d.temp, level: tempLevel(d.temp, diskLimits(d)), lim: diskLimits(d) });
  }
  const gpus = (host && host.metrics && host.metrics.gpus) || [];
  gpus.forEach((g, i) => {
    if (num(g.temp) && g.temp > 0) out.push({ kind: 'gpu', name: 'GPU' + (num(g.index) ? g.index : i), model: g.name || '', temp: g.temp, level: tempLevel(g.temp, TEMP.gpu), lim: TEMP.gpu });
  });
  return out.sort((a, b) => (b.temp - b.lim.warn) - (a.temp - a.lim.warn));
}

// Sensors grouped by chip for the host page: [{chip, temps: [], fans: [], volts: []}].
export function sensorGroups(hw) {
  const m = new Map();
  for (const s of (hw && hw.sensors) || []) {
    const chip = s.chip || '?';
    const g = m.get(chip) || { chip, temps: [], fans: [], volts: [] };
    (s.kind === 'fan' ? g.fans : s.kind === 'volt' ? g.volts : g.temps).push(s);
    m.set(chip, g);
  }
  return [...m.values()];
}

// Level of one sensor: CPU / disk roles use their limits; others use the chip's own max/crit.
export function sensorLevel(s) {
  if (s.kind !== 'temp') return '';
  if (s.role === 'cpu') return tempLevel(s.value, TEMP.cpu);
  if (String(s.role).startsWith('disk:')) return tempLevel(s.value, String(s.chip) === 'nvme' ? TEMP.nvme : TEMP.disk);
  if (num(s.crit) && s.value >= s.crit) return 'crit';
  if (num(s.max) && s.value >= s.max) return 'warn';
  return 'good';
}

// Wear text: "3% used" / spare.
export function wearPct(d) {
  return num(d.wear) ? Math.round(d.wear) : null;
}
