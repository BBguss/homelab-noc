// Shared chart range state (module-level truth; localStorage only persists it).
export const RANGES = [['5m', 300], ['15m', 900], ['1h', 3600]];
let cur = null;
export function readRange() {
  if (cur) return cur;
  try {
    const v = localStorage.getItem('noc.range');
    if (RANGES.some(([k]) => k === v)) cur = v;
  } catch { /* storage unavailable */ }
  return cur || '15m';
}
export function setRange(k) {
  if (!RANGES.some(([x]) => x === k)) return;
  cur = k;
  try { localStorage.setItem('noc.range', k); } catch { /* storage unavailable */ }
}
export const rangeS = (key) => (RANGES.find(([k]) => k === key) || RANGES[1])[1];
