// Pure formatters. Every function returns `dash` for null/undefined/NaN.
export const dash = '—';
const bad = (v) => v === null || v === undefined || typeof v !== 'number' || !Number.isFinite(v);
const p2 = (n) => String(n).padStart(2, '0');

export function bytes(n) {
  if (bad(n)) return dash;
  const u = ['B', 'kB', 'MB', 'GB', 'TB'];
  let v = n, i = 0;
  while (Math.abs(v) >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  if (i === 0) return Math.round(v) + ' B';
  // Rounding may carry into the next unit (999.6 kB -> 1.0 MB); decide after rounding.
  if (Math.abs(Number(v.toFixed(0))) >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return (Math.abs(Number(v.toFixed(1))) < 10 ? v.toFixed(1) : v.toFixed(0)) + ' ' + u[i];
}
export function rate(n) {
  if (bad(n)) return dash;
  return bytes(n) + '/s';
}
export function pct(v) {
  if (bad(v)) return dash;
  return v.toFixed(0) + '%';
}
// Duration unit labels; pages pass the localised set (i18n.js units(), via its dur/ago wrappers).
export const UNITS = Object.freeze({ d: 'd', h: 'h', m: 'm', s: 's' });
export function dur(ms, u = UNITS) {
  if (bad(ms)) return dash;
  const s = Math.floor(Math.max(0, ms) / 1000);
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d > 0) return d + ' ' + u.d;
  if (h > 0) return h + ' ' + u.h + ' ' + m + ' ' + u.m;
  if (m > 0) return m + ' ' + u.m;
  return s + ' ' + u.s;
}
export function ago(tsMs, nowMs, u = UNITS) {
  if (bad(tsMs) || bad(nowMs)) return dash;
  const s = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
  if (s < 60) return s + ' ' + u.s;
  if (s < 3600) return Math.floor(s / 60) + ' ' + u.m;
  if (s < 86400) return Math.floor(s / 3600) + ' ' + u.h;
  return Math.floor(s / 86400) + ' ' + u.d;
}
export function hhmm(tsMs) {
  if (bad(tsMs)) return dash;
  const d = new Date(tsMs);
  return p2(d.getHours()) + ':' + p2(d.getMinutes());
}
export function hhmmss(tsMs) {
  if (bad(tsMs)) return dash;
  const d = new Date(tsMs);
  return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
}
export function day(tsMs) {
  if (bad(tsMs)) return dash;
  const d = new Date(tsMs);
  return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate());
}

// One clock for "today": the hub clock (state.now), the browser's only before the first snapshot.
export const todayOf = (state) => day(state && state.now ? state.now : Date.now());
