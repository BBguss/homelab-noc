// Pure markup builders. Each returns a trusted Raw from h`` (nest freely; String() at the edge).
import { displayName, customColorVar } from '../lib/hostprefs.js';
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash, hhmm } from '../lib/fmt.js';
import { hosts } from '../lib/store.js';
import { RANGES, readRange } from '../lib/range.js';
import { alertText } from '../lib/alerttext.js';

const SEVS = new Set(['crit', 'warn', 'notice', 'info', 'ok', 'muted']);
const LEVELS = new Set(['good', 'warn', 'crit', 'info', 'muted']);
const COLOR = /^--(s[1-5]|muted|hu-\d+)$/;
const num = (v) => typeof v === 'number' && Number.isFinite(v);

export function sevPill(sev) {
  const s = SEVS.has(sev) ? sev : 'info';
  return h`<span class="sev ${s}">${t('sev.' + s)}</span>`;
}

// Quiet severity mark for list rows: a small dot + the word, coloured text, no filled pill.
export function sevMark(sev) {
  const s = SEVS.has(sev) ? sev : 'info';
  return h`<span class="sevm ${s}">${t('sev.' + s)}</span>`;
}

// A recovery (alert cleared, unit/nfs/docker back up): shown green whatever its severity.
export function isRecovery(e) {
  if (!e) return false;
  const st = String((e.fields && e.fields.state) || (e.params && e.params.state) || '');
  return e.code === 'alert.cleared' || /\.recovered$/.test(e.code || '') || st === 'pulih' || st === 'recovered';
}

// Severity pill for an event row: recoveries get the green "Recovered" pill.
export const evPill = (e) => sevPill(isRecovery(e) ? 'ok' : e.sev);

// level: '' | 'warn' | 'crit' (anything else → accent).
export function meter(label, pct, level) {
  const v = num(pct) ? Math.max(0, Math.min(100, pct)) : 0;
  const c = level === 'warn' || level === 'crit' ? '--' + level : '--accent';
  const txt = num(pct) ? Math.round(pct) + '%' : dash;
  return h`<div class="meter"><span class="l"><span>${label}</span><span class="num">${txt}</span></span><i style="--v:${String(v)}%;--c:var(${c})"></i></div>`;
}

export function cmdCopy(cmd) {
  return h`<div class="cmd"><code>${cmd}</code><button class="btn" type="button" data-copy>${t('cmd.copy')}</button></div>`;
}

// Agent platform badge (`state.platform` / `state.arch`), grey: it is a fact, not a status.
// Older agents send no platform: nothing is shown rather than a guess.
const OS_KEY = { linux: 'linux', darwin: 'macos', windows: 'windows' };
export function osBadge(s) {
  const p = s && s.platform;
  if (!p) return '';
  const name = OS_KEY[p] ? t('os.' + OS_KEY[p]) : p;
  const arch = s.arch ? String(s.arch) : '';
  return h`<span class="sev muted osb" title="${t('os.badge.title')}">${name}${arch ? h` <span class="osa">${arch}</span>` : ''}</span>`;
}

export function hostTag(name, colorVar) {
  const c = COLOR.test(colorVar || '') ? colorVar : '--muted';
  const shown = displayName(name);
  return h`<span class="htag" style="--hc:var(${c})"${shown !== name ? h` title="${name}"` : ''}><span class="sw"></span>${shown}</span>`;
}

/** "36x in 24 h" on an alert that keeps coming back; '' otherwise. x = alertText(...). */
export const recurChip = (x) => (x.recur ? h`<span class="sev muted recur" title="${t('al.recur.title')}">${x.recur}</span>` : '');

// One alert as an expandable row. hint = hintFor(alert) or null; opts.color = hostColor(...).
export function issueRow(alert, hint, opts = {}) {
  const a = alert || {};
  const x = alertText(a);
  const since = num(a.since) && a.since > 0 ? t('alerts.since', { time: hhmm(a.since) }) : '';
  const body = hint
    ? h`<b>${t('hint.why')}</b><span>${t(hint.why)}</span><b>${t('hint.fix')}</b><span>${t(hint.fix)}</span>${hint.cmd ? cmdCopy(hint.cmd) : ''}`
    : '';
  return h`<details class="issue" data-key="${a.id || ''}"${opts.open ? h` open` : ''}><summary>${sevPill(a.sev)}${hostTag(a.host, opts.color)}<span class="it">${x.title}</span>${recurChip(x)}<span class="ia muted num">${since}</span></summary><div class="why">${x.detail ? h`<span class="det">${x.detail}</span>` : ''}${body}</div></details>`;
}

const attrs = (o) => Object.entries(o || {})
  .filter(([k, v]) => /^[a-z][a-z0-9-]*$/.test(k) && !/^on/i.test(k) && k !== 'style'
    && v !== undefined && v !== null && v !== false)
  .map(([k, v]) => (v === true ? h` ${k}` : h` ${k}="${v}"`));

const cell = (v) => (v === null || v === undefined || v === '' ? dash : v);

// cols: [{key, label, cls}], rows: [obj]; rowAttrs(row) -> {attr: value}; cls = table class.
// cls 'cards': on phones each row becomes a card, with the column name before each value.
export function table(cols, rows, rowAttrs, cls) {
  const dl = (c) => (cls === 'cards' && c.label ? h` data-label="${c.label}"` : '');
  const th = cols.map((c) => (c.cls ? h`<th class="${c.cls}">${c.label}</th>` : h`<th>${c.label}</th>`));
  const tr = rows.map((r) => h`<tr${rowAttrs ? attrs(rowAttrs(r)) : ''}>${cols.map((c) => (c.cls
    ? h`<td class="${c.cls}"${dl(c)}>${cell(r[c.key])}</td>`
    : h`<td${dl(c)}>${cell(r[c.key])}</td>`))}</tr>`);
  return h`<div class="tbl-wrap"><table${cls ? h` class="${cls}"` : ''}><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table></div>`;
}

export function empty(key) {
  return h`<div class="empty">${t(key)}</div>`;
}

// Status dot for check tiles / host rows (good|warn|crit|info|muted; muted = no data).
export function stDot(level) {
  return h`<span class="st ${LEVELS.has(level) ? level : 'muted'}"></span>`;
}

// Host colours: each name prefers a slot from a hash of the name (so adding a host rarely
// recolours the others); collisions take the next free slot, in name order. 5 slots repeat
// only beyond 5 hosts.
export const HOST_SLOTS = 5;
const nameHash = (s) => { let x = 2166136261; for (const c of s) { x ^= c.codePointAt(0); x = Math.imul(x, 16777619) >>> 0; } return x; };
export function hostSlots(names) {
  const out = new Map();
  const used = new Set();
  for (const n of [...names].sort((a, b) => (nameHash(a) % HOST_SLOTS) - (nameHash(b) % HOST_SLOTS) || (a < b ? -1 : a > b ? 1 : 0))) {
    let k = nameHash(n) % HOST_SLOTS;
    if (used.size < HOST_SLOTS) while (used.has(k)) k = (k + 1) % HOST_SLOTS;
    used.add(k);
    out.set(n, k + 1);
  }
  return out;
}
let slotCache = { key: '', map: new Map() };
export function hostColor(state, name) {
  const custom = customColorVar(name);
  if (custom) return custom;
  const names = hosts(state).map((x) => x.name);
  const key = names.join('\n');
  if (slotCache.key !== key) slotCache = { key, map: hostSlots(names) };
  const k = slotCache.map.get(name);
  return k ? '--s' + k : '--muted';
}

// Level from thresholds (>= crit → crit, >= warn → warn).
export const lvl = (v, warn, crit) => (v >= crit ? 'crit' : v >= warn ? 'warn' : 'good');

// Range segmented control; clicks are handled by the page via button[data-range].
export function rangeSeg() {
  const range = readRange();
  return h`<span class="seg" role="group">${RANGES.map(([k]) => h`<button type="button" data-key="rng-${k}" data-range="${k}" class="${k === range ? 'on' : ''}">${t('range.' + k)}</button>`)}</span>`;
}
