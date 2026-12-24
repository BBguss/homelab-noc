// Overview layout model (pure, no DOM): the versioned layout document, validation/migration
// against the widget registry, grid placement and the reorder/resize helpers used by edit mode.
//
// Document (version 1), stored by the hub at /api/ui/layout:
//   {version: 1, widgets: [{id: 'w1', type: 'status', w: 12, h?: 2, settings: {...}}]}
// w = column span on a 12-column grid; h = height step (1..4) for widgets that declare heights.
// A widget type the registry does not know is kept as is (rendered as "unavailable") so a layout
// saved by a newer UI survives a round trip through an older one.

export const LAYOUT_VERSION = 1;
export const COLS = 12;
export const MAX_WIDGETS = 48;
export const MAX_H = 4;
const ID_RE = /^[A-Za-z0-9_.-]{1,40}$/;
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const int = (v) => (typeof v === 'number' && Number.isFinite(v) ? Math.round(v) : null);
const clone = (v) => JSON.parse(JSON.stringify(v));

// Nearest allowed value (ties go to the larger one); `allowed` sorted ascending.
export function snap(v, allowed) {
  const n = int(v);
  if (n === null || !allowed.length) return allowed[allowed.length - 1];
  let best = allowed[0];
  for (const a of allowed) if (Math.abs(a - n) <= Math.abs(best - n)) best = a;
  return best;
}

// Settings for a known widget: every field of the schema, coerced; unknown keys dropped.
export function normSettings(def, s) {
  const src = isObj(s) ? s : {};
  const out = {};
  for (const f of def.settings || []) {
    const v = src[f.key];
    const d = typeof f.default === 'function' ? f.default() : f.default;
    switch (f.type) {
      case 'host':
        out[f.key] = typeof v === 'string' && v.length <= 64 ? v : (d ?? '');
        break;
      case 'hosts':
        out[f.key] = Array.isArray(v) ? [...new Set(v.filter((x) => typeof x === 'string' && x && x.length <= 64))].slice(0, 16) : [...(d || [])];
        break;
      case 'select': {
        const vals = f.options.map((o) => o.v);
        out[f.key] = vals.includes(v) ? v : d;
        break;
      }
      case 'number': {
        const n = int(typeof v === 'string' && v.trim() !== '' ? Number(v) : v);
        out[f.key] = n === null ? d : Math.max(f.min, Math.min(f.max, n));
        break;
      }
      case 'text':
        out[f.key] = typeof v === 'string' ? v.slice(0, f.max || 1000) : (d ?? '');
        break;
      case 'bool':
        out[f.key] = typeof v === 'boolean' ? v : !!d;
        break;
      default:
        break;
    }
  }
  return out;
}

// One widget record, or null when it cannot be kept (bad id/type).
export function normWidget(w, reg) {
  if (!isObj(w) || typeof w.id !== 'string' || !ID_RE.test(w.id) || typeof w.type !== 'string' || !ID_RE.test(w.type)) return null;
  const def = reg.get(w.type);
  if (!def) {
    const out = { id: w.id, type: w.type, w: Math.max(1, Math.min(COLS, int(w.w) ?? COLS)), settings: isObj(w.settings) ? clone(w.settings) : {} };
    const hh = int(w.h);
    if (hh !== null && hh >= 1 && hh <= MAX_H) out.h = hh;
    return out;
  }
  const out = { id: w.id, type: w.type, w: snap(w.w ?? def.size, def.sizes), settings: normSettings(def, w.settings) };
  if (def.heights) out.h = snap(w.h ?? def.height, def.heights);
  return out;
}

// Older shapes → the current document; null when the input is unusable or from a newer schema.
export function migrate(doc) {
  if (Array.isArray(doc)) return { version: LAYOUT_VERSION, widgets: doc };
  if (!isObj(doc)) return null;
  if (doc.version === undefined && Array.isArray(doc.widgets)) return { version: LAYOUT_VERSION, widgets: doc.widgets };
  if (doc.version === 1 && Array.isArray(doc.widgets)) return doc;
  return null;
}

// Validate a (possibly old or foreign) document against the registry. Bad widgets are dropped,
// duplicate ids renamed, sizes snapped, settings coerced. Null when the document is unusable.
export function validateLayout(doc, reg) {
  const m = migrate(doc);
  if (!m) return null;
  const widgets = [];
  const ids = new Set();
  for (const raw of m.widgets.slice(0, MAX_WIDGETS)) {
    const w = normWidget(raw, reg);
    if (!w) continue;
    if (ids.has(w.id)) w.id = newId(widgets);
    ids.add(w.id);
    widgets.push(w);
  }
  return { version: LAYOUT_VERSION, widgets };
}

export function newId(widgets) {
  const used = new Set(widgets.map((w) => w.id));
  let n = widgets.length + 1;
  while (used.has('w' + n)) n++;
  return 'w' + n;
}

// A new widget of `def` appended to `widgets` (settings: schema defaults + `settings`).
export function makeWidget(def, widgets, settings = {}) {
  const w = { id: newId(widgets), type: def.type, w: def.size, settings: normSettings(def, settings) };
  if (def.heights) w.h = def.height;
  return w;
}

// The default Overview (a fresh install): the classic story, top to bottom, full width.
export const DEFAULT_TYPES = ['status', 'today', 'alerts', 'checks', 'hosts', 'charts'];
export function defaultLayout(reg) {
  const widgets = [];
  for (const type of DEFAULT_TYPES) {
    const def = reg.get(type);
    if (def) widgets.push({ ...makeWidget(def, widgets), w: COLS });
  }
  return { version: LAYOUT_VERSION, widgets };
}

export const sameLayout = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ---- grid ----
// Column span of a 12-column width at a breakpoint: 12 columns (desktop/wide), 6 (tablet: a third
// or less becomes half, anything wider full), 1 (phone: every widget full width).
export function spanAt(w, cols) {
  if (cols >= COLS) return Math.max(1, Math.min(COLS, w));
  if (cols === 1) return 1;
  return w <= COLS / 3 ? Math.ceil(cols / 2) : cols;
}
export const tabletSpan = (w) => spanAt(w, 6);

// CSS grid auto-placement (sparse, row flow) of spans in order: [{row, col, span}].
export function place(spans, cols) {
  let row = 0, col = 0;
  return spans.map((s0) => {
    const s = Math.max(1, Math.min(cols, s0));
    if (col + s > cols) { row++; col = 0; }
    const p = { row, col, span: s };
    col += s;
    if (col >= cols) { row++; col = 0; }
    return p;
  });
}

// Move the item at `from` so it ends up at index `to` (in the resulting list).
export function moveTo(list, from, to) {
  if (from < 0 || from >= list.length) return list;
  const out = list.slice();
  const [it] = out.splice(from, 1);
  out.splice(Math.max(0, Math.min(out.length, to)), 0, it);
  return out;
}

// Keyboard move of widget `id`: left/right = one place earlier/later in the order; up/down = to
// the row above/below as laid out at `cols`, before/after the widget under its first column.
export function moveDir(widgets, id, dir, cols = COLS) {
  const i = widgets.findIndex((w) => w.id === id);
  if (i < 0) return widgets;
  if (dir === 'left') return i > 0 ? moveTo(widgets, i, i - 1) : widgets;
  if (dir === 'right') return i < widgets.length - 1 ? moveTo(widgets, i, i + 1) : widgets;
  if (cols === 1) return moveDir(widgets, id, dir === 'up' ? 'left' : 'right', cols);
  const pl = place(widgets.map((w) => spanAt(w.w, cols)), cols);
  const me = pl[i];
  const row = me.row + (dir === 'up' ? -1 : 1);
  const inRow = pl.map((p, j) => ({ ...p, j })).filter((p) => p.row === row && p.j !== i);
  if (!inRow.length) {
    // Down from the last row: become the last widget.
    return dir === 'down' && i < widgets.length - 1 ? moveTo(widgets, i, widgets.length - 1) : widgets;
  }
  const under = inRow.find((p) => me.col >= p.col && me.col < p.col + p.span)
    || inRow.reduce((a, b) => (Math.abs(b.col - me.col) < Math.abs(a.col - me.col) ? b : a));
  if (dir === 'up') return moveTo(widgets, i, under.j);
  // Down: after the widget below (indices shift by one once we are removed from before it).
  return moveTo(widgets, i, under.j);
}

// Reorder to match `ids` (DOM order after a drag); unknown ids ignored, missing ones appended.
export function reorder(widgets, ids) {
  const by = new Map(widgets.map((w) => [w.id, w]));
  const out = [];
  for (const id of ids) if (by.has(id)) { out.push(by.get(id)); by.delete(id); }
  return [...out, ...by.values()];
}

export function resize(widgets, id, { w, h }, reg) {
  return widgets.map((x) => {
    if (x.id !== id) return x;
    const def = reg.get(x.type);
    if (!def) return x;
    const out = { ...x };
    if (w !== undefined) out.w = snap(w, def.sizes);
    if (h !== undefined && def.heights) out.h = snap(h, def.heights);
    return out;
  });
}

export const removeWidget = (widgets, id) => widgets.filter((w) => w.id !== id);

// ---- discovering widgets ----
// Picker categories (i18n key 'wcat.<id>'), in display order; a type not listed is 'other'.
export const CATEGORIES = ['status', 'hosts', 'hardware', 'services', 'security', 'other'];
const CATEGORY_OF = {
  status: 'status', today: 'status', alerts: 'status', checks: 'status', reach: 'status',
  hosts: 'hosts', host: 'hosts', charts: 'hosts', chart: 'hosts',
  disks: 'hardware', hwdisks: 'hardware', temps: 'hardware',
  services: 'services', containers: 'services',
  security: 'security',
};
export const categoryOf = (type) => CATEGORY_OF[type] || 'other';

// Types "add all" skips: they need the user to write something first.
export const isManual = (type) => type === 'note';

// Widget types the user has not met yet. `registry`: all types; `onBoard`: types in the current
// layout; `seen`: persisted array of types already shown/dismissed, or null when the key never
// existed. First ever load: with no saved layout the user gets the default anyway, so the whole
// registry counts as seen (seed); with a saved layout everything not on the board is new once.
// Returns {fresh: types to announce (registry order), seed: array to persist or null}.
export function newWidgetTypes({ registry, onBoard, seen, hasSaved }) {
  const reg = [...registry];
  let known = seen;
  if (!Array.isArray(known)) {
    if (!hasSaved) return { fresh: [], seed: reg };
    known = [];
  }
  const was = new Set(known);
  const board = new Set(onBoard);
  return { fresh: reg.filter((x) => !was.has(x) && !board.has(x)), seed: null };
}

// Union of a seen list and more types (stable, no duplicates).
export const markSeen = (seen, types) => [...new Set([...(Array.isArray(seen) ? seen : []), ...types])];

// `layout` with one new widget per type appended (unknown types skipped). A definition's
// init(state, layout) supplies initial settings; `state` may be null.
export function addWidgets(layout, types, reg, state = null) {
  let widgets = layout.widgets.slice();
  for (const type of types) {
    const def = reg.get(type);
    if (!def || widgets.length >= MAX_WIDGETS) continue;
    const base = { ...layout, widgets };
    widgets = [...widgets, makeWidget(def, widgets, def.init && state ? def.init(state, base) : {})];
  }
  return { ...layout, widgets };
}

export const layoutTypes = (layout) => (layout ? layout.widgets.map((w) => w.type) : []);

export function setSettings(widgets, id, patch, reg) {
  return widgets.map((x) => {
    if (x.id !== id) return x;
    const def = reg.get(x.type);
    return def ? { ...x, settings: normSettings(def, { ...x.settings, ...patch }) } : x;
  });
}
