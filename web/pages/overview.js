// Overview: a grid of widgets (web/widgets/*) laid out by the user. The layout is stored on the
// hub (GET/PUT /api/ui/layout) and cached per browser in localStorage; a fresh install shows the
// classic story (status → alerts → checks → hosts → telemetry).
//
// Edit mode ("Customize"): add (picker), remove, reorder by dragging the grip (pointer events,
// works with touch) or with the arrow buttons / arrow keys on the grip, resize (width and, for
// some widgets, height), per-widget settings, reset to default, save / cancel. The draft lives in
// this module, so live re-renders (SSE) never lose it; while a drag is in progress, or a settings
// <select> has focus, live data does not re-render the page (render() returns the last markup).
import { h, raw } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hosts } from '../lib/store.js';
import { readRange, setRange, rangeS } from '../lib/range.js';
import { createChart } from '../components/chart.js';
import { icon } from '../components/icons.js';
import { WIDGETS, WIDGET_LIST } from '../widgets/index.js';
import {
  validateLayout, defaultLayout, makeWidget, moveDir, reorder, resize, removeWidget, setSettings,
  sameLayout, tabletSpan, COLS, CATEGORIES, categoryOf, isManual, newWidgetTypes, markSeen, layoutTypes,
} from '../lib/layout.js';
import { L, readCache, readSeen, writeSeen, loadLayout, putLayout, addWidgetsSaved } from '../lib/layoutstore.js';

const GROUP_MIN = 8; // the picker groups by category once the registry has more widgets than this
const NAMES_SHOWN = 4; // widget names listed in the "new widgets" notice
const ICON_EDIT = icon('layout', 14);
const MOVES = [['left', 'arrow-left'], ['up', 'arrow-up'], ['down', 'arrow-down'], ['right', 'arrow-right']];
const SIZE_LABEL = { 3: '¼', 4: '⅓', 6: '½', 8: '⅔', 9: '¾', 12: '1' };
const HEIGHT_LABEL = { 1: 'S', 2: 'M', 3: 'L', 4: 'XL' };
const ARROWS = { ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down' };

const ui = {
  get saved() { return L.saved; },  // validated layout from the hub (or the local cache); null = default
  set saved(v) { L.saved = v; },    // (lib/layoutstore.js owns it: pin buttons on other pages share it)
  pending: false,   // first load without a cached layout: show nothing until the hub answers
  editing: false,
  draft: null,
  open: '',         // widget id whose settings panel is open
  picker: false,
  hl: new Set(),    // widget types highlighted as new while the picker is open
  notice: { busy: false, err: '', hidden: false },
  status: '',       // '' | 'saving' | error text
  rev: 0,           // bumped by every edit action (render cache key)
  drag: null,
  last: { rev: -1, html: '' },
  after: null,      // {scroll: id, focus: selector} applied after the next patch
};
ui.saved = readCache(WIDGETS);
// In the browser, without a cached layout, wait for the hub's answer instead of flashing the default.
ui.pending = !ui.saved && typeof document !== 'undefined';

const current = () => (ui.editing ? ui.draft : ui.saved || defaultLayout(WIDGETS));
const allTypes = () => WIDGET_LIST.map((d) => d.type);
const invalidate = () => { if (typeof document !== 'undefined') document.dispatchEvent(new Event('noc:invalidate')); };
const edited = () => { ui.rev++; invalidate(); };
const dirty = () => ui.editing && !sameLayout(ui.draft, ui.saved || defaultLayout(WIDGETS));
const wtitle = (w) => { const d = WIDGETS.get(w.type); return d ? t(d.title) : t('widget.unavailable'); };

// Grid columns at the current viewport (mirrors the CSS breakpoints of .wgrid).
function gridCols() {
  if (typeof matchMedia !== 'function') return COLS;
  if (matchMedia('(max-width: 600px)').matches) return 1;
  if (matchMedia('(max-width: 1000px)').matches) return 6;
  return COLS;
}

// Live data must not tear down a native <select> popup in the settings panel.
function holdForSelect() {
  if (!ui.editing || typeof document === 'undefined') return false;
  const a = document.activeElement;
  return !!(a && a.tagName === 'SELECT' && a.closest('.wg-set'));
}

// ---- markup ----
function hostOptions(state, f, value) {
  const names = hosts(state).map((x) => x.name);
  const opts = [];
  if (f.allowAll) opts.push(h`<option value=""${value ? '' : h` selected`}>${t('wopt.all_hosts')}</option>`);
  else if (!value) opts.push(h`<option value="" selected>${t('wopt.choose_host')}</option>`);
  for (const n of names) opts.push(h`<option value="${n}"${n === value ? h` selected` : ''}>${n}</option>`);
  if (value && !names.includes(value)) opts.push(h`<option value="${value}" selected>${t('wopt.host_missing', { host: value })}</option>`);
  return opts;
}

function field(state, w, f) {
  const v = w.settings[f.key];
  const key = `ws-${w.id}-${f.key}`;
  const attrs = h`data-wid="${w.id}" data-wset="${f.key}" data-key="${key}" id="${key}"`;
  const label = h`<label for="${key}">${t(f.label)}</label>`;
  switch (f.type) {
    case 'host':
      return h`<div class="field">${label}<select ${attrs}>${hostOptions(state, f, v)}</select></div>`;
    case 'select':
      return h`<div class="field">${label}<select ${attrs}>${f.options.map((o) => h`<option value="${o.v}"${o.v === v ? h` selected` : ''}>${t(o.label)}</option>`)}</select></div>`;
    case 'number':
      return h`<div class="field">${label}<input type="number" ${attrs} min="${String(f.min)}" max="${String(f.max)}" step="1" value="${String(v)}"></div>`;
    case 'text':
      return f.multiline
        ? h`<div class="field wide">${label}<textarea ${attrs} rows="4" maxlength="${String(f.max || 1000)}">${v}</textarea></div>`
        : h`<div class="field">${label}<input type="text" ${attrs} maxlength="${String(f.max || 1000)}" value="${v}"></div>`;
    case 'bool':
      return h`<div class="field"><label class="nf-check"><input type="checkbox" ${attrs}${v ? h` checked` : ''}>${t(f.label)}</label></div>`;
    case 'hosts': {
      const names = hosts(state).map((x) => x.name);
      for (const n of v) if (!names.includes(n)) names.push(n);
      return h`<fieldset class="field wide"><legend>${t(f.label)}</legend><div class="wset-hosts">${names.map((n) => h`<label class="nf-check"><input type="checkbox" data-wid="${w.id}" data-wset="${f.key}" data-key="${key}-${n}" value="${n}"${v.includes(n) ? h` checked` : ''}>${n}</label>`)}</div><span class="muted wset-hint">${t('wset.hosts.hint')}</span></fieldset>`;
    }
    default:
      return '';
  }
}

function toolbar(w, def) {
  const name = wtitle(w);
  const b = (act, label, extra, text) => h`<button type="button" class="wt-b" data-wact="${act}" data-wid="${w.id}" data-key="wt-${w.id}-${act}${extra.k || ''}" aria-label="${label}" title="${label}"${extra.attrs || ''}>${text}</button>`;
  return h`<div class="wg-tools" role="toolbar" aria-label="${t('layout.tools', { name })}">
    <button type="button" class="wt-b wg-grip" data-wact="drag" data-wid="${w.id}" data-key="wt-${w.id}-drag" aria-label="${t('layout.drag', { name })}" title="${t('layout.drag.hint')}">${icon('grip')}</button>
    <span class="wg-name">${name}</span>
    <span class="wt-grp wt-moves">${MOVES.map(([d, a]) => b('move', t('layout.move.' + d, { name }), { k: '-' + d, attrs: h` data-dir="${d}"` }, icon(a, 14)))}</span>
    ${def && def.sizes.length > 1 ? h`<span class="seg sm wt-grp" role="group" aria-label="${t('layout.width')}">${def.sizes.map((s) => h`<button type="button" data-wact="size" data-wid="${w.id}" data-w="${String(s)}" data-key="wt-${w.id}-w${String(s)}" class="${s === w.w ? 'on' : ''}" aria-pressed="${s === w.w ? 'true' : 'false'}" title="${t('layout.width.n', { n: s })}">${SIZE_LABEL[s] || s + '/12'}</button>`)}</span>` : ''}
    ${def && def.heights ? h`<span class="seg sm wt-grp" role="group" aria-label="${t('layout.height')}">${def.heights.map((s) => h`<button type="button" data-wact="height" data-wid="${w.id}" data-h="${String(s)}" data-key="wt-${w.id}-h${String(s)}" class="${s === w.h ? 'on' : ''}" aria-pressed="${s === w.h ? 'true' : 'false'}">${HEIGHT_LABEL[s]}</button>`)}</span>` : ''}
    ${def && (def.settings || []).length ? b('settings', t('layout.settings', { name }), { attrs: h` aria-expanded="${ui.open === w.id ? 'true' : 'false'}"` }, icon('settings', 14)) : ''}
    ${b('remove', t('layout.remove', { name }), {}, icon('x', 14))}
  </div>`;
}

function unavailable(w) {
  return h`<section class="card pad wg-na"><h2 class="sec">${t('widget.unavailable')}</h2><div class="muted">${t('widget.unavailable.sub', { type: w.type })}</div></section>`;
}

function body(state, w, def) {
  if (!def) return unavailable(w);
  try {
    return def.render(state, w.settings, { id: w.id, w: w.w, h: w.h, editing: ui.editing });
  } catch (e) {
    console.error(e);
    return unavailable(w);
  }
}

function widgetBox(state, w) {
  const def = WIDGETS.get(w.type);
  const style = `--w:${w.w};--wt:${tabletSpan(w.w)}`;
  return h`<div class="wg${ui.editing ? ' edit' : ''}${def ? '' : ' na'}" data-wid="${w.id}" data-type="${w.type}" style="${style}">
    ${ui.editing ? toolbar(w, def) : ''}
    ${ui.editing && def && ui.open === w.id ? h`<div class="wg-set" data-key="wset-${w.id}">${(def.settings || []).map((f) => field(state, w, f))}<div class="row-btns"><button type="button" class="btn sm" data-wact="settings" data-wid="${w.id}" data-key="wset-${w.id}-done">${t('layout.done')}</button></div></div>` : ''}
    <div class="wg-body"${ui.editing ? h` inert` : ''}>${body(state, w, def)}</div></div>`;
}

// How often each type is on the board being edited.
function boardCounts() {
  const n = new Map();
  for (const x of layoutTypes(ui.draft)) n.set(x, (n.get(x) || 0) + 1);
  return n;
}

function pick(d, counts) {
  const n = counts.get(d.type) || 0;
  const multi = (d.settings || []).length > 0; // configurable widgets make sense more than once
  const full = n > 0 && !multi;
  const isNew = ui.hl.has(d.type);
  return h`<button type="button" class="wpick${isNew ? ' new' : ''}${full ? ' have' : ''}" data-wact="add" data-type="${d.type}" data-key="wpick-${d.type}"${full ? h` disabled` : ''}>
    <b>${t(d.title)}${isNew ? h`<i class="wbadge new">${t('layout.new')}</i>` : ''}${n ? h`<i class="wbadge">${t(multi ? 'layout.count' : 'layout.have', { n })}</i>` : ''}</b>
    <span>${t(d.desc)}</span></button>`;
}

function picker() {
  const counts = boardCounts();
  const groups = WIDGET_LIST.length > GROUP_MIN
    ? CATEGORIES.map((c) => ({ c, list: WIDGET_LIST.filter((d) => categoryOf(d.type) === c) })).filter((g) => g.list.length)
    : [{ c: '', list: WIDGET_LIST }];
  return h`<section class="card pad ov-picker" data-key="ov-picker" aria-label="${t('layout.add')}"><h2 class="sec">${t('layout.add.title')}<button type="button" class="btn sm" data-wact="picker" data-key="ov-picker-close">${t('layout.close')}</button></h2>
    ${groups.map((g) => h`${g.c ? h`<h3 class="wcat">${t('wcat.' + g.c)}</h3>` : ''}<div class="wpicks">${g.list.map((d) => pick(d, counts))}</div>`)}</section>`;
}

// ---- "new widgets" notice ----
// Types in the registry the user has neither on the board nor been told about (see newWidgetTypes).
function freshTypes(layout) {
  const r = newWidgetTypes({ registry: allTypes(), onBoard: layoutTypes(layout), seen: readSeen(), hasSaved: !!ui.saved });
  if (r.seed) writeSeen(r.seed);
  return r.fresh;
}
const seeAll = (types) => writeSeen(markSeen(readSeen(), types));

function notice(layout) {
  if (ui.notice.hidden) return '';
  const fresh = freshTypes(layout);
  if (!fresh.length) return '';
  const names = fresh.map((x) => t(WIDGETS.get(x).title));
  const shown = names.slice(0, NAMES_SHOWN).join(', ') + (names.length > NAMES_SHOWN ? ', ' + t('layout.new.more', { n: names.length - NAMES_SHOWN }) : '');
  const busy = ui.notice.busy;
  const dis = busy ? h` disabled` : '';
  return h`<div class="ov-new" data-key="ov-new" role="region" aria-label="${t('layout.new.aria')}">
    <span class="ov-new-t">${t('layout.new.n', { n: fresh.length })}<span class="muted" title="${names.join(', ')}">: ${shown}</span></span>
    <span class="ov-new-b"><button type="button" class="linkbtn" data-wact="new-all" data-key="ov-new-all"${dis}>${t(busy ? 'layout.saving' : 'layout.new.all')}</button><span class="muted">${t('layout.new.or')}</span><button type="button" class="linkbtn" data-wact="new-pick" data-key="ov-new-pick"${dis}>${t('layout.new.pick')}</button></span>
    ${ui.notice.err ? h`<span class="ov-err" role="alert">${ui.notice.err}</span>` : ''}
    <button type="button" class="ibtn sm" data-wact="new-close" data-key="ov-new-close" aria-label="${t('layout.new.dismiss')}" title="${t('layout.new.dismiss')}"${dis}>${icon('x', 14)}</button></div>`;
}

function editBar() {
  const saving = ui.status === 'saving';
  return h`<div class="ov-edit" role="region" aria-label="${t('layout.editing')}">
    <span class="ov-edit-t"><b>${t('layout.editing')}</b>${ui.status && !saving ? h`<span class="ov-err" role="alert">${ui.status}</span>` : h`<span class="muted">${t(dirty() ? 'layout.unsaved' : 'layout.hint')}</span>`}</span>
    <span class="ov-edit-b">
      <button type="button" class="btn sm" data-wact="picker" data-key="ov-add" aria-expanded="${ui.picker ? 'true' : 'false'}">${icon('plus', 14)}${t('layout.add')}</button>
      <button type="button" class="btn sm" data-wact="reset" data-key="ov-reset">${t('layout.reset')}</button>
      <button type="button" class="btn sm" data-wact="cancel" data-key="ov-cancel">${t('layout.cancel')}</button>
      <button type="button" class="btn sm pri" data-wact="save" data-key="ov-save"${saving ? h` disabled` : ''}>${t(saving ? 'layout.saving' : 'layout.save')}</button>
    </span></div>`;
}

export function render(state) {
  if (ui.pending && !ui.saved) return h`<div class="wgrid" aria-busy="true"></div>`;
  if ((ui.drag || holdForSelect()) && ui.last.rev === ui.rev && ui.last.html) return raw(ui.last.html);
  const layout = current();
  const out = h`${ui.editing ? '' : h`<div class="ov-bar"><button type="button" class="btn sm ov-customize" data-wact="edit" data-key="ov-edit">${ICON_EDIT}${t('layout.customize')}</button></div>`}
  ${ui.editing ? '' : notice(layout)}
  ${ui.editing && ui.picker ? picker() : ''}
  <div class="wgrid${ui.editing ? ' editing' : ''}" data-key="wgrid">${layout.widgets.map((w) => widgetBox(state, w))}
    ${ui.editing && !layout.widgets.length ? h`<div class="card empty wg-empty">${t('layout.empty')}</div>` : ''}
    ${ui.editing ? '' : h`<button type="button" class="wg-addtile" data-wact="add-tile" data-key="ov-addtile">${icon('plus', 16)}${t('layout.add_tile')}</button>`}</div>
  ${ui.editing ? editBar() : ''}`;
  ui.last = { rev: ui.rev, html: String(out) };
  return out;
}

// ---- IO ----
async function load() {
  await loadLayout(WIDGETS);
  ui.pending = false;
  edited();
}

async function save() {
  if (ui.status === 'saving') return;
  ui.status = 'saving';
  edited();
  const r = await putLayout(ui.draft, WIDGETS);
  let err = '';
  if (r.ok) {
    ui.editing = false; ui.draft = null; ui.open = ''; ui.picker = false; ui.hl = new Set();
  } else err = t(r.err, { msg: r.msg });
  ui.status = err;
  ui.after = err ? null : { focus: '[data-key="ov-edit"]' };
  edited();
}

// Notice actions. Everything announced counts as seen afterwards, whichever button was used.
async function addAllNew(state) {
  const fresh = freshTypes(ui.saved || defaultLayout(WIDGETS));
  ui.notice = { busy: true, err: '', hidden: false };
  edited();
  const r = await addWidgetsSaved(fresh.filter((x) => !isManual(x)), WIDGETS, state);
  if (r.ok) { seeAll(fresh); ui.notice = { busy: false, err: '', hidden: true }; } else ui.notice = { busy: false, err: t(r.err, { msg: r.msg }), hidden: false };
  edited();
}

// ---- edit actions ----
function startEdit(withPicker = false) {
  ui.editing = true;
  ui.draft = JSON.parse(JSON.stringify(ui.saved || defaultLayout(WIDGETS)));
  ui.open = ''; ui.picker = false; ui.status = '';
  ui.after = { focus: '[data-key="ov-save"]' };
  if (withPicker) openPicker();
}
// Opening the picker highlights what is new and marks it as seen for next time.
function openPicker() {
  ui.hl = new Set(freshTypes(ui.draft));
  seeAll([...ui.hl]);
  ui.picker = true;
  ui.after = { focus: '.wpick:not([disabled])' };
}
function stopEdit() {
  ui.editing = false; ui.draft = null; ui.open = ''; ui.picker = false; ui.status = ''; ui.drag = null; ui.hl = new Set();
}

function act(btn, state) {
  const a = btn.getAttribute('data-wact');
  const id = btn.getAttribute('data-wid');
  const ws = () => ui.draft.widgets;
  switch (a) {
    case 'edit': startEdit(); break;
    case 'add-tile': startEdit(true); break;
    case 'new-pick': startEdit(true); ui.notice.hidden = false; break;
    case 'new-all': addAllNew(state); return;
    case 'new-close': seeAll(freshTypes(ui.saved || defaultLayout(WIDGETS))); ui.notice.hidden = true; break;
    case 'cancel':
      if (dirty() && typeof confirm === 'function' && !confirm(t('layout.discard'))) return;
      stopEdit(); ui.after = { focus: '[data-key="ov-edit"]' };
      break;
    case 'save': save(); return;
    case 'reset': ui.draft = defaultLayout(WIDGETS); ui.open = ''; ui.status = ''; break;
    case 'picker':
      if (ui.picker) { ui.picker = false; ui.hl = new Set(); ui.after = { focus: '[data-key="ov-add"]' }; } else openPicker();
      break;
    case 'add': {
      const def = WIDGETS.get(btn.getAttribute('data-type'));
      if (!def) return;
      const w = makeWidget(def, ws(), def.init ? def.init(state, ui.draft) : {});
      ui.draft = { ...ui.draft, widgets: [...ws(), w] };
      ui.picker = false; ui.hl = new Set();
      ui.open = (def.settings || []).length ? w.id : '';
      ui.after = { scroll: w.id, focus: `[data-key="wt-${w.id}-drag"]` };
      break;
    }
    case 'remove': {
      const i = ws().findIndex((w) => w.id === id);
      ui.draft = { ...ui.draft, widgets: removeWidget(ws(), id) };
      const next = ui.draft.widgets[Math.min(i, ui.draft.widgets.length - 1)];
      ui.after = { focus: next ? `[data-key="wt-${next.id}-drag"]` : '[data-key="ov-add"]' };
      if (ui.open === id) ui.open = '';
      break;
    }
    case 'move': ui.draft = { ...ui.draft, widgets: moveDir(ws(), id, btn.getAttribute('data-dir'), gridCols()) }; ui.after = { scroll: id }; break;
    case 'size': ui.draft = { ...ui.draft, widgets: resize(ws(), id, { w: Number(btn.getAttribute('data-w')) }, WIDGETS) }; break;
    case 'height': ui.draft = { ...ui.draft, widgets: resize(ws(), id, { h: Number(btn.getAttribute('data-h')) }, WIDGETS) }; break;
    case 'settings':
      ui.open = ui.open === id ? '' : id;
      ui.after = { focus: ui.open ? `[data-key="wset-${id}"] select, [data-key="wset-${id}"] input, [data-key="wset-${id}"] textarea` : `[data-key="wt-${id}-settings"]` };
      break;
    default: return;
  }
  edited();
}

function settingFrom(el) {
  const id = el.getAttribute('data-wid');
  const key = el.getAttribute('data-wset');
  const w = ui.draft && ui.draft.widgets.find((x) => x.id === id);
  if (!w) return;
  let v;
  if (el.type === 'checkbox' && el.hasAttribute('value')) {
    const set = new Set(w.settings[key] || []);
    if (el.checked) set.add(el.value); else set.delete(el.value);
    v = [...set];
  } else if (el.type === 'checkbox') v = el.checked;
  else v = el.value;
  ui.draft = { ...ui.draft, widgets: setSettings(ui.draft.widgets, id, { [key]: v }, WIDGETS) };
  edited();
}

// ---- drag (pointer events; the grip has touch-action: none) ----
function dragStart(e, grip, root) {
  const box = grip.closest('.wg');
  const grid = root.querySelector('.wgrid');
  if (!box || !grid) return;
  e.preventDefault();
  try { grip.setPointerCapture(e.pointerId); } catch { /* synthetic event */ }
  ui.drag = { id: box.getAttribute('data-wid'), pointer: e.pointerId, x: e.clientX, y: e.clientY, moved: false, box, grid, grip };
}

function dragMove(e) {
  const d = ui.drag;
  if (!d || e.pointerId !== d.pointer) return;
  if (!d.moved) {
    if (Math.hypot(e.clientX - d.x, e.clientY - d.y) < 4) return;
    d.moved = true;
    d.box.classList.add('dragging');
    d.grid.classList.add('is-dragging');
  }
  e.preventDefault();
  const edge = 56;
  if (e.clientY < edge) scrollBy(0, -14); else if (e.clientY > innerHeight - edge) scrollBy(0, 14);
  const gw = d.grid.getBoundingClientRect().width;
  for (const el of d.grid.querySelectorAll(':scope > .wg')) {
    if (el === d.box) continue;
    const r = el.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) continue;
    // Wide targets split top/bottom, narrow ones left/right.
    const before = r.width > gw * 0.7 ? e.clientY < r.top + r.height / 2 : e.clientX < r.left + r.width / 2;
    if (before && el.previousElementSibling !== d.box) d.grid.insertBefore(d.box, el);
    else if (!before && el.nextElementSibling !== d.box) d.grid.insertBefore(d.box, el.nextSibling);
    break;
  }
}

function dragEnd(e, cancel) {
  const d = ui.drag;
  if (!d || (e && e.pointerId !== d.pointer)) return;
  ui.drag = null;
  d.box.classList.remove('dragging');
  d.grid.classList.remove('is-dragging');
  if (d.moved && !cancel) {
    const ids = [...d.grid.querySelectorAll(':scope > .wg')].map((el) => el.getAttribute('data-wid'));
    ui.draft = { ...ui.draft, widgets: reorder(ui.draft.widgets, ids) };
  }
  ui.after = { focus: `[data-key="wt-${d.id}-drag"]` };
  edited();
}

// ---- mount ----
export function mount(root, state) {
  let cur = state;
  const charts = new Map(); // data-keep key -> chart handle

  const ensureCharts = () => {
    const seen = new Set();
    for (const el of root.querySelectorAll('[data-keep^="wch-"]')) {
      if (el.closest('[hidden]')) continue;
      const key = el.getAttribute('data-keep');
      const range = el.getAttribute('data-range');
      const rs = rangeS(range || readRange());
      seen.add(key);
      const c = charts.get(key);
      if (c) { c.update(cur, rs); continue; }
      try {
        charts.set(key, createChart(el, { metric: el.getAttribute('data-metric'), host: el.getAttribute('data-host') || undefined,
          rangeS: rs, state: cur, height: Number(el.getAttribute('data-height')) || 160 }));
      } catch (e) { console.error(e); }
    }
    for (const [k, c] of charts) if (!seen.has(k)) { c.destroy(); charts.delete(k); }
  };

  const afterRender = () => {
    const a = ui.after;
    if (!a) return;
    ui.after = null;
    if (a.scroll) {
      const el = root.querySelector(`.wg[data-wid="${CSS.escape(a.scroll)}"]`);
      if (el) {
        const r = el.getBoundingClientRect();
        if (r.top < 0 || r.bottom > innerHeight) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    }
    if (a.focus) { const f = root.querySelector(a.focus); if (f) f.focus({ preventScroll: !!a.scroll }); }
  };

  const onClick = (e) => {
    const rb = e.target.closest && e.target.closest('button[data-range]');
    if (rb && root.contains(rb)) {
      setRange(rb.getAttribute('data-range'));
      root.querySelectorAll('button[data-range]').forEach((x) => x.classList.toggle('on', x.getAttribute('data-range') === rb.getAttribute('data-range')));
      ensureCharts();
      return;
    }
    const b = e.target.closest && e.target.closest('[data-wact]');
    if (!b || !root.contains(b) || b.getAttribute('data-wact') === 'drag') return;
    act(b, cur);
  };
  const onChange = (e) => {
    const el = e.target;
    if (!el.matches || !el.matches('[data-wset]') || !ui.editing) return;
    // Text fields update live on input; selects, numbers and checkboxes on change.
    if (e.type === 'input' && !(el.tagName === 'TEXTAREA' || el.type === 'text')) return;
    if (e.type === 'change' && (el.tagName === 'TEXTAREA' || el.type === 'text')) return;
    settingFrom(el);
  };
  const onDown = (e) => {
    const g = e.target.closest && e.target.closest('[data-wact="drag"]');
    if (!g || !root.contains(g) || !ui.editing || (e.pointerType === 'mouse' && e.button !== 0)) return;
    dragStart(e, g, root);
  };
  const onMove = (e) => dragMove(e);
  const onUp = (e) => dragEnd(e, false);
  const onCancel = (e) => dragEnd(e, true);
  const onKey = (e) => {
    if (e.key === 'Escape' && ui.drag) { dragEnd(null, true); return; }
    if (e.key === 'Escape' && ui.editing && ui.open) { const id = ui.open; ui.open = ''; ui.after = { focus: `[data-key="wt-${id}-settings"]` }; edited(); return; }
    const g = e.target.closest && e.target.closest('[data-wact="drag"]');
    if (!g || !root.contains(g) || !ARROWS[e.key] || !ui.editing) return;
    e.preventDefault();
    const id = g.getAttribute('data-wid');
    ui.draft = { ...ui.draft, widgets: moveDir(ui.draft.widgets, id, ARROWS[e.key], gridCols()) };
    ui.after = { scroll: id, focus: `[data-key="wt-${id}-drag"]` };
    edited();
  };

  root.addEventListener('click', onClick);
  root.addEventListener('change', onChange);
  root.addEventListener('input', onChange);
  root.addEventListener('pointerdown', onDown);
  root.addEventListener('keydown', onKey);
  addEventListener('pointermove', onMove, { passive: false });
  addEventListener('pointerup', onUp);
  addEventListener('pointercancel', onCancel);

  load();
  ensureCharts();
  return {
    update(state2) {
      cur = state2;
      ensureCharts();
      afterRender();
    },
    destroy() {
      root.removeEventListener('click', onClick);
      root.removeEventListener('change', onChange);
      root.removeEventListener('input', onChange);
      root.removeEventListener('pointerdown', onDown);
      root.removeEventListener('keydown', onKey);
      removeEventListener('pointermove', onMove);
      removeEventListener('pointerup', onUp);
      removeEventListener('pointercancel', onCancel);
      for (const c of charts.values()) c.destroy();
      charts.clear();
      stopEdit();
      ui.pending = false;
      ui.last = { rev: -1, html: '' };
    },
  };
}

// Tests: render a given saved layout (null = default) without the hub.
export function _setSavedLayout(l) { ui.saved = l ? validateLayout(l, WIDGETS) : null; ui.pending = false; ui.rev++; }
