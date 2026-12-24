// Single source of truth for the saved Overview layout: the per-browser cache, the hub round trip
// (GET/PUT /api/ui/layout incl. the CSRF header) and the "seen widgets" list. Used by the
// Overview (edit mode) and by pin buttons on other pages (lib/pin.js). It does not import the
// widget registry (widgets import pages, pages import lib/pin): callers pass `reg`.
import { validateLayout, defaultLayout, addWidgets, sameLayout, layoutTypes } from './layout.js';

export const CACHE_KEY = 'noc.layout';
export const SEEN_KEY = 'noc.widgets.seen';

// saved: validated layout from the hub or the cache (null = default); loaded: hub answered once.
export const L = { saved: null, loaded: false };

const ls = () => { try { return typeof localStorage !== 'undefined' ? localStorage : null; } catch { return null; } };

export function readCache(reg) {
  try {
    const v = ls() && ls().getItem(CACHE_KEY);
    return v ? validateLayout(JSON.parse(v), reg) : null;
  } catch { return null; }
}
export function writeCache(l) {
  try { if (l) ls().setItem(CACHE_KEY, JSON.stringify(l)); else ls().removeItem(CACHE_KEY); } catch { /* storage unavailable */ }
}

// null when the key never existed (or is unreadable), else the array of seen types.
export function readSeen() {
  try {
    const v = ls() && ls().getItem(SEEN_KEY);
    if (v === null || v === undefined) return null;
    const a = JSON.parse(v);
    return Array.isArray(a) ? a.filter((x) => typeof x === 'string') : null;
  } catch { return null; }
}
export function writeSeen(arr) {
  try { ls().setItem(SEEN_KEY, JSON.stringify(arr)); } catch { /* storage unavailable */ }
}

export const current = (reg) => L.saved || defaultLayout(reg);
export const onBoard = (reg) => layoutTypes(current(reg));

// Fetch the hub layout into L. Returns true when the saved layout changed.
export async function loadLayout(reg, fetchFn = globalThis.fetch) {
  let changed = false;
  try {
    const r = await fetchFn('/api/ui/layout', { cache: 'no-store' });
    if (r.status === 401) { if (typeof location !== 'undefined') location.href = '/login'; return false; }
    if (r.ok) {
      const v = await r.json();
      const l = v && v.layout ? validateLayout(v.layout, reg) : null;
      if (!sameLayout(l, L.saved)) { L.saved = l; writeCache(l); changed = true; }
    }
  } catch { /* hub unreachable: keep the cached/default layout */ }
  L.loaded = true;
  return changed;
}

// PUT a layout. {ok:true, layout} or {ok:false, err: i18n key, msg}. Updates L on success.
export async function putLayout(layout, reg, fetchFn = globalThis.fetch) {
  try {
    const r = await fetchFn('/api/ui/layout', {
      method: 'PUT', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' },
      body: JSON.stringify(layout),
    });
    if (r.status === 401) { if (typeof location !== 'undefined') location.href = '/login'; return { ok: false, err: 'layout.err.net', msg: '' }; }
    if (r.ok) {
      const v = await r.json();
      L.saved = validateLayout(v.layout, reg) || layout;
      writeCache(L.saved);
      return { ok: true, layout: L.saved };
    }
    if (r.status === 404) return { ok: false, err: 'layout.err.disabled', msg: '' };
    if (r.status === 413) return { ok: false, err: 'layout.err.size', msg: '' };
    return { ok: false, err: 'layout.err.http', msg: ((await r.text()).trim() || String(r.status)) };
  } catch { return { ok: false, err: 'layout.err.net', msg: '' }; }
}

// Append one widget per type to the saved (or default) layout and save it.
export async function addWidgetsSaved(types, reg, state = null, fetchFn = globalThis.fetch) {
  return putLayout(addWidgets(current(reg), types, reg, state), reg, fetchFn);
}
export const addWidget = (type, reg, state = null, fetchFn = globalThis.fetch) => addWidgetsSaved([type], reg, state, fetchFn);
