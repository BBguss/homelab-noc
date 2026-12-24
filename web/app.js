// Boot: theme, i18n, store, SSE, router → page modules (web/pages/<page>.js).
//
// Page module contract:
//   render(state, params) -> string | h`` Raw     content below the topbar (inside #page)
//   mount(root, state, params) -> cleanup fn | {update?(state, params), destroy?()} | void
//   title?(state, params) -> string                topbar <h1>; default t('page.<page>')
// On a store change the page is re-rendered (≤ 1 per animation frame) and, if the markup changed,
// patched by lib/patch.js (data-keep nodes survive, details open state and focus are kept).
// mount() is NOT called again, so listeners must be delegated on `root`; the handle's update()
// (if any) runs after every re-render. Route/language changes do a full cleanup + render + mount.
// Full contract: .superpowers/sdd/2026-11-16-noc-ui-v6/interfaces.md ("Page module contract").
import { h } from './lib/dom.js';
import { t, loadLang, pickLang, saveLang, applyDom, lang } from './lib/i18n.js';
import { createStore, overall } from './lib/store.js';
import { connect, resyncOn } from './lib/sse.js';
import { parseHash } from './lib/router.js';
import { hhmmss } from './lib/fmt.js';
import { empty } from './components/ui.js';
import { createPatcher, selectionHold, holdDelay } from './lib/patch.js';
import { ensureToday, refreshToday } from './lib/dayevents.js';
import { renderRail, RAIL_MIN } from './components/rail.js';
import { resolve as resolveSel, renderInspector, setSel } from './components/inspect.js';
import { href } from './lib/router.js';
import { urgency } from './lib/urgency.js';
import { installAckControls } from './components/ackctl.js';
import { installMaint, maintBar } from './components/maint.js';
import { readCache as readHostPrefs, loadPrefs as loadHostPrefs } from './lib/hostprefs.js';

const THEMES = ['system', 'light', 'dark'];
const $ = (id) => document.getElementById(id);
const store = createStore();
// Alert ack/snooze/mute buttons in rows and the inspector, on every page.
installAckControls(store);
const maint = installMaint(store); // maintenance buttons, dialog and the bar above every page

// ---- theme (first, to limit the flash of the wrong theme) ----
function storedTheme() {
  try { const v = localStorage.getItem('noc.theme'); return THEMES.includes(v) ? v : 'system'; } catch { return 'system'; }
}
let themeMode = storedTheme(); // source of truth even when storage is unavailable
const getTheme = () => themeMode;
function applyTheme(mode) {
  if (mode === 'light' || mode === 'dark') document.documentElement.setAttribute('data-theme', mode);
  else document.documentElement.removeAttribute('data-theme');
}
applyTheme(getTheme());

// ---- chrome (topbar + nav) ----
let liveSig = '';
function renderChrome() {
  const mode = getTheme();
  $('theme-btn').textContent = t('theme.' + mode);
  $('lang-btn').textContent = lang().toUpperCase();
  liveSig = '';
  updateLive(store.get());
}
function updateLive(s) {
  const o = overall(s);
  const link = ['live', 'reconnecting', 'connecting'].includes(s.link) ? s.link : 'connecting';
  const text = t('live.' + link) + ' · ' + t('live.hosts', { online: o.online, total: o.total });
  const sig = link + '|' + text;
  if (sig === liveSig) return;
  liveSig = sig;
  $('live').className = 'link ' + link;
  $('live-text').textContent = text;
}
function tick() {
  const c = $('clock');
  if (!c.firstChild) c.appendChild(document.createTextNode(''));
  c.firstChild.nodeValue = hhmmss(Date.now());
}

// ---- pages ----
const mods = new Map();
const placeholder = { render: () => h`${empty('page.soon')}` };
async function loadPage(page) {
  if (mods.has(page)) return mods.get(page);
  const url = './pages/' + page + '.js';
  try {
    const m = await import(url);
    mods.set(page, m);
    return m;
  } catch (e) {
    // Cache the placeholder only for a module that does not exist; transient failures retry next time.
    let missing = false;
    try { missing = (await fetch(url, { method: 'HEAD', cache: 'no-store' })).status === 404; } catch { /* offline */ }
    if (missing) mods.set(page, placeholder); else console.error(e);
    return placeholder;
  }
}

const root = () => $('page');
let cur = null; // {page, params, mod, handle, html}
let routeSeq = 0;

function dispose() {
  if (!cur) return;
  const hd = cur.handle;
  try {
    if (typeof hd === 'function') hd();
    else if (hd && typeof hd.destroy === 'function') hd.destroy();
  } catch (e) { console.error(e); }
  cur = null;
}

function setTitle(page, params, mod, s) {
  let title = t('page.' + page);
  try { if (typeof mod.title === 'function') title = mod.title(s, params) || title; } catch (e) { console.error(e); }
  if ($('title').textContent !== title) $('title').textContent = title;
  const doc = title + ' · NOC';
  if (document.title !== doc) document.title = doc;
}

async function route() {
  const seq = ++routeSeq;
  const { page, params } = parseHash(location.hash);
  const mod = await loadPage(page);
  if (seq !== routeSeq) return;
  dispose();
  const s = store.get();
  ensureToday(s, { onDone: schedule });
  const nav = { host: 'hosts', incident: 'alerts' }[page] || page;
  for (const a of document.querySelectorAll('nav.side a[data-nav]')) a.classList.toggle('on', a.dataset.nav === nav);
  setTitle(page, params, mod, s);
  setSel(selOf(page, params));
  const el = root();
  let html = '';
  try { html = String(mod.render(s, params)); } catch (e) { console.error(e); }
  patcher.reset();
  deferred = false;
  holdSince = 0;
  el.innerHTML = html;
  applyCopied(el);
  cur = { page, params, mod, handle: null, html };
  try { if (typeof mod.mount === 'function') cur.handle = mod.mount(el, s, params) || null; } catch (e) { console.error(e); }
  renderInspNow(s, true);
  updateUrgent(s);
  renderMaintBar(s);
}

// ---- inspector (detail panel on the right) ----
// ?sel=<key> on any page; the Events page's older ?id=<event id> means the same as sel=ev|<id>.
function selOf(page, params) {
  if (params.sel) return String(params.sel);
  return page === 'events' && params.id ? 'ev|' + params.id : '';
}
const inspPatcher = createPatcher();
let inspHtml = '';
let inspSel = '';
function renderInspNow(s, force) {
  const el = $('insp');
  if (!el) return;
  const sel = cur ? selOf(cur.page, cur.params) : '';
  document.body.classList.toggle('insp-open', !!sel);
  if (!sel) {
    const back = inspSel;
    if (inspHtml) { el.innerHTML = ''; inspHtml = ''; inspPatcher.reset(); }
    inspSel = '';
    if (back) focusOpener(back);
    return;
  }
  let html = inspHtml;
  try { html = String(renderInspector(s, resolveSel(s, sel, cur.mod, cur.params))); } catch (e) { console.error(e); }
  if (force || sel !== inspSel || !inspHtml) {
    el.innerHTML = html; inspPatcher.reset(); applyCopied(el);
    if (sel !== inspSel) el.scrollTop = 0;
  } else if (html !== inspHtml) { inspPatcher.patch(el, html); applyCopied(el); }
  inspHtml = html;
  inspSel = sel;
}
// Closing the panel gives the keyboard back to the row or cell that opened it (the visible one: a
// page may hold a table and a phone list of the same rows). Focus the user moved elsewhere stays.
function focusOpener(sel) {
  const a = document.activeElement;
  if (a && a !== document.body && !a.closest('#insp')) return;
  const el = [...root().querySelectorAll('[data-sel]')].find((n) => n.getAttribute('data-sel') === sel && n.checkVisibility());
  if (el) el.focus({ preventScroll: true });
}
function openSel(key) {
  if (!cur) return;
  const params = { ...cur.params };
  delete params.id;
  if (!key || selOf(cur.page, cur.params) === key) delete params.sel; else params.sel = key;
  location.hash = href(cur.page, params);
}
const sameExceptSel = (a, b) => {
  const strip = (p) => { const o = { ...p }; delete o.sel; delete o.id; return JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]])); };
  return strip(a) === strip(b);
};

// ---- urgency: topbar chip + nav badges ----
let urgSig = '';
function updateUrgent(s) {
  let u;
  try { u = urgency(s); } catch (e) { console.error(e); return; }
  const sig = JSON.stringify(u) + lang();
  if (sig === urgSig) return;
  urgSig = sig;
  const chip = $('urgent');
  if (chip) {
    chip.hidden = !(u.crit || u.warn);
    chip.className = 'urg ' + (u.crit ? 'crit' : 'warn');
    chip.textContent = [u.crit ? t('urgent.crit', { n: u.crit }) : '', u.warn ? t('urgent.warn', { n: u.warn }) : ''].filter(Boolean).join(' · ');
    chip.title = t('urgent.title');
  }
  for (const b of document.querySelectorAll('[data-badge]')) {
    const v = u.areas[b.getAttribute('data-badge')] || { n: 0, sev: '' };
    b.hidden = !v.n;
    b.textContent = String(v.n);
    b.className = 'badge' + (v.sev === 'crit' ? ' c' : '');
  }
}

// ---- maintenance bar: which hosts are in maintenance and for how long (every page) ----
let maintHtml = '';
const maintPatcher = createPatcher();
function renderMaintBar(s) {
  const el = $('maint');
  if (!el) return;
  const here = cur && cur.page === 'host' ? cur.params.name : '';
  let html = '';
  try { html = String(maintBar(s, here)); } catch (e) { console.error(e); }
  if (html !== maintHtml) { maintPatcher.patch(el, html); maintHtml = html; }
}

const patcher = createPatcher();
let deferred = false; // a re-render waits while the user has text selected inside #page ...
let holdSince = 0;    // ... but only for SELECTION_HOLD_MS from the first deferred patch
let holdTimer = 0;

function selectingInPage() {
  const sel = document.getSelection();
  if (!sel || sel.isCollapsed || !sel.rangeCount) return false;
  return root().contains(sel.getRangeAt(0).commonAncestorContainer);
}
// A native colour dialog belongs to its <input type=color>: replacing the input (every re-render
// swaps the page markup) closes the dialog at once, so hold re-renders while one is focused.
function pickingColor() {
  const a = document.activeElement;
  return !!(a && a.tagName === 'INPUT' && a.type === 'color' && root().contains(a));
}
document.addEventListener('selectionchange', () => { if (deferred && !selectingInPage()) schedule(); });
document.addEventListener('focusout', () => { if (deferred) setTimeout(() => { if (!pickingColor()) schedule(); }, 0); });

// ---- right rail (wide screens only) ----
const railMq = matchMedia('(min-width: ' + RAIL_MIN + 'px)');
const railPatcher = createPatcher();
let railHtml = '';
let railMin = (() => { try { return localStorage.getItem('noc.rail.min') === 'warn' ? 'warn' : 'info'; } catch { return 'info'; } })();
function renderRailNow(s, force) {
  const el = $('rail');
  if (!el || !railMq.matches) return;
  let html = railHtml;
  try { html = String(renderRail(s, { min: railMin })); } catch (e) { console.error(e); }
  if (force || !railHtml) { el.innerHTML = html; railPatcher.reset(); railHtml = html; return; }
  if (html !== railHtml) { railPatcher.patch(el, html); railHtml = html; }
}
railMq.addEventListener('change', () => { railHtml = ''; renderRailNow(store.get(), true); });

function rerender() {
  const s = store.get();
  if (cur) setSel(selOf(cur.page, cur.params));
  renderRailNow(s);
  updateUrgent(s);
  renderMaintBar(s);
  // Today's day file backs the "today" figures; fetched once per day (no-op when loaded).
  ensureToday(s, { onDone: schedule });
  updateLive(s);
  if (!cur) return;
  setTitle(cur.page, cur.params, cur.mod, s);
  let html = cur.html;
  try { html = String(cur.mod.render(s, cur.params)); } catch (e) { console.error(e); }
  if (html !== cur.html && pickingColor()) {
    deferred = true; // re-rendered on focusout, once the dialog is closed
  } else if (html !== cur.html) {
    const held = selectionHold(selectingInPage(), holdSince, Date.now());
    holdSince = held.since;
    if (held.hold) {
      // (Re-)arm for the rest of the hold: a timer that fired early must not leave the page frozen.
      clearTimeout(holdTimer);
      holdTimer = setTimeout(schedule, holdDelay(holdSince, Date.now()));
      deferred = true;
    } else {
      deferred = false; clearTimeout(holdTimer);
      patcher.patch(root(), html); applyCopied(root()); cur.html = html;
    }
  }
  const hd = cur.handle;
  if (hd && typeof hd.update === 'function') {
    try { hd.update(s, cur.params); } catch (e) { console.error(e); }
  }
  renderInspNow(s);
}

let frame = 0;
function schedule() {
  if (frame) return;
  frame = requestAnimationFrame(() => { frame = 0; rerender(); });
}

// ---- events ----
function copyFallback(text) {
  // Plain-http hub or a refused async clipboard: copy through a temporary selection.
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  ta.remove();
  return ok ? Promise.resolve() : Promise.reject(new Error('copy failed'));
}
function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text).catch(() => copyFallback(text));
  }
  return copyFallback(text);
}

// "Copied" feedback lives here, not in the DOM, so a re-render does not wipe it.
const COPIED_MS = 1500;
let copied = null; // {text, until}
const copyTextOf = (b) => {
  const code = b.closest('.cmd') && b.closest('.cmd').querySelector('code');
  return b.getAttribute('data-copy') || (code ? code.textContent : '');
};
function applyCopied(el) {
  const live = copied && Date.now() < copied.until;
  for (const b of el.querySelectorAll('[data-copy]')) {
    const want = live && copyTextOf(b) === copied.text ? t('cmd.copied') : t('cmd.copy');
    if (b.textContent !== want) b.textContent = want;
  }
}

document.addEventListener('click', (e) => {
  const tgt = e.target instanceof Element ? e.target : null;
  if (!tgt) return;
  const cp = tgt.closest('[data-copy]');
  if (cp) {
    e.preventDefault();
    const text = copyTextOf(cp);
    copyText(text).then(() => {
      copied = { text, until: Date.now() + COPIED_MS };
      applyCopied(root());
      setTimeout(() => applyCopied(root()), COPIED_MS + 50);
    }, () => {});
    return;
  }
  if (tgt.closest('[data-insp-close]')) { e.preventDefault(); openSel(''); return; }
  const sl = tgt.closest('[data-sel]');
  if (sl && !e.metaKey && !e.ctrlKey && !e.shiftKey && e.button === 0) {
    // Real controls inside a selectable row keep their own behaviour.
    const ctl = tgt.closest('a, button, summary, input, select, textarea, label, .ackctl');
    if (!ctl || ctl === sl || !sl.contains(ctl)) {
      e.preventDefault();
      openSel(sl.getAttribute('data-sel'));
      return;
    }
  }
  const go = tgt.closest('[data-go]');
  if (go) {
    // Let real controls inside a clickable row do their own thing.
    const ctl = tgt.closest('a, button, summary, input, select, textarea, label');
    if (ctl && ctl !== go && go.contains(ctl)) return;
    const dest = go.getAttribute('data-go');
    if (dest) location.hash = dest.startsWith('#') ? dest : '#' + dest;
    return;
  }
  const rm = tgt.closest('[data-rail-min]');
  if (rm) {
    railMin = rm.getAttribute('data-rail-min') === 'warn' ? 'warn' : 'info';
    try { localStorage.setItem('noc.rail.min', railMin); } catch { /* ignore */ }
    renderRailNow(store.get());
    return;
  }
  if (tgt.closest('#theme-btn')) {
    const next = THEMES[(THEMES.indexOf(getTheme()) + 1) % THEMES.length];
    try {
      if (next === 'system') localStorage.removeItem('noc.theme'); else localStorage.setItem('noc.theme', next);
    } catch { /* storage unavailable: applies for this page view only */ }
    themeMode = next;
    applyTheme(next);
    $('theme-btn').textContent = t('theme.' + next);
    return;
  }
  if (tgt.closest('#lang-btn')) {
    const next = lang() === 'id' ? 'en' : 'id';
    saveLang(next);
    loadLang(next).then(() => {
      document.documentElement.lang = lang();
      applyDom(document);
      renderChrome();
      renderRailNow(store.get(), true);
      route();
    }, (err) => console.error(err));
  }
});

// ---- data ----
// Hub clock: state.now comes from each snapshot; between snapshots it is advanced locally with the
// hub-minus-browser skew, so liveness (isOnline) and "today" keep moving while SSE is quiet.
const NOW_TICK_MS = 2000;
let skew = 0;
function applySnapshot(snap) {
  if (typeof snap.now === 'number' && Number.isFinite(snap.now)) skew = snap.now - Date.now();
  store.dispatch({ type: 'snapshot', snap });
}
const hubNow = () => Date.now() + skew;

let probing = false;
let probeAgain = false; // a resync asked while a probe was in flight: fetch once more after it
async function probe() {
  if (probing) { probeAgain = true; return; }
  probing = true;
  try {
    const r = await fetch('/api/snapshot', { cache: 'no-store' });
    if (r.status === 401) { location.href = '/login'; return; }
    if (r.ok) applySnapshot(await r.json());
  } catch { /* hub unreachable; SSE keeps retrying */ } finally {
    probing = false;
    if (probeAgain) { probeAgain = false; probe(); }
  }
}

function onEvent(kind, data) {
  if (kind === 'host') store.dispatch({ type: 'host', host: data });
  else if (kind === 'event') store.dispatch({ type: 'event', ev: data });
  else if (kind === 'alerts') store.dispatch({ type: 'alerts', alerts: data });
}

// Back from reconnecting: re-fetch the snapshot, the stream does not replay what was missed.
const watchLink = resyncOn(() => { probe(); refreshToday(store.get(), { onDone: schedule }); });
function onState(st) {
  store.dispatch({ type: 'link', state: st });
  if (st === 'reconnecting') probe(); // EventSource cannot see a 401
  watchLink(st);
}

async function boot() {
  try { await loadLang(pickLang()); } catch (e) {
    console.error(e);
    try { await loadLang('en'); } catch { /* keys render as-is */ }
  }
  document.documentElement.lang = lang();
  applyDom(document);
  readHostPrefs();
  renderChrome();
  tick();
  setInterval(tick, 1000);
  let snap = null;
  try {
    const r = await fetch('/api/snapshot', { cache: 'no-store' });
    if (r.status === 401) { location.href = '/login'; return; }
    if (r.ok) snap = await r.json();
  } catch (e) { console.error(e); }
  if (snap) applySnapshot(snap);
  loadHostPrefs();
  maint.load();
  store.subscribe(schedule);
  setInterval(() => store.dispatch({ type: 'now', now: hubNow() }), NOW_TICK_MS);
  connect({ url: '/api/stream', onEvent, onState });
  addEventListener('hashchange', () => {
    // Same page + module opted in to in-place param changes: patch instead of re-mounting.
    const nx = parseHash(location.hash);
    if (cur && cur.page === nx.page && cur.mod && (cur.mod.paramUpdate === true || sameExceptSel(cur.params, nx.params))) {
      ++routeSeq; // a pending route() to another page must not render over this
      cur.params = nx.params;
      setTitle(cur.page, cur.params, cur.mod, store.get());
      schedule();
      return;
    }
    route().then(() => scrollTo(0, 0));
  });
  document.addEventListener('noc:invalidate', schedule);
  document.addEventListener('noc:resync', () => probe()); // e.g. after a host was revoked
  renderRailNow(store.get(), true);
  await route();
}

boot();

// Keyboard: Enter/Space on a focused selectable row opens it; Escape closes the inspector.
document.addEventListener('keydown', (e) => {
  const tgt = e.target instanceof Element ? e.target : null;
  if (e.key === 'Escape' && document.body.classList.contains('insp-open')) {
    if (tgt && tgt.closest('input, textarea, select')) return;
    openSel('');
    return;
  }
  if ((e.key === 'Enter' || e.key === ' ') && tgt && tgt.matches('[data-sel]') && !tgt.matches('a, button, input, select, textarea')) {
    e.preventDefault();
    openSel(tgt.getAttribute('data-sel'));
  }
});
