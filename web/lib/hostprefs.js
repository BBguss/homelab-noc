// Per-host legend preferences (display label + colour), stored by the hub at /api/ui/hosts and
// cached in localStorage. Every host tag, chart legend and log dot reads them through
// displayName() / customColorVar(), so one edit applies to the whole UI.
//
// Document: {version: 1, hosts: {<name>: {label?: string, color?: '#rrggbb' | 's1'..'s5'}}}
const CACHE_KEY = 'noc.hostprefs';
export const HEX = /^#[0-9a-f]{6}$/i;
export const SLOTS = ['s1', 's2', 's3', 's4', 's5'];
export const MAX_LABEL = 40;

let hosts = {};     // name -> {label?, color?}
let ver = 0;        // bumps on every change (charts rebuild when it changes)

const inBrowser = () => typeof document !== 'undefined' && typeof document.documentElement !== 'undefined';
const emit = () => { if (inBrowser() && typeof Event === 'function') document.dispatchEvent(new Event('noc:invalidate')); };

export const version = () => ver;
export const getPref = (name) => hosts[name] || {};
export const allPrefs = () => hosts;

// Name shown for a host: the user's label, else the real name.
export function displayName(name) {
  const l = hosts[name] && hosts[name].label;
  return l || name;
}

// Hex colours get stable CSS variables --hu-0.. (by sorted host name); palette slots map to --sN.
const hexNames = () => Object.keys(hosts).filter((n) => HEX.test(hosts[n].color || '')).sort();
export function customColorVar(name) {
  const c = hosts[name] && hosts[name].color;
  if (!c) return '';
  if (SLOTS.includes(c)) return '--' + c;
  if (HEX.test(c)) return '--hu-' + hexNames().indexOf(name);
  return '';
}
export const customColorValue = (name) => {
  const c = hosts[name] && hosts[name].color;
  return c && HEX.test(c) ? c.toLowerCase() : '';
};

function paint() {
  if (!inBrowser()) return;
  let el = document.getElementById('host-prefs-style');
  if (!el) {
    el = document.createElement('style');
    el.id = 'host-prefs-style';
    document.head.appendChild(el);
  }
  el.textContent = ':root{' + hexNames().map((n, i) => '--hu-' + i + ':' + hosts[n].color.toLowerCase() + ';').join('') + '}';
}

// Accept a hub document (or the cache); unknown/invalid entries are dropped.
export function normalize(doc) {
  const out = {};
  const src = doc && doc.hosts && typeof doc.hosts === 'object' ? doc.hosts : {};
  for (const [n, p] of Object.entries(src)) {
    if (!p || typeof p !== 'object') continue;
    const o = {};
    if (typeof p.label === 'string' && p.label.trim()) o.label = p.label.trim().slice(0, MAX_LABEL);
    if (typeof p.color === 'string' && (SLOTS.includes(p.color) || HEX.test(p.color))) o.color = p.color.toLowerCase();
    if (o.label || o.color) out[n] = o;
  }
  return out;
}

export function setDoc(doc, { quiet = false } = {}) {
  const next = normalize(doc);
  if (JSON.stringify(next) === JSON.stringify(hosts)) return false;
  hosts = next;
  ver++;
  paint();
  try { if (typeof localStorage !== 'undefined') localStorage.setItem(CACHE_KEY, JSON.stringify({ version: 1, hosts })); } catch { /* storage unavailable */ }
  if (!quiet) emit();
  return true;
}

export function readCache() {
  try {
    const v = typeof localStorage !== 'undefined' ? localStorage.getItem(CACHE_KEY) : null;
    if (v) setDoc(JSON.parse(v), { quiet: true });
  } catch { /* ignore a bad cache */ }
}

export async function loadPrefs() {
  try {
    const r = await fetch('/api/ui/hosts', { cache: 'no-store' });
    if (r.ok) setDoc(await r.json());
  } catch { /* hub unreachable: keep the cached preferences */ }
}

// Merge `patch` ({label?, color?}; '' or null clears a field) into one host and save.
// Returns '' on success or an error text key.
export async function savePref(name, patch) {
  const next = { ...hosts };
  const cur = { ...(next[name] || {}) };
  for (const k of ['label', 'color']) {
    if (!(k in patch)) continue;
    if (patch[k]) cur[k] = patch[k]; else delete cur[k];
  }
  if (cur.label || cur.color) next[name] = cur; else delete next[name];
  const doc = { version: 1, hosts: next };
  const before = hosts;
  setDoc(doc); // optimistic: the whole UI follows at once
  try {
    const r = await fetch('/api/ui/hosts', {
      method: 'PUT', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' },
      body: JSON.stringify(doc),
    });
    if (r.status === 401) { location.href = '/login'; return ''; }
    if (r.ok) { setDoc(await r.json()); return ''; }
    setDoc({ version: 1, hosts: before });
    return r.status === 404 ? 'hostlegend.err.disabled' : 'hostlegend.err.http';
  } catch {
    setDoc({ version: 1, hosts: before });
    return 'hostlegend.err.net';
  }
}

export function resetForTest() { hosts = {}; ver = 0; }
