// Tiny i18n: flat key -> string dictionaries, {name} interpolation, fallback en -> key.
import { dur as fdur, ago as fago } from './fmt.js';
import { actionSummary } from './actions.js';
import { alertText } from './alerttext.js';
const dicts = {};
let cur = 'en';

export function setDict(code, obj) { dicts[code] = obj; }
export function setLang(code) { cur = code; }
export function lang() { return cur; }

export async function loadLang(code) {
  for (const c of code === 'en' ? ['en'] : ['en', code]) {
    if (dicts[c]) continue;
    const r = await fetch('/i18n/' + c + '.json');
    if (!r.ok) throw new Error('i18n ' + c + ': ' + r.status);
    dicts[c] = await r.json();
  }
  cur = code;
}

/** Raw template of a key (current language, then English); undefined when there is none. */
export const tpl = (key) => (dicts[cur] && dicts[cur][key]) ?? (dicts.en && dicts.en[key]);

/** One versus many: "{n} {n|host|hosts}" picks the first word when param n is 1. */
export const plural = (s, p) => String(s).replace(/\{(\w+)\|([^|{}]*)\|([^|{}]*)\}/g, (_, k, one, many) => (String(p[k]) === '1' ? one : many));

export function t(key, params = {}) {
  const s = tpl(key);
  if (s === undefined) return key;
  return plural(s, params).replace(/\{(\w+)\}/g, (_, k) => (params[k] === undefined || params[k] === null ? '' : String(params[k])));
}

// Localised duration units for fmt.dur/ago; the wrappers below are what pages import.
export const units = () => ({ d: t('unit.d'), h: t('unit.h'), m: t('unit.m'), s: t('unit.s') });
export const dur = (ms) => fdur(ms, units());
export const ago = (tsMs, nowMs) => fago(tsMs, nowMs, units());

// English is the default. Indonesian only when the viewer chose it with the EN/ID switch
// (saveLang). Older builds picked Indonesian from navigator.language; a stored 'id' from before
// the LANG_V2 flag existed is reset to English once.
export const LANG_KEY = 'noc.lang';
export const LANG_V2 = 'noc.lang.v2';

export function pickLang({ storage } = {}) {
  try {
    const st = storage ?? localStorage;
    let v = st.getItem(LANG_KEY);
    if (st.getItem(LANG_V2) !== '1') {
      if (v === 'id') { st.removeItem(LANG_KEY); v = null; }
      st.setItem(LANG_V2, '1');
    }
    if (v === 'en' || v === 'id') return v;
  } catch { /* storage unavailable */ }
  return 'en';
}

/** Remember an explicit language choice (the EN/ID switch). */
export function saveLang(code, storage) {
  try {
    const st = storage ?? localStorage;
    st.setItem(LANG_KEY, code);
    st.setItem(LANG_V2, '1');
  } catch { /* storage unavailable: applies for this page view only */ }
}

export function applyDom(root) {
  for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = t(el.getAttribute('data-i18n'));
  for (const el of root.querySelectorAll('[data-i18n-title]')) el.title = t(el.getAttribute('data-i18n-title'));
}

// Plain text (callers must still escape). Params may live in ev.params or ev.fields.
// Falls back to ev.msg when the template needs a param the event does not carry.
export function eventMsg(ev) {
  if (!ev) return '';
  if (ev.code) {
    // OOM kill lines name the victim (classifier params proc/pid/rss).
    const key = ev.code === 'kernel.oom' && ev.params && ev.params.proc ? 'ev.kernel.oom_killed'
      : ev.code === 'maint.started' && ev.params && !ev.params.reason ? 'ev.maint.started_plain'
        : ev.code === 'maint.ended' && ev.params && ev.params.reason === 'manual' ? 'ev.maint.ended_manual'
          : ev.code === 'alert.suppressed' && !(Number(ev.params && ev.params.max_ms) > 0) ? 'ev.alert.suppressed_open' : 'ev.' + ev.code;
    const text = tpl(key);
    if (text !== undefined) {
      const p = { ...(ev.fields || {}), ...(ev.params || {}) };
      // Host-action audit events carry the action: summarise it in the viewer's language.
      if (ev.code.startsWith('action.') && typeof p.action === 'string') {
        try { p.summary = actionSummary(JSON.parse(p.action)); } catch { /* keep the hub's text */ }
      }
      for (const k of ['from_sev', 'to_sev']) {
        if (p[k] !== undefined && hasKey('sev.' + p[k])) p[k] = t('sev.' + p[k]);
      }
      // Alert acknowledgements: mode (ack|snooze|mute) and why it was lifted.
      if (ev.code === 'alert.acked' || ev.code === 'alert.unacked') {
        if (p.mode !== undefined && hasKey('ack.mode.' + p.mode)) p.mode = t('ack.mode.' + p.mode);
        if (p.reason !== undefined && hasKey('ack.reason.' + p.reason)) p.reason = t('ack.reason.' + p.reason);
      }
      if (ev.code === 'alert.suppressed') {
        p.why = hasKey('sup.' + p.reason) ? t('sup.' + p.reason) : p.reason;
        p.longest = dur(Number(p.max_ms) || 0);
      }
      // Alert changes: the alert's own text in the viewer's language (fields.acode + params).
      if (ev.code.startsWith('alert.') && p.acode) {
        const a = alertText(ev, { now: ev.ts || Date.now() });
        p.title = a.title;
        p.detail = a.detail;
      }
      const need = [...String(text).matchAll(/\{(\w+)\}/g)].map((m) => m[1]);
      if (need.every((k) => p[k] !== undefined && p[k] !== null)) return t(key, p);
    }
  }
  return ev.msg;
}

function hasKey(k) { return (dicts[cur] && k in dicts[cur]) || (dicts.en && k in dicts.en); }
