// Alert wording for the pages of this module set: {title, detail} in the viewer's language.
// Uses alertText() of lib/alerts.js when that module exports it, else the hub's English text.
import * as A from './alerts.js';

export function alertWords(a, helper = A.alertText) {
  const x = a || {};
  const own = { title: x.title || x.id || '', detail: x.detail || '' };
  if (typeof helper !== 'function' || !x.code) return own;
  try {
    const r = helper(x);
    if (typeof r === 'string') return { title: r || own.title, detail: own.detail };
    if (r && typeof r === 'object') return { title: r.title || own.title, detail: r.detail ?? own.detail };
  } catch { /* unknown shape: keep the hub's text */ }
  return own;
}
