// HTML escaping helpers. No DOM access.
const MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export function esc(s) {
  if (s === null || s === undefined) return '';
  return String(s).replace(/[&<>"']/g, (c) => MAP[c]);
}
// Trusted HTML. Only instances of this module-private class bypass escaping.
class Raw {
  constructor(html) { this.html = html; }
  toString() { return this.html; }
}
export const raw = (html) => new Raw(String(html));
const one = (v) => {
  if (v === null || v === undefined || v === false) return '';
  if (Array.isArray(v)) return v.map(one).join('');
  if (v instanceof Raw) return v.html;
  return esc(v);
};
// Tagged template: escapes interpolations; returns trusted Raw so results nest without wrapping.
export function h(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += one(vals[i]) + strings[i + 1];
  return new Raw(out);
}
export const html = (x) => String(x);
