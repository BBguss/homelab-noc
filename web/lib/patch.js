// DOM patching for page re-renders (browser only; see the page contract in app.js).
// - [data-keep="<id>"] nodes survive: moved from the old DOM into the new placeholder with the same id.
//   A kept node whose placeholder is missing in one render is parked and reattached when it returns.
//   Nested data-keep is not supported: placeholders that end up detached are skipped.
// - <details data-key> keep the user's open/closed state.
// - Focus is restored by identity (id, data-key, data-go, data-keep anchor + structural path), without
//   scrolling, together with the value and text selection of a focused input/textarea. Scroll is kept:
//   the window's, and that of scrolled boxes inside the page (SCROLLERS), matched by identity anchor +
//   path, or by their index among the page's scroll boxes when no anchor is above them.
// - The caller defers patches while text is selected inside the page, for at most SELECTION_HOLD_MS.

const ANCHORS = ['id', 'data-keep', 'data-key', 'data-go'];
const cssStr = (v) => '"' + String(v).replace(/["\\]/g, '\\$&') + '"';

// Describe `node` as an anchor (nearest ancestor-or-self with an identity attribute) plus a
// path of [tag, index-among-same-tag-siblings] steps from the anchor down to the node.
function identify(node, root) {
  const path = [];
  let n = node;
  while (n && n !== root) {
    for (const a of ANCHORS) {
      const v = n.getAttribute(a);
      if (v !== null && v !== '') return { sel: a === 'id' ? '#' + CSS.escape(v) : `[${a}=${cssStr(v)}]`, path, tag: node.tagName, text: node.textContent };
    }
    const p = n.parentElement;
    if (!p) return null;
    const same = [...p.children].filter((c) => c.tagName === n.tagName);
    path.unshift([n.tagName, same.indexOf(n)]);
    n = p;
  }
  return { sel: null, path, tag: node.tagName, text: node.textContent };
}

function resolve(id, root) {
  let n = id.sel ? root.querySelector(id.sel) : root;
  for (const [tag, i] of id.path) {
    if (!n) return null;
    n = [...n.children].filter((c) => c.tagName === tag)[i];
  }
  if (!n || n.tagName !== id.tag) return null;
  // Without an identity anchor a structural path is fragile: require the same text too.
  if (!id.sel && n.textContent !== id.text) return null;
  return n;
}

// Elements that scroll on their own inside a page (horizontally scrolling tables, long commands).
export const SCROLLERS = '.tbl-wrap, .cmd code, [data-scroll]';

function saveScroll(el) {
  const out = [];
  const all = [...el.querySelectorAll(SCROLLERS)];
  all.forEach((n, i) => {
    if (!n.scrollLeft && !n.scrollTop) return;
    if (n.closest('[data-keep]')) return; // moved intact by the patch
    const id = identify(n, el);
    out.push({ id: id && id.sel ? id : null, i, left: n.scrollLeft, top: n.scrollTop });
  });
  return out;
}
function restoreScroll(el, saved) {
  if (!saved.length) return;
  const all = [...el.querySelectorAll(SCROLLERS)];
  for (const s of saved) {
    const n = s.id ? resolve(s.id, el) : all[s.i];
    if (!n) continue;
    if (n.scrollLeft !== s.left) n.scrollLeft = s.left;
    if (n.scrollTop !== s.top) n.scrollTop = s.top;
  }
}

function saveSel(el) {
  try {
    if (typeof el.selectionStart === 'number') return [el.selectionStart, el.selectionEnd, el.selectionDirection];
  } catch { /* input types without selection */ }
  return null;
}
function restoreSel(el, sel) {
  if (!sel) return;
  try { el.setSelectionRange(sel[0], sel[1], sel[2] || 'none'); } catch { /* not a text control */ }
}

// How long a re-render may wait for the user's text selection inside #page; after that the page
// is patched anyway (the selection may be lost) so a forgotten selection cannot freeze the view.
export const SELECTION_HOLD_MS = 15000;

// selecting: is a selection inside #page now; since: when the current hold began (0 = none).
// Returns whether to keep holding and the hold start to remember.
export function selectionHold(selecting, since, now) {
  if (!selecting) return { hold: false, since: 0 };
  if (!since) return { hold: true, since: now };
  if (now - since < SELECTION_HOLD_MS) return { hold: true, since };
  return { hold: false, since: 0 };
}

// Delay for the timer that ends a hold which began at `since`: just past the cap, so the re-render
// it schedules sees selectionHold(...).hold === false.
export function holdDelay(since, now) {
  return Math.max(0, SELECTION_HOLD_MS - (now - since)) + 1;
}

export function createPatcher() {
  let parked = new Map();
  return {
    reset() { parked = new Map(); },
    patch(el, html) {
      const keep = new Map(parked);
      for (const n of el.querySelectorAll('[data-keep]')) keep.set(n.getAttribute('data-keep'), n);
      const open = new Map();
      for (const d of el.querySelectorAll('details[data-key]')) open.set(d.getAttribute('data-key'), d.open);

      const active = document.activeElement;
      const inside = active && active !== el && el.contains(active);
      const kept = inside && active.closest('[data-keep]');
      const ident = inside && !kept ? identify(active, el) : null;
      const sel = inside ? saveSel(active) : null;
      // What the user is typing wins over the (possibly lagging) value in the new markup.
      const val = inside && !kept && sel && 'value' in active ? active.value : null;
      const sx = window.scrollX, sy = window.scrollY;
      const boxes = saveScroll(el);

      el.innerHTML = html;

      const used = new Set();
      for (const ph of el.querySelectorAll('[data-keep]')) {
        if (!el.contains(ph)) continue; // inside a replaced placeholder (nested data-keep)
        const k = ph.getAttribute('data-keep');
        const old = keep.get(k);
        if (old && old !== ph) { ph.replaceWith(old); used.add(k); }
      }
      parked = new Map();
      for (const [k, n] of keep) if (!used.has(k) && !el.contains(n)) parked.set(k, n);

      for (const d of el.querySelectorAll('details[data-key]')) {
        const k = d.getAttribute('data-key');
        if (open.has(k) && d.open !== open.get(k)) d.open = open.get(k);
      }

      if (inside) {
        const target = kept ? (el.contains(active) ? active : null) : resolve(ident, el);
        if (target && document.activeElement !== target) {
          if (val !== null && 'value' in target && target.value !== val) target.value = val;
          target.focus({ preventScroll: true });
          restoreSel(target, sel);
        }
      }
      restoreScroll(el, boxes);
      if (window.scrollX !== sx || window.scrollY !== sy) window.scrollTo(sx, sy);
    },
  };
}
