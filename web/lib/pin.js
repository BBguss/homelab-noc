// "Pin to Overview" buttons for pages that have a matching widget. State lives in this module
// (pages are re-rendered by innerHTML patching); one delegated click listener on the document.
// The widget registry is imported lazily: widgets import pages and pages import this module.
import { h } from './dom.js';
import { t } from './i18n.js';
import { L, readCache, loadLayout, addWidget, onBoard } from './layoutstore.js';

// page -> widget types it can pin (title key = the widget's i18n title).
export const PIN_MAP = {
  hardware: ['temps', 'hwdisks'],
  services: ['services'],
  security: ['security'],
  network: ['reach'],
  storage: ['disks'],
};
const TITLE = {
  temps: 'widget.temps.title', hwdisks: 'widget.hwdisks.title', services: 'widget.services.title',
  security: 'widget.security.title', reach: 'widget.reach.title', disks: 'widget.disks.title',
};

const pin = { reg: null, starting: false, busy: '', err: '', state: null };
const invalidate = () => { if (typeof document !== 'undefined') document.dispatchEvent(new Event('noc:invalidate')); };

async function start() {
  if (pin.starting) return;
  pin.starting = true;
  try {
    const { WIDGETS } = await import('../widgets/index.js');
    pin.reg = WIDGETS;
    if (!L.saved) L.saved = readCache(WIDGETS);
    if (!L.loaded) await loadLayout(WIDGETS);
  } catch (e) { console.error(e); }
  invalidate();
}

async function onClick(e) {
  const b = e.target.closest && e.target.closest('[data-pin]');
  if (!b || pin.busy || !pin.reg) return;
  const type = b.getAttribute('data-pin');
  pin.busy = type; pin.err = '';
  invalidate();
  const r = await addWidget(type, pin.reg, pin.state);
  if (!r.ok) pin.err = t(r.err, { msg: r.msg });
  pin.busy = '';
  invalidate();
}

let wired = false;
function wire() {
  if (wired || typeof document === 'undefined') return;
  wired = true;
  document.addEventListener('click', onClick);
  start();
}

// Header strip for `page` ('' when it has no widget or the layout is not known yet).
export function pinBar(page, state) {
  const types = PIN_MAP[page];
  if (!types) return '';
  pin.state = state || pin.state;
  wire();
  if (!pin.reg || (!L.loaded && !L.saved)) return '';
  const have = new Set(onBoard(pin.reg));
  const items = types.filter((x) => pin.reg.has(x)).map((x) => {
    const name = t(TITLE[x]);
    return have.has(x)
      ? h`<span class="pin on" data-key="pin-${x}">${t('pin.have', { name })}</span>`
      : h`<button type="button" class="btn sm pin" data-pin="${x}" data-key="pin-${x}"${pin.busy ? h` disabled` : ''}>${t(pin.busy === x ? 'pin.saving' : 'pin.add', { name })}</button>`;
  });
  if (!items.length) return '';
  return h`<div class="pinbar" data-key="pinbar">${items}${pin.err ? h`<span class="ov-err" role="alert">${pin.err}</span>` : ''}</div>`;
}

// Tests.
export function _setRegistry(reg) { pin.reg = reg; }
