// Legend editor: one row per host with its colour (5 palette slots or any colour) and label.
// Changes are saved to the hub and applied to every host tag, chart legend and log dot at once.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hosts } from '../lib/store.js';
import { hostColor } from './ui.js';
import { liveness } from '../lib/liveness.js';
import { offChip } from './offline.js';
import { getPref, customColorValue, savePref, SLOTS, MAX_LABEL, HEX } from '../lib/hostprefs.js';

const swatch = (name, slot, on) => h`<button type="button" class="hl-sw${on ? ' on' : ''}" data-hl="slot" data-host="${name}" data-slot="${slot}" style="--hc:var(--${slot})" aria-pressed="${on ? 'true' : 'false'}" aria-label="${t('hostlegend.slot', { n: slot.slice(1) })}"></button>`;

export function legendEditor(state) {
  const hs = hosts(state);
  if (!hs.length) return '';
  return h`<section class="card pad hlegend" data-key="hlegend"><h2 class="sec">${t('hostlegend.title')}</h2>
    <p class="muted hl-sub">${t('hostlegend.sub')}</p>
    ${hs.map((x) => {
      const n = x.name;
      const p = getPref(n);
      const cur = hostColor(state, n);
      const hex = customColorValue(n);
      return h`<div class="hl-row" data-key="hl-${n}">
        <span><span class="htag hl-tag" style="--hc:var(${cur})"><span class="sw"></span><b class="mono">${n}</b></span>${offChip(liveness(state, x))}</span>
        <span class="hl-colors" role="group" aria-label="${t('hostlegend.color')}">
          ${SLOTS.map((s) => swatch(n, s, p.color === s || (!p.color && cur === '--' + s)))}
          <label class="hl-custom${hex ? ' on' : ''}" title="${t('hostlegend.custom')}"><input type="color" data-hl="hex" data-host="${n}" value="${hex || '#7c5ce0'}" aria-label="${t('hostlegend.custom')}"></label>
        </span>
        <input type="text" class="hl-label" data-hl="label" data-host="${n}" maxlength="${String(MAX_LABEL)}" value="${p.label || ''}" placeholder="${t('hostlegend.label.ph', { name: n })}" aria-label="${t('hostlegend.label')}">
        <button type="button" class="btn sm" data-hl="reset" data-host="${n}"${p.label || p.color ? '' : ' disabled'}>${t('hostlegend.reset')}</button>
      </div>`;
    })}
    <div class="hl-msg muted" id="hl-msg" role="status"></div></section>`;
}

// Wire the editor inside `root`. Returns a handle with destroy().
export function mountLegend(root) {
  const msg = (key) => { const m = root.querySelector('#hl-msg'); if (m) m.textContent = key ? t(key) : ''; };
  const save = async (host, patch) => { msg(await savePref(host, patch)); };
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('[data-hl]');
    if (!b || !root.contains(b)) return;
    const host = b.dataset.host;
    if (b.dataset.hl === 'slot') save(host, { color: b.dataset.slot });
    else if (b.dataset.hl === 'reset') save(host, { label: '', color: '' });
  };
  const onChange = (e) => {
    const i = e.target;
    if (!i.dataset || !i.dataset.hl) return;
    if (i.dataset.hl === 'hex') {
      if (HEX.test(i.value)) save(i.dataset.host, { color: i.value.toLowerCase() });
      i.blur(); // lets the held re-render run now that the dialog is closed
    }
    else if (i.dataset.hl === 'label') save(i.dataset.host, { label: i.value.trim() });
  };
  root.addEventListener('click', onClick);
  root.addEventListener('change', onChange);
  return { destroy() { root.removeEventListener('click', onClick); root.removeEventListener('change', onChange); } };
}
