// Maintenance windows: the bar above every page, the host page section, the list on the Alerts
// page, the start buttons and the start dialog. One delegated listener (installMaint, called by
// app.js) serves every [data-maint-start="<host or ''>"] and [data-maint-end="<host>"] button.
import { h } from '../lib/dom.js';
import { t, dur } from '../lib/i18n.js';
import { hosts } from '../lib/store.js';
import { getJson, postJson } from '../lib/api.js';
import { whenText } from '../lib/liveness.js';
import { windows, windowOf, minutesOf, DURATIONS } from '../lib/maint.js';
import { hostTag, hostColor } from './ui.js';
import { icon } from './icons.js';

let list = null;        // the hub's windows, null until loaded
let supported = null;   // null = not asked yet, false = the hub has no maintenance
const ending = new Set();
const errs = new Map(); // host -> error text of a failed "End now"

export const maintSupported = () => supported === true;
/** For tests. */
export function _set(l, ok = true) { list = l; supported = ok; ending.clear(); errs.clear(); }

const invalidate = () => { if (typeof document !== 'undefined') document.dispatchEvent(new Event('noc:invalidate')); };
const left = (state, m) => t('mnt.left', { d: dur(Math.max(0, m.until - state.now)) });
const until = (state, m) => t('mnt.until', { at: whenText(m.until, state.now) });
const endBtn = (m) => h`<button type="button" class="btn sm" data-maint-end="${m.host}" data-key="me-${m.host}"${ending.has(m.host) ? h` disabled aria-busy="true"` : ''} aria-label="${t('mnt.end.aria', { host: m.host })}">${t('mnt.end')}</button>`;
const errLine = (m) => (errs.has(m.host) ? h`<span class="ack-err" role="alert">${errs.get(m.host)}</span>` : '');

/** Windows running now (Daily report). */
export const maintWindows = (state) => windows(state, list);

/** Start button; '' while the hub is known not to support maintenance, or the host is in one. */
export function maintButton(state, host = '', cls = 'btn sm') {
  if (!maintSupported() || (host && windowOf(state, list, host))) return '';
  return h`<button type="button" class="${cls} mnt-start" data-maint-start="${host}" data-key="ms-${host}">${icon('tool', 14)}${t(host ? 'mnt.start' : 'mnt.start.any')}</button>`;
}

/** Small chip for a host card. */
export function maintChip(state, host) {
  const m = windowOf(state, list, host);
  return m ? h`<span class="sev info mnt-chip" title="${until(state, m)}">${t('mnt.chip')} · ${left(state, m)}</span>` : '';
}

/** Above every page; `except` = the host whose own page is open (it shows the full banner). */
export function maintBar(state, except = '') {
  const ws = windows(state, list).filter((m) => m.host !== except);
  if (!ws.length) return '';
  return h`<div class="mnt-bar">${icon('tool', 14)}<b>${t('mnt.bar')}</b>${ws.map((m) => h`<a href="#host/${encodeURIComponent(m.host)}">${hostTag(m.host, hostColor(state, m.host))}<span class="num">${left(state, m)}</span></a>`)}</div>`;
}

/** Host page banner. */
export function maintBanner(state, host) {
  const m = windowOf(state, list, host);
  if (!m) return '';
  return h`<section class="card pad mnt-banner" data-key="mnt-banner"><div class="mnt-h"><b>${icon('tool')} ${t('mnt.banner', { host })}</b><span class="mnt-left num">${left(state, m)}</span></div>
    <p>${m.reason ? h`<q>${m.reason}</q> · ` : ''}${t('mnt.by', { by: m.by || '?', at: whenText(m.since, state.now) })} · ${until(state, m)}</p>
    <p class="muted">${t('mnt.explain.short')} ${t('mnt.explain.end')}</p><div class="row-btns">${endBtn(m)}</div>${errLine(m)}</section>`;
}

/** Alerts page section. */
export function maintSection(state) {
  if (!maintSupported()) return '';
  const ws = windows(state, list);
  return h`<section class="card pad" data-key="mnt-list"><h2 class="sec">${t('mnt.title')}${ws.length ? h` <span class="r">${String(ws.length)}</span>` : ''}</h2>
    <p class="muted sec-sub">${t('mnt.explain')}</p>
    ${ws.length ? h`<div class="mnt-rows">${ws.map((m) => h`<div class="mnt-row" data-key="mr-${m.host}"><span class="mnt-who">${hostTag(m.host, hostColor(state, m.host))}<b class="num">${left(state, m)}</b></span>
      <span class="mnt-why">${m.reason || h`<span class="muted">${t('mnt.noreason')}</span>`}<br><span class="muted">${t('mnt.by', { by: m.by || '?', at: whenText(m.since, state.now) })} · ${until(state, m)}</span></span>${endBtn(m)}${errLine(m)}</div>`)}</div>`
    : h`<p class="muted" style="margin:0">${t('mnt.none')}</p>`}
    <div class="row-btns">${maintButton(state, '', 'btn')}</div></section>`;
}

/** Dialog markup (exported for tests). */
export function startForm(names, host) {
  const opt = (v, label, on) => h`<label class="mnt-opt"><input type="radio" name="len" value="${v}"${on ? h` checked` : ''}><span>${label}</span></label>`;
  return h`<form class="cfg-dlg-f" novalidate><h2 id="mnt-dlg-t">${t('mnt.dlg.title')}</h2>
    <p class="muted cfg-small">${t('mnt.explain.short')} ${t('mnt.explain.end')}</p>
    <label class="field"><span>${t('col.host')}</span><select name="host">${names.map((n) => h`<option value="${n}"${n === host ? h` selected` : ''}>${n}</option>`)}</select></label>
    <fieldset class="mnt-len"><legend>${t('mnt.dlg.len')}</legend><div class="mnt-opts">${DURATIONS.map((m) => opt(String(m), t('mnt.len.' + m), m === 60))}${opt('custom', t('mnt.len.custom'), false)}</div>
      <div class="mnt-custom" hidden><input type="number" name="n" min="1" step="1" inputmode="numeric" value="2" aria-label="${t('mnt.dlg.n')}"><select name="unit" aria-label="${t('mnt.dlg.unit')}"><option value="m">${t('mnt.unit.m')}</option><option value="h" selected>${t('mnt.unit.h')}</option><option value="d">${t('mnt.unit.d')}</option></select></div></fieldset>
    <label class="field"><span>${t('mnt.dlg.reason')}</span><input type="text" name="reason" maxlength="200" autocomplete="off" placeholder="${t('mnt.dlg.reason.ph')}"></label>
    <p class="msg err" data-msg role="alert"></p>
    <div class="row-btns"><button type="button" class="btn" data-mnt-cancel>${t('cfg.cancel')}</button><button type="submit" class="btn pri">${t('mnt.dlg.go')}</button></div></form>`;
}

const failText = (r) => t('mnt.err.failed', { why: r.msg || r.status || t('mnt.err.net') });

export function installMaint(store, doc = document) {
  let dlg = null;
  let asked = 0;
  async function load() {
    asked = Date.now();
    const r = await getJson('/api/maintenance');
    if (r.data) { list = Array.isArray(r.data) ? r.data : []; supported = true; } else if (r.err === 'old') { list = null; supported = false; } else return;
    invalidate();
  }
  // The windows also change from other browsers and when they run out.
  store.subscribe((_s, a) => {
    if (a.type === 'event' && String((a.ev && a.ev.code) || '').startsWith('maint.')) load();
    else if (a.type === 'snapshot' && Date.now() - asked > 5000) load();
  });
  async function end(host) {
    if (ending.has(host)) return;
    ending.add(host); errs.delete(host); invalidate();
    const r = await postJson('/api/maintenance/end', { host });
    ending.delete(host);
    if (!r.data) errs.set(host, failText(r));
    await load();
    invalidate();
  }
  function open(host) {
    if (!dlg) {
      dlg = doc.createElement('dialog');
      dlg.className = 'cfg-dlg';
      dlg.setAttribute('aria-labelledby', 'mnt-dlg-t');
      doc.body.appendChild(dlg);
      dlg.addEventListener('change', () => {
        const f = dlg.querySelector('form');
        dlg.querySelector('.mnt-custom').hidden = f.elements.len.value !== 'custom';
      });
      dlg.addEventListener('click', (e) => { if (e.target.closest('[data-mnt-cancel]')) dlg.close(); });
      dlg.addEventListener('submit', (e) => { e.preventDefault(); submit(e.target); });
    }
    const state = store.get();
    const names = hosts(state).map((x) => x.name).filter((n) => n === host || !windowOf(state, list, n));
    if (!names.length) return;
    dlg.innerHTML = String(startForm(names, host || names[0]));
    dlg.showModal();
    dlg.querySelector(host ? 'input[name=len]:checked' : 'select[name=host]').focus();
  }
  async function submit(f) {
    const say = (x) => { dlg.querySelector('[data-msg]').textContent = x; };
    const v = f.elements;
    const m = minutesOf(v.len.value, v.n.value, v.unit.value);
    if (m.err) { say(t(m.err)); v.n.focus(); return; }
    const go = f.querySelector('[type=submit]');
    go.disabled = true; say('');
    const r = await postJson('/api/maintenance', { host: v.host.value, minutes: m.minutes, reason: v.reason.value.trim() });
    go.disabled = false;
    if (!r.data) { say(failText(r)); return; }
    list = [...(list || []).filter((x) => x.host !== r.data.host), r.data];
    dlg.close();
    invalidate();
    load();
  }
  doc.addEventListener('click', (e) => {
    const b = e.target instanceof Element ? e.target.closest('[data-maint-start], [data-maint-end]') : null;
    if (!b || b.disabled) return;
    e.preventDefault();
    if (b.hasAttribute('data-maint-end')) end(b.getAttribute('data-maint-end')); else open(b.getAttribute('data-maint-start'));
  });
  return { load };
}
