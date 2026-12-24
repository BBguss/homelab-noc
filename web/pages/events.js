// Events: filterable log (today = day file merged with live events, other days fetched); a row
// opens its detail in the inspector on the right (components/inspect.js).
import { h } from '../lib/dom.js';
import { t, eventMsg } from '../lib/i18n.js';
import { dash, hhmmss, todayOf } from '../lib/fmt.js';
import { href } from '../lib/router.js';
import { evPill, isRecovery, hostTag, hostColor, empty } from '../components/ui.js';
import { selCls, urg } from '../components/inspect.js';
import { hosts } from '../lib/store.js';
import { DAY_RE, getDay, loadDay, todayEvents } from '../lib/dayevents.js';

export const CATS = ['ssh', 'auth', 'kernel', 'nfs', 'audit', 'gpu', 'net', 'svc', 'docker', 'sys', 'alert'];
const SEVS = ['info', 'notice', 'warn', 'crit'];
const PAGE = 100;
// View state that is not in the URL: rows shown (Show more) and the frozen list while paused.
let limit = PAGE;
let frozen = null;

export const title = () => t('page.events');

export function filterEvents(evs, { host, sev, cat, q } = {}) {
  const min = SEVS.indexOf(sev);
  const needle = q ? String(q).toLowerCase() : '';
  const c = cat ? String(cat).toLowerCase() : '';
  return (evs || []).filter((e) => {
    if (host && e.host !== host) return false;
    if (min > 0 && SEVS.indexOf(e.sev) < min) return false;
    if (c && String(e.cat || '').toLowerCase() !== c) return false;
    if (needle) {
      const hay = [eventMsg(e), e.msg, e.host, e.cat, e.code].map((x) => String(x || '').toLowerCase());
      if (!hay.some((x) => x.includes(needle))) return false;
    }
    return true;
  });
}

const isToday = (state, params) => !params.day || params.day === todayOf(state);
const sourceFor = (state, params) => (isToday(state, params)
  ? { evs: todayEvents(state) }
  : getDay(params.day) || null);
const catLabel = (c) => { const k = 'cat.' + String(c || '').toLowerCase(); const v = t(k); return v === k ? String(c || dash) : v; };
const val = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));

function withParam(params, k, v) {
  const p = { ...params };
  if (v === '' || v === undefined || v === null) delete p[k]; else p[k] = v;
  return p;
}

function controls(state, params) {
  const today = todayOf(state);
  const hostNames = hosts(state).map((x) => x.name);
  if (params.host && !hostNames.includes(params.host)) hostNames.push(params.host);
  const sevOn = SEVS.includes(params.sev) ? params.sev : 'info';
  return h`<div class="filters" data-key="ev-filters">
    <input type="date" id="ev-day" data-key="ev-day" max="${today}" value="${DAY_RE.test(params.day || "") ? params.day : today}" aria-label="${t('events.day')}">
    <select id="ev-host" data-key="ev-host" aria-label="${t('events.filter.host')}"><option value="">${t('events.filter.all')} · ${t('events.filter.host')}</option>${hostNames.map((n) => h`<option value="${n}"${n === params.host ? h` selected` : ''}>${n}</option>`)}</select>
    <span class="seg" role="group" aria-label="${t('events.filter.sev')}">${SEVS.map((s) => h`<button type="button" data-key="ev-sev-${s}" data-sev="${s}" class="${s === sevOn ? 'on' : ''}">${t('sev.' + s)}</button>`)}</span>
    <select id="ev-cat" data-key="ev-cat" aria-label="${t('events.filter.cat')}"><option value="">${t('events.filter.all')} · ${t('events.filter.cat')}</option>${CATS.map((c) => h`<option value="${c}"${c === params.cat ? h` selected` : ''}>${catLabel(c)}</option>`)}</select>
    <input type="search" id="ev-q" data-key="ev-q" placeholder="${t('events.search')}" aria-label="${t('events.search')}" value="${params.q || ''}">
    <button type="button" class="btn${frozen ? ' on' : ''}" data-key="ev-pause" data-act="pause" aria-pressed="${frozen ? 'true' : 'false'}">${t(frozen ? 'events.resume' : 'events.pause')}</button>
    <button type="button" class="btn" data-key="ev-csv" data-act="csv">${t('events.csv')}</button>
  </div>`;
}

export function render(state, params = {}) {
  const src = sourceFor(state, params);
  let body;
  if (!src) body = h`<div class="empty">${t('events.loading')}</div>`;
  else if (src.errKey) body = h`<div class="empty">${t(src.errKey)}</div>`;
  else {
    const all = frozen || [...src.evs].sort((a, b) => b.ts - a.ts);
    const list = filterEvents(all, params);
    const shown = list.slice(0, limit);
    body = list.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.time')}</th><th>${t('col.severity')}</th><th>${t('col.host')}</th><th>${t('col.category')}</th><th>${t('col.message')}</th><th class="n">×</th></tr></thead><tbody>
      ${shown.map((e) => h`<tr class="selable${isRecovery(e) ? ' rec' : urg(e.sev)}${selCls('ev|' + e.id)}" data-sel="ev|${e.id}" data-key="ev-${e.id}" tabindex="0"><td class="t">${hhmmss(e.ts)}</td><td>${evPill(e)}</td><td>${hostTag(e.host, hostColor(state, e.host))}</td><td><span class="chip">${catLabel(e.cat)}</span></td><td class="msg">${eventMsg(e)}</td><td class="n">${e.count > 1 ? t('events.repeat', { n: e.count }) : ''}</td></tr>`)}
      </tbody></table></div>
      ${list.length > shown.length ? h`<div class="more"><span class="muted">${t('events.showing_of', { n: shown.length, m: list.length })}</span><button type="button" class="btn" data-key="ev-more" data-act="more">${t('events.more', { n: Math.min(PAGE, list.length - shown.length) })}</button></div>` : ''}` : empty('events.none');
  }
  return h`<p class="sub">${t('page.events.sub')}</p>
  <div class="card pad" style="display:grid;gap:10px">${controls(state, params)}${body}</div>`;
}

const csvCell = (v) => { const x = String(v === null || v === undefined ? '' : v); return /[",\n]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; };
export function toCsv(evs) {
  const head = ['time', 'severity', 'host', 'category', 'code', 'count', 'message'];
  const rows = evs.map((e) => [e.ts ? new Date(e.ts).toISOString() : '', e.sev, e.host, e.cat, e.code, e.count || 1, eventMsg(e)]);
  return [head, ...rows].map((r) => r.map(csvCell).join(',')).join('\n') + '\n';
}

export const paramUpdate = true;

export function mount(root, state, params) {
  let p = params;
  let cs = state;
  let timer = 0;
  let dead = false;
  const go = (next) => { location.hash = href('events', next); };
  // Today's file is kept loaded by the shell (lib/dayevents.js ensureToday); other days load here.
  const load = () => {
    const d = p.day;
    if (!d || d === todayOf(cs)) return;
    loadDay(d, { onDone: () => { if (!dead) document.dispatchEvent(new Event('noc:invalidate')); } });
  };
  const onChange = (e) => {
    const el = e.target;
    if (!el || !root.contains(el)) return;
    if (el.id === 'ev-day') {
      const v = el.value;
      const today = todayOf(cs);
      if (v === '') go(withParam(p, 'day', ''));
      else if (DAY_RE.test(v) && v >= '2000-01-01' && v <= today) go(withParam(p, 'day', v === today ? '' : v));
    } else if (el.id === 'ev-host') go(withParam(p, 'host', el.value));
    else if (el.id === 'ev-cat') go(withParam(p, 'cat', el.value));
  };
  const onInput = (e) => {
    const el = e.target;
    if (!el || el.id !== 'ev-q' || !root.contains(el)) return;
    clearTimeout(timer);
    timer = setTimeout(() => go(withParam(p, 'q', el.value)), 200);
  };
  const invalidate = () => document.dispatchEvent(new Event('noc:invalidate'));
  const current = () => { const src = sourceFor(cs, p); return src && src.evs ? [...src.evs].sort((a, b) => b.ts - a.ts) : []; };
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('button[data-sev]');
    if (b && root.contains(b)) { limit = PAGE; go(withParam(p, 'sev', b.getAttribute('data-sev') === 'info' ? '' : b.getAttribute('data-sev'))); return; }
    const a = e.target.closest && e.target.closest('button[data-act]');
    if (!a || !root.contains(a)) return;
    const act = a.getAttribute('data-act');
    if (act === 'more') { limit += PAGE; invalidate(); }
    else if (act === 'pause') { frozen = frozen ? null : current(); invalidate(); }
    else if (act === 'csv') {
      const blob = new Blob([toCsv(filterEvents(frozen || current(), p))], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url; link.download = 'noc-events-' + (p.day || todayOf(cs)) + '.csv';
      document.body.appendChild(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  };
  root.addEventListener('change', onChange);
  root.addEventListener('input', onInput);
  root.addEventListener('click', onClick);
  const sync = () => { load(); };
  sync();
  return {
    update(s2, p2) {
      cs = s2;
      if (p2) { if (p2.day !== p.day || p2.host !== p.host || p2.cat !== p.cat || p2.q !== p.q) { limit = PAGE; frozen = null; } p = p2; }
      sync();
    },
    destroy() {
      dead = true;
      limit = PAGE;
      frozen = null;
      clearTimeout(timer);
      root.removeEventListener('change', onChange);
      root.removeEventListener('input', onInput);
      root.removeEventListener('click', onClick);
    },
  };
}
