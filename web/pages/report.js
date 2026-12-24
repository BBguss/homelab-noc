// Daily report: what needs action now, what broke, what recovered and which hosts were quiet on
// one day (GET /api/report?day=). Meant to be read in 20 seconds on a phone, and to print well.
import { h } from '../lib/dom.js';
import { t, dur, lang } from '../lib/i18n.js';
import { hhmm, todayOf } from '../lib/fmt.js';
import { href } from '../lib/router.js';
import { getJson } from '../lib/api.js';
import { alertWords } from '../lib/altext.js';
import { incidentHref } from '../lib/incident.js';
import { shiftDay, pickDay, reportView, actionAlert } from '../lib/report.js';
import { ackedAlerts } from '../lib/alerts.js';
import { hosts, isOnline } from '../lib/store.js';
import { maintWindows } from '../components/maint.js';
import { alertRow } from '../components/inspect.js';
import { hostTag, hostColor, sevMark } from '../components/ui.js';
import { icon } from '../components/icons.js';

const REFRESH_MS = 60_000;
const SHOWN = 6;
let res = { day: '', r: null }; // {day, r: getJson result | null while loading}
/** For tests. */
export const _set = (d, r) => { res = { day: d, r }; };

export const title = () => t('page.report');

const longDay = (d) => {
  try { return new Intl.DateTimeFormat(lang() === 'id' ? 'id-ID' : 'en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }).format(new Date(d + 'T12:00')); } catch { return d; }
};
const times = (x) => (x.times > 1 ? h` <span class="cnt num" title="${t('alerts.repeat', { n: x.times })}">×${String(x.times)}</span>` : '');

function line(state, x, kind) {
  const w = alertWords(x);
  const out = kind === 'rec' ? (typeof x.activeMs === 'number' ? t('alerts.lasted', { dur: dur(x.activeMs) }) : '')
    : x.still ? (x.acked ? t('rep.still_acked') : t('rep.still')) : x.back ? (x.activeMs !== null ? t('rep.back', { dur: dur(x.activeMs) }) : t('sev.ok')) : t('rep.gone');
  return h`<a class="rep-row" href="${incidentHref(x.id, x.ts)}" data-key="rep-${kind}-${x.id}"><span class="t num">${hhmm(x.ts)}</span><span class="m">${hostTag(x.host, hostColor(state, x.host))} <b>${w.title}</b>${times(x)}${kind === 'broke' && w.detail ? h`<span class="d muted">${w.detail}</span>` : ''}</span>
    <span class="o">${kind === 'rec' ? h`<span class="muted">${out}</span>` : h`${sevMark(x.sev)}<span class="${x.still && !x.acked ? 'crit' : 'muted'}">${out}</span>`}</span></a>`;
}

function listCard(state, list, kind, head, none, note) {
  const rest = list.slice(SHOWN);
  return h`<section class="card rep-card" data-key="rep-${kind}"><h2 class="sec">${head} <span class="r">${String(list.length)}</span></h2>
    ${note ? h`<p class="muted rep-note">${note}</p>` : ''}
    ${list.length ? h`<div class="rep-rows">${list.slice(0, SHOWN).map((x) => line(state, x, kind))}</div>` : h`<p class="muted rep-none">${none}</p>`}
    ${rest.length ? h`<details class="pl-more rep-more" data-key="rep-more-${kind}"><summary>${t('rep.more', { n: rest.length })}</summary><div class="rep-rows">${rest.map((x) => line(state, x, kind))}</div></details>` : ''}</section>`;
}

function bar(d, today) {
  const go = (to, label, ico, off) => (off ? h`<span class="btn rep-off" aria-disabled="true">${icon(ico, 14)}</span>` : h`<a class="btn" href="${href('report', { day: to === today ? '' : to })}" aria-label="${label}" title="${label}">${icon(ico, 14)}</a>`);
  return h`<div class="rep-bar" data-key="rep-bar">${go(shiftDay(d, -1), t('rep.prev'), 'arrow-left', false)}
    <label class="rep-date"><span class="vh">${t('rep.pick')}</span><input type="date" value="${d}" max="${today}" data-rep-day data-key="rep-day"></label>
    ${go(shiftDay(d, 1), t('rep.next'), 'arrow-right', d >= today)}
    ${d === today ? '' : h`<a class="btn" href="#report">${t('rep.today')}</a>`}
    <button type="button" class="btn rep-print" data-rep-print>${t('rep.print')}</button></div>`;
}

// The first thing to read: a number that is never better than what is known.
function verdict(state, v, shown) {
  const n = v.action.length;
  const now = state.now || Date.now();
  const mnt = maintWindows(state).map((m) => m.host);
  const silent = hosts(state).filter((x) => !isOnline(state, x) && !mnt.includes(x.name) && !v.action.some((a) => a.host === x.name));
  const handled = ackedAlerts(state).length;
  const but = [
    silent.length ? t('rep.but.silent', { hosts: silent.map((x) => x.name).join(', ') }) : '',
    handled ? t('rep.but.handled', { n: handled }) : '',
    mnt.length ? t('rep.but.maint', { hosts: mnt.join(', ') }) : '',
  ].filter(Boolean);
  const lv = v.action.some((a) => a.sev === 'crit') ? 'crit' : n ? 'warn' : silent.length ? 'warn' : 'good';
  const past = shown !== todayOf(state) ? h`<p class="rep-now"><b>${t('rep.now')}</b></p>` : '';
  return h`<section class="card rep-verdict ${lv}" data-key="rep-verdict">${past}<h2>${n ? t(n === 1 ? 'rep.act1' : 'rep.act', { n }) : t(silent.length ? 'rep.noact_but' : 'rep.noact')}</h2>
    <p>${n ? t('rep.act.sub') : t('rep.noact.sub')} ${t('rep.asof', { at: hhmm(now) })}</p>
    ${but.length ? h`<ul>${but.map((x) => h`<li>${x}</li>`)}</ul>` : ''}
    ${n ? h`<div class="arows">${v.action.map((x) => alertRow(state, actionAlert(state, x)))}</div>` : ''}</section>`;
}

export function render(state, params = {}) {
  const today = todayOf(state);
  const d = pickDay(params.day, today);
  const head = h`<p class="sub rep-sub">${t('page.report.sub')}</p>${bar(d, today)}<h2 class="rep-day">${longDay(d)}${d === today ? h` <span class="muted">· ${t('rep.sofar')}</span>` : ''}</h2>`;
  const r = res.day === d ? res.r : null;
  if (!r) return h`${head}<div class="card empty" role="status">${t('rep.loading')}</div>`;
  // No file for that day (before the hub ran, or already deleted): not an error, and not "quiet" either.
  if (r.err === 'missing') return h`${head}<div class="card pad"><p style="margin:0">${t(d === today ? 'rep.nodata.today' : 'rep.nodata')}</p></div>`;
  if (!r.data) return h`${head}<div class="card pad"><p class="note warn" role="alert">${t(r.err === 'old' ? 'rep.old' : 'rep.err')}</p></div>`;
  const v = reportView(r.data, state);
  const calm = !v.broke.length && !v.recovered.length;
  return h`${head}
  ${verdict(state, v, d)}
  ${calm ? h`<section class="card pad"><p style="margin:0">${t(d === today ? 'rep.calm.today' : 'rep.calm')}</p></section>` : h`<div class="g2 rep-cols">
    ${listCard(state, v.broke, 'broke', t('rep.broke'), t('rep.broke.none'), '')}
    ${listCard(state, v.recovered, 'rec', t('rep.recovered'), t('rep.recovered.none'), v.earlier ? t('rep.earlier', { n: v.earlier }) : '')}</div>`}
  <section class="card pad" data-key="rep-hosts"><h2 class="sec">${t('rep.hosts')}</h2>
    ${v.busy.length ? h`<div class="rep-hosts">${v.busy.map((x) => h`<a class="rep-host" href="${href('host', { name: x.host })}">${hostTag(x.host, hostColor(state, x.host))}<span class="${x.downMs > 0 ? 'crit' : 'muted'}">${x.downMs > 0 ? t('rep.down', { d: dur(x.downMs) }) : t('rep.up')}</span><span class="muted">${t('rep.counts', { a: x.raised, b: x.cleared })}</span></a>`)}</div>` : ''}
    <p class="rep-quiet"><b>${t('rep.quiet')}</b> ${v.quiet.length ? v.quiet.map((n) => hostTag(n, hostColor(state, n))) : h`<span class="muted">${t('rep.quiet.none')}</span>`}</p>
    <p class="muted cfg-small">${t('rep.quiet.sub')}</p></section>`;
}

export function mount(root, state, params = {}) {
  let cur = state, alive = true, timer = 0;
  const want = () => pickDay(params.day, todayOf(cur));
  async function load() {
    clearTimeout(timer);
    const d = want();
    const r = await getJson('/api/report?day=' + encodeURIComponent(d));
    if (!alive) return;
    // A failed refresh keeps the report on screen; a failed first load is shown.
    if (r.data || res.day !== d || !res.r || !res.r.data) res = { day: d, r };
    document.dispatchEvent(new Event('noc:invalidate'));
    if (d === todayOf(cur) || r.err === 'net') timer = setTimeout(load, REFRESH_MS);
  }
  const onChange = (e) => {
    if (!e.target.matches || !e.target.matches('[data-rep-day]') || !e.target.value) return;
    const d = pickDay(e.target.value, todayOf(cur));
    location.hash = href('report', { day: d === todayOf(cur) ? '' : d });
  };
  const onClick = (e) => {
    if (!e.target.closest || !e.target.closest('[data-rep-print]')) return;
    root.querySelectorAll('details.rep-more').forEach((x) => { x.open = true; }); // print everything
    globalThis.print();
  };
  root.addEventListener('change', onChange);
  root.addEventListener('click', onClick);
  load();
  return {
    update(s) { const before = todayOf(cur); cur = s; if (before !== todayOf(s) && !params.day) load(); },
    destroy() { alive = false; clearTimeout(timer); root.removeEventListener('change', onChange); root.removeEventListener('click', onClick); },
  };
}
