// Incident: one alert occurrence on a single time axis with everything logged around it, who
// acknowledged it, and the host's measurements when the in-memory history still covers it.
// #incident?id=<alert id>&ts=<ms while it was active>
import { h } from '../lib/dom.js';
import { t, eventMsg, dur } from '../lib/i18n.js';
import { hhmm, hhmmss, day, dash } from '../lib/fmt.js';
import { href } from '../lib/router.js';
import { getJson } from '../lib/api.js';
import { whenText } from '../lib/liveness.js';
import { ackLabel, ackControls } from '../components/ackctl.js';
import { incidentView, chartsFor, coverage } from '../lib/incident.js';
import { createChart, CHART_DEFS } from '../components/chart.js';
import { hostTag, hostColor, sevPill, evPill, isRecovery } from '../components/ui.js';
import { icon } from '../components/icons.js';

const REFRESH_MS = 20_000;
let res = { key: '', r: null };
let only = false; // show only alert steps
const keyOf = (p) => (p.id || '') + '|' + (p.ts || '');
/** For tests. */
export const _set = (p, r) => { res = { key: keyOf(p), r }; only = false; };

const viewOf = (state, params) => (res.key === keyOf(params) && res.r && res.r.data ? incidentView(res.r.data, state.now || Date.now()) : null);

export const title = () => t('page.incident');

const back = () => h`<a class="inc-back" href="#alerts">${icon('arrow-left', 14)}${t('inc.back')}</a>`;
const fact = (k, v, d) => h`<div class="hwkv"><span class="k">${k}</span><span class="v">${v}</span>${d ? h`<span class="d">${d}</span>` : ''}</div>`;

// "+3 m" / "-40 s" from the moment the alert was raised.
function offset(ts, start) {
  const d = ts - start;
  if (!start || Math.abs(d) < 1000) return '';
  return (d < 0 ? '−' : '+') + dur(Math.abs(d));
}

function rowsOf(state, v) {
  const rows = only ? v.rows.filter((r) => r.i.kind === 'alert') : v.rows;
  let d = '';
  return rows.map((r) => {
    const i = r.i;
    const nd = day(i.ts);
    const sep = nd !== d ? h`<li class="inc-day">${nd}</li>` : '';
    d = nd;
    const lv = isRecovery(i) ? 'ok' : i.sev;
    return h`${sep}<li class="inc-i ${lv}${r.mine ? ' mine' : ''}${r.other ? ' other' : ''}"><span class="t num" title="${nd} ${hhmmss(i.ts)}">${hhmmss(i.ts)}<small>${offset(i.ts, v.start)}</small></span><span class="p" aria-hidden="true"></span>
      <span class="m">${hostTag(i.host, hostColor(state, i.host))} ${i.kind === 'alert' ? evPill(i) : ''} ${eventMsg(i) || i.code || dash}${r.n > 1 ? h` <span class="cnt num" title="${t('alerts.repeat', { n: r.n })}">×${String(r.n)}</span>` : ''}${i.maintenance ? h` <span class="sev info">${t('mnt.chip')}</span>` : ''}</span></li>`;
  });
}

function charts(state, v) {
  const host = Object.hasOwn(state.hosts, v.alert.host) ? state.hosts[v.alert.host] : null;
  const cov = coverage(host, v.from, v.to, v.start);
  if (cov === 'none') return h`<p class="muted cfg-small inc-nohist">${t('inc.nohist')}</p>`;
  return h`${cov === 'part' ? h`<p class="muted cfg-small">${t('inc.parthist', { at: whenText(host.hist.ts[0], state.now) })}</p>` : ''}
    <div class="charts">${chartsFor(v.alert, host).map((m) => h`<figure class="ch"><figcaption>${t('chart.title.' + CHART_DEFS[m].metric)}<span class="u">${t('inc.shade')}</span></figcaption><div data-keep="ich-${m}"></div></figure>`)}</div>`;
}

export function render(state, params = {}) {
  if (!params.id) return h`${back()}<div class="card pad"><p style="margin:0">${t('inc.noid')}</p></div>`;
  const r = res.key === keyOf(params) ? res.r : null;
  if (!r) return h`${back()}<div class="card empty" role="status">${t('inc.loading')}</div>`;
  if (!r.data) return h`${back()}<div class="card pad"><p class="note warn" role="alert">${t({ old: 'inc.old', missing: 'inc.missing' }[r.err] || 'inc.err')}</p></div>`;
  const v = viewOf(state, params);
  const now = state.now || Date.now();
  const live = v.status === 'active' ? (state.alerts || []).find((a) => a.id === v.alert.id) : null;
  const lastAck = v.acks[v.acks.length - 1];
  const ack = live && live.ack;
  const ackTxt = ack ? (ack.mode === 'ack' && ack.at ? t('inc.ackby', { by: ack.by || '?', at: whenText(ack.at, now) }) : ackLabel(ack, now)) : lastAck ? t('inc.ackby', { by: lastAck.by || '?', at: whenText(lastAck.ts, now) }) : t('inc.noack');
  return h`${back()}
  <section class="card pad inc-top" data-key="inc-top"><div class="inc-h">${sevPill(v.alert.sev)}<span class="sev ${v.status === 'cleared' ? 'good' : v.status === 'active' ? 'crit' : 'muted'}">${t('inc.st.' + v.status)}</span>${hostTag(v.alert.host, hostColor(state, v.alert.host))}</div>
    <h2 class="inc-t">${v.words.title}</h2>${v.words.detail ? h`<p class="inc-d">${v.words.detail}</p>` : ''}
    <div class="hwsum inc-facts">
      ${fact(t('inc.start'), v.start ? whenText(v.start, now) : dash)}
      ${fact(t('inc.end'), v.status === 'cleared' ? whenText(v.end, now) : t(v.status === 'active' ? 'alerts.still' : 'inc.unknown'))}
      ${fact(t('col.duration'), v.dur === null ? dash : dur(v.dur), v.status === 'active' ? t('inc.sofar') : '')}
      ${fact(t('inc.ack'), ackTxt)}
    </div>
    ${live ? ackControls(state, live, { full: true, timeline: false }) : ''}
    <div class="row-btns"><a class="btn sm" href="${href('host', { name: v.alert.host })}">${t('insp.open_host')}</a><a class="btn sm" href="${href('events', { host: v.alert.host, day: v.start ? day(v.start) : '' })}">${t('insp.host_events')}</a></div></section>
  <section class="card pad" data-key="inc-charts"><h2 class="sec">${t('inc.charts')}</h2>${charts(state, v)}</section>
  <section class="card pad" data-key="inc-tl"><h2 class="sec"><span>${t('alerts.timeline')}</span><span class="seg" role="group" aria-label="${t('inc.show')}"><button type="button" data-inc-only="0" data-key="io-0" class="${only ? '' : 'on'}" aria-pressed="${only ? 'false' : 'true'}">${t('inc.all')}</button><button type="button" data-inc-only="1" data-key="io-1" class="${only ? 'on' : ''}" aria-pressed="${only ? 'true' : 'false'}">${t('inc.only')}</button></span></h2>
    <p class="muted sec-sub">${t('inc.window', { from: whenText(v.from, now), to: hhmm(v.to) })}${v.others.length ? ' ' + t('inc.others') : ''}</p>
    ${v.truncated ? h`<p class="note info">${t('inc.truncated', { n: v.count })}</p>` : ''}
    <ol class="inc-tl">${rowsOf(state, v)}</ol></section>`;
}

export function mount(root, state, params = {}) {
  let cur = state, alive = true, timer = 0;
  const charted = {};
  only = false;
  const win = (v) => ({ from: v.from, to: v.status === 'active' ? Math.max(v.to, cur.now || 0) : v.to, start: v.start, end: v.end || 0 });
  const ensure = () => {
    const v = viewOf(cur, params);
    for (const [m, c] of Object.entries(charted)) {
      if (!v || !root.querySelector(`[data-keep="ich-${m}"]`)) { c.destroy(); delete charted[m]; } else if (v.status === 'active') c.update(cur, 0, win(v));
    }
    if (!v) return;
    for (const el of root.querySelectorAll('[data-keep^="ich-"]')) {
      const m = el.getAttribute('data-keep').slice(4);
      if (!charted[m]) charted[m] = createChart(el, { metric: CHART_DEFS[m].metric, rangeS: 0, state: cur, host: v.alert.host, win: win(v) });
    }
  };
  async function load() {
    clearTimeout(timer);
    if (!params.id) return;
    const r = await getJson('/api/incident?id=' + encodeURIComponent(params.id) + (params.ts ? '&ts=' + encodeURIComponent(params.ts) : ''));
    if (!alive) return;
    if (r.data || res.key !== keyOf(params) || !res.r || !res.r.data) res = { key: keyOf(params), r };
    document.dispatchEvent(new Event('noc:invalidate'));
    const v = viewOf(cur, params);
    // Keep up while it runs, and for the minutes after the clear that belong to the window.
    if (r.err === 'net' || (v && (v.status === 'active' || (cur.now || 0) < v.end + 5 * 60_000))) timer = setTimeout(load, REFRESH_MS);
  }
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('[data-inc-only]');
    if (!b) return;
    only = b.getAttribute('data-inc-only') === '1';
    document.dispatchEvent(new Event('noc:invalidate'));
  };
  root.addEventListener('click', onClick);
  ensure();
  load();
  return {
    update(s) { cur = s; ensure(); },
    destroy() { alive = false; clearTimeout(timer); root.removeEventListener('click', onClick); for (const c of Object.values(charted)) c.destroy(); },
  };
}
