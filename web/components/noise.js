// "Noise" section of the Alerts page: which alerts ring most without anybody acting on them
// (GET /api/noise?days=7), with plain-language advice.
import { h } from '../lib/dom.js';
import { t, dur } from '../lib/i18n.js';
import { getJson } from '../lib/api.js';
import { alertWords } from '../lib/altext.js';
import { incidentHref } from '../lib/incident.js';
import { hostTag, hostColor } from './ui.js';
import { icon } from './icons.js';

const DAYS = 7;
const SHOWN = 5;
let res = null; // {data} | {err}
/** For tests. */
export const _set = (r) => { res = r; };

const ADVICE = ['flapping', 'short', 'never_acked', 'ok'];
const share = (r) => (r.raised > 0 ? Math.round((100 * (r.shortLived || 0)) / r.raised) : 0);

// A moment while the alert was active: from the hub, else from what the browser already has.
const seenAt = (state, r) => r.lastTs
  || ((state.alerts || []).find((a) => a.id === r.id) || {}).since
  || ((state.events || []).find((e) => e.code === 'alert.raised' && (e.fields || {}).alert === r.id) || {}).ts || 0;

function row(state, r) {
  const ts = seenAt(state, r);
  const adv = ADVICE.includes(r.advice) ? r.advice : 'ok';
  const score = Math.max(0, Math.min(100, Math.round(r.score || 0)));
  const ms = (v) => (typeof v === 'number' ? dur(v) : null);
  const med = ms(r.medianMs);
  return h`<div class="noi-row" data-key="noi-${r.id}">
    <div class="noi-s" title="${t('noi.score.tip')}"><b class="num">${String(score)}</b><i class="bar" style="--v:${String(score)}%"></i><span class="muted">${t('noi.score')}</span></div>
    <div class="noi-m"><div class="noi-t">${hostTag(r.host, hostColor(state, r.host))} <b>${alertWords(r).title}</b></div>
      <div class="muted noi-f">${t('noi.raised', { n: r.raised })} · ${t('noi.short', { p: share(r) })} · ${med ? t('noi.median', { d: med }) : t('noi.nomedian')} · ${r.acked ? t('noi.acked', { n: r.acked }) : t('noi.noack')}</div>
      <p class="noi-a">${t('noi.adv.' + adv)}</p></div>
    ${ts ? h`<a class="btn sm" href="${incidentHref(r.id, ts)}" aria-label="${t('inc.link.aria')}">${icon('timeline', 14)}${t('inc.link')}</a>` : ''}</div>`;
}

export function noiseSection(state) {
  if (!res || res.err === 'old') return '';
  const wrap = (b) => h`<section class="card pad" data-key="noise"><h2 class="sec">${t('noi.title')} <span class="r">${t('noi.days', { n: (res.data && res.data.days) || DAYS })}</span></h2>
    <p class="muted sec-sub">${t('noi.sub')}</p>${b}</section>`;
  if (res.err) return wrap(h`<p class="note warn">${t('noi.err')}</p>`);
  const all = (res.data && res.data.alerts) || [];
  if (!all.length) return wrap(h`<p class="muted" style="margin:0">${t('noi.none')}</p>`);
  const rest = all.slice(SHOWN);
  return wrap(h`<div class="noi">${all.slice(0, SHOWN).map((r) => row(state, r))}</div>
    ${rest.length ? h`<details class="pl-more" data-key="noi-more"><summary>${t('noi.more', { n: rest.length })}</summary><div class="noi">${rest.map((r) => row(state, r))}</div></details>` : ''}`);
}

export async function loadNoise() {
  res = await getJson('/api/noise?days=' + DAYS);
  if (typeof document !== 'undefined') document.dispatchEvent(new Event('noc:invalidate'));
}
