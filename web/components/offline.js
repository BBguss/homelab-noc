// Offline-host markup shared by every page and widget: the crit "Offline" pill and sentence, the
// inline chip for table rows, and muted "last: 54 °C · 2 d ago" values. An offline host never shows
// a live-looking number, gauge or good/warn/crit level: old values are only ever shown through
// lastVal() / offMeter() / lastTemps() (grey, labelled "last"). Liveness itself: lib/liveness.js.
import { h } from '../lib/dom.js';
import { t, tpl } from '../lib/i18n.js';
import { fill } from '../lib/alerttext.js';
import { whenText } from '../lib/liveness.js';
import { dash, pct } from '../lib/fmt.js';
import { hostTemps, fmtTemp } from '../lib/hw.js';

// "Offline — not reporting since 2026-12-07 14:02 (2 d ago)" / "Never reported".
export const offText = (lv) => (lv.never ? t('off.never') : t('off.line', { when: lv.when, ago: lv.ago }));

export const offPill = () => h`<span class="sev crit offpill">${t('off.pill')}</span>`;

// "last data 22 s ago": the host is a little late, which is no fault yet, so grey.
export const latePill = (lv) => h`<span class="sev muted latepill" title="${t('late.title')}">${t('late.line', { ago: lv.ago })}</span>`;

/** "Maintenance until 14:30: new disk" */
export const maintText = (m, now) => (m.until > 0 ? fill(tpl('maint.line'), { until: whenText(m.until, now), ...(m.reason ? { reason: m.reason } : {}) }) : t('maint.pill'));
export const maintPill = (m, now) => h`<span class="sev info maintpill" title="${maintText(m, now)} · ${t('maint.sub')}">${t('maint.pill')}</span>`;

/** Status of a host as one label (two when it is down during maintenance): maintenance, offline,
 *  late, or `st` (hostStatus). The one place that decides which of them wins. */
export function hostPill(lv, st, now) {
  const m = lv.maint ? maintPill(lv.maint, now) : '';
  if (lv.offline) return h`${m}${offPill()}`;
  if (lv.late) return h`${m}${latePill(lv)}`;
  return m || h`<span class="sev ${st === 'good' ? 'good' : st}">${t('status.' + st)}</span>`;
}

// Block line under a host header (crit colour).
export const offLine = (lv) => h`<div class="offline-line" role="status">${offText(lv)}</div>`;

// Inline chip after a host tag in table rows: '' while the host reports.
export const offChip = (lv) => (lv && lv.offline ? h` <b class="offchip" title="${offText(lv)}">${lv.never ? t('off.never') : t('off.chip', { ago: lv.ago })}</b>` : '');

// Muted old value: "last: 54 °C · 2 d ago".
export const lastVal = (v, lv) => h`<span class="lastv">${lv && lv.ago ? t('off.last_ago', { v, ago: lv.ago }) : t('off.last', { v })}</span>`;

// Meter for an offline host: no bar, no level, "—" where the number was, the old value muted.
export function offMeter(label, v, lv) {
  const has = v !== null && v !== undefined && v !== dash && v !== '';
  return h`<div class="meter off"><span class="l"><span>${label}</span><span class="num">${dash}</span></span><i style="--v:0%"></i>${has ? h`<span class="lastv">${t('off.last', { v })}</span>` : ''}</div>`;
}

// CPU / memory / disk meters of a host card when the host is offline (r = store.hostRow).
export const offMeters = (r) => [
  offMeter(t('col.cpu'), r.cpu === null ? null : pct(r.cpu)),
  offMeter(t('col.mem'), r.memPct === null ? null : pct(r.memPct)),
  offMeter(t('col.disk'), r.diskPct === null ? null : pct(r.diskPct)),
];

// Last temperatures of an offline host as one muted line, no level colours.
export function lastTemps(host, lv, max = 4) {
  const ts = hostTemps(host);
  if (!ts.length) return '';
  const txt = ts.slice(0, max).map((x) => (x.kind === 'cpu' ? t('hw.cpu') : x.name) + ' ' + fmtTemp(x.temp)).join(' · ') + (ts.length > max ? ' +' + (ts.length - max) : '');
  return h`<div class="hf hwtemps lasttemps" title="${t('hw.temps')}">${lastVal(txt, lv)}</div>`;
}
