// "SMART trend" mini-table (value now, change over 7 d and 30 d per disk) plus a UPS line, shown at
// the end of the host page's hardware section. Data: GET /api/history/smart?host= (hub snapshots,
// one per disk per day). The fetch is cached for 5 minutes and the page re-renders when it lands.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash } from '../lib/fmt.js';
import { table } from './ui.js';

const num = (v) => typeof v === 'number' && Number.isFinite(v);
const TTL = 5 * 60 * 1000;
const cache = new Map(); // host -> { at, data, busy }

// Metrics shown per disk: counters that matter for failure prediction, then wear and power-on hours.
export const METRICS = Object.freeze(['realloc', 'pending', 'uncorrect', 'mediaErrors', 'wear', 'hoursOn']);

// "+3", "-1", "0" ; dash when unknown. Wear is a float (percentage points).
export function fmtChange(v, key) {
  if (!num(v)) return dash;
  const r = key === 'wear' ? Math.round(v * 10) / 10 : Math.round(v);
  return r > 0 ? '+' + r : String(r);
}

export function fmtNow(p, key) {
  if (!p || !num(p[key])) return dash;
  if (key === 'wear') return p.wear >= 0 ? Math.round(p.wear) + '%' : dash;
  return String(p[key]);
}

// Rows for one disk: [{ disk, metric, now, d7, d30, level }]. Wear is skipped when not reported;
// hours are always shown (they prove snapshots are arriving).
export function trendRows(disk) {
  const rows = [];
  for (const k of METRICS) {
    if (k === 'wear' && !(disk.now && num(disk.now.wear) && disk.now.wear >= 0)) continue;
    const c7 = disk.d7 ? disk.d7[k] : null;
    const c30 = disk.d30 ? disk.d30[k] : null;
    const bad = k !== 'wear' && k !== 'hoursOn';
    const level = bad && (num(c7) && c7 > 0) ? 'warn' : '';
    rows.push({ disk: disk.dev, key: k, now: fmtNow(disk.now, k), d7: fmtChange(c7, k), d30: fmtChange(c30, k), level });
  }
  return rows;
}

export function trendTable(history) {
  const disks = (history && history.disks) || [];
  if (!disks.length) return '';
  const rows = disks.flatMap(trendRows).map((r, i, all) => ({
    disk: i === 0 || all[i - 1].disk !== r.disk ? h`<b class="mono">${r.disk}</b>` : '',
    metric: t('smt.m.' + r.key),
    now: r.now,
    d7: r.level ? h`<b class="${r.level}">${r.d7}</b>` : r.d7,
    d30: r.d30,
  }));
  return table([
    { key: 'disk', label: t('smt.col.disk') }, { key: 'metric', label: t('smt.col.metric') },
    { key: 'now', label: t('smt.col.now'), cls: 'n' }, { key: 'd7', label: t('smt.col.d7'), cls: 'n' },
    { key: 'd30', label: t('smt.col.d30'), cls: 'n' },
  ], rows, null, 'hwtbl smt');
}

function load(host, fetcher) {
  const e = cache.get(host) || { at: 0, data: null, busy: false };
  cache.set(host, e);
  if (e.busy || Date.now() - e.at < TTL) return e;
  e.busy = true;
  e.at = Date.now(); // failures also wait for the TTL
  Promise.resolve()
    .then(() => fetcher('/api/history/smart?host=' + encodeURIComponent(host), { cache: 'no-store' }))
    .then((r) => (r && r.ok ? r.json() : null))
    .then((d) => { if (d && Array.isArray(d.disks)) e.data = d; })
    .catch(() => {})
    .finally(() => {
      e.busy = false;
      if (typeof document !== 'undefined' && document.dispatchEvent) document.dispatchEvent(new Event('noc:invalidate'));
    });
  return e;
}

export const resetSmartTrendCache = () => cache.clear();

// UPS line(s) from host.inv.ups: "UPS apc  OL · 100% · 30 min · load 23%".
export function upsLines(host) {
  const list = (host && host.inv && host.inv.ups) || [];
  if (!list.length) return '';
  return h`<h3 class="hwh">${t('pwr.title')}</h3><div class="pwr">${list.map((u) => {
    const ob = /\bOB\b/.test(u.status || '');
    const lb = /\bLB\b/.test(u.status || '');
    const lvl = lb ? 'crit' : ob ? 'warn' : 'good';
    const parts = [
      num(u.battery) && u.battery >= 0 ? t('pwr.battery', { n: Math.round(u.battery) }) : '',
      num(u.runtime) && u.runtime >= 0 ? t('pwr.runtime', { n: Math.round(u.runtime / 60) }) : '',
      num(u.load) && u.load >= 0 ? t('pwr.load', { n: Math.round(u.load) }) : '',
      num(u.inputV) && u.inputV >= 0 ? Math.round(u.inputV) + ' V' : '',
    ].filter(Boolean).join(' · ');
    return h`<div class="pwrrow"><b class="mono">${u.name || 'ups'}</b> <span class="sev ${lvl}">${lb ? t('pwr.lb') : ob ? t('pwr.ob') : t('pwr.ol')}</span><span class="muted"> ${parts}${u.model ? ' · ' + u.model : ''}</span></div>`;
  })}</div>`;
}

// Section body appended to hardwareSection: UPS + SMART trend. '' when there is nothing to show.
// `fetcher` is injectable for tests.
export function smartTrendSection(host, fetcher = (...a) => globalThis.fetch(...a)) {
  const ups = upsLines(host);
  if (!host || !host.name) return ups;
  const e = load(host.name, fetcher);
  const tbl = e.data ? trendTable(e.data) : '';
  return h`${ups}${tbl ? h`<h3 class="hwh">${t('smt.title')}</h3><div class="smtwrap">${tbl}<div class="hwnotes muted">${t('smt.note')}</div></div>` : ''}`;
}
