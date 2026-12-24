// NAS (Synology DSM) facts of a host: volumes, packages, Hyper Backup tasks. '' for other hosts.
import { h } from '../lib/dom.js';
import { t, ago } from '../lib/i18n.js';
import { bytes, dash } from '../lib/fmt.js';
import { whenText } from '../lib/liveness.js';
import { synoOf, diskFailures, volumeLevel, sortPackages, packageLevel, taskLevel } from '../lib/platform.js';

const pill = (lv, txt, stale) => h`<span class="sev ${stale ? 'muted' : lv}">${txt}</span>`;
const word = (pre, v) => { const k = pre + String(v || '').toLowerCase(); const s = t(k); return s === k ? v || t('nas.unknown') : s; };
const PKG_SHOWN = 8;

function volume(v, stale) {
  const lv = volumeLevel(v.status);
  const n = diskFailures(v.raid);
  const p = v.total > 0 ? Math.min(100, (100 * v.used) / v.total) : null;
  const hurt = lv === 'crit' && n !== 0; // the spare is already used up
  const risk = hurt ? h`<p class="cfg-small ${stale ? 'muted' : 'crit'}">${t('nas.fail.hurt')}</p>` : n === 0 ? h`<p class="note warn nas-risk">${t('nas.risk', { path: v.path })}</p>`
    : h`<p class="muted cfg-small">${n === null ? t('nas.fail.unknown') : t('nas.fail.' + n)}</p>`;
  return h`<div class="hwtile${!stale && lv === 'crit' ? ' crit' : ''}"><div class="hwtile-h"><b class="mono">${v.path}</b>${pill(lv, word('nas.vol.', v.status), stale)}</div>
    <div class="hwtile-s muted">${v.raid ? word('nas.raid.', v.raid) : t('nas.raid.unknown')}${v.fs ? ' · ' + v.fs : ''}</div>
    ${p === null ? '' : h`<i class="bar ${stale ? 'muted' : p >= 95 ? 'crit' : p >= 85 ? 'warn' : ''}" style="--v:${p.toFixed(1)}%"></i><div class="hwtile-s muted">${bytes(v.used)} / ${bytes(v.total)} · ${p.toFixed(0)}%</div>`}
    ${risk}</div>`;
}

function backups(list, now, stale) {
  if (!list.length) return h`<p class="muted cfg-small">${t('nas.bk.none')}</p>`;
  return h`<div class="pl-list">${list.map((b) => h`<div class="pl-row"><span class="pl-n"><b>${b.name}</b>${b.err ? h`<br><span class="crit">${b.err}</span>` : ''}</span>${pill(taskLevel(b), word('nas.bk.', b.result), stale)}
    <span class="pl-d">${b.lastOk > 0 ? t('nas.bk.last', { at: whenText(b.lastOk, now), ago: ago(b.lastOk, now) }) : t('nas.bk.nolast')}</span></div>`)}</div>`;
}

function packages(list, host, stale) {
  if (!list.length) return '';
  const all = sortPackages(list);
  const chip = (p) => h`<span class="pl-pkg"><span class="st ${stale ? 'muted' : packageLevel(p)}"></span>${p.name || p.id} <span class="muted">${p.version || ''}</span>${packageLevel(p) === 'good' ? '' : h` <b class="${stale ? 'muted' : packageLevel(p)}">${word('nas.pkg.', p.status)}</b>`}</span>`;
  const rest = all.slice(PKG_SHOWN);
  return h`<h3 class="stoh">${t('nas.packages')} <span class="muted">· ${t('nas.packages.n', { n: list.filter((p) => p.status === 'running').length, m: list.length })}</span></h3>
    <div class="pl-pkgs">${all.slice(0, PKG_SHOWN).map(chip)}</div>
    ${rest.length ? h`<details class="pl-more" data-key="nas-pkg-${host}"><summary>${t('nas.packages.more', { n: rest.length })}</summary><div class="pl-pkgs">${rest.map(chip)}</div></details>` : ''}`;
}

/** The NAS part of a card (no card around it). */
export function nasBody(host, now, { stale = false, sub = false } = {}) {
  const s = synoOf(host);
  if (!s) return '';
  return h`<h3 class="stoh">${t('nas.title')} <span class="muted">· ${[s.model, s.dsm ? 'DSM ' + s.dsm : ''].filter(Boolean).join(' · ') || dash}</span></h3>
    ${sub ? h`<p class="muted cfg-small">${t('nas.sub')}</p>` : ''}
    ${(s.volumes || []).length ? h`<div class="hwdisks nas-vols">${s.volumes.map((v) => volume(v, stale))}</div>` : h`<p class="muted cfg-small">${t('nas.novol')}</p>`}
    <h3 class="stoh">${t('nas.backups')}</h3>${backups(s.backups || [], now, stale)}
    ${packages(s.packages || [], host.name, stale)}`;
}

/** Host page section. */
export function nasSection(host, now, opts) {
  const b = nasBody(host, now, { ...opts, sub: true });
  return b ? h`<section class="card pad pl-sec" data-key="nas">${b}</section>` : '';
}
