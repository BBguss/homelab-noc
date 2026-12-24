// Services: system services (systemd, launchd, Windows), Docker containers, pm2 apps and timers on every host. Each section
// appears when an agent reports it (phase 3 inventory); old agents still show pm2 + failed units.
import { h } from '../lib/dom.js';
import { pinBar } from '../lib/pin.js';
import { t, dur, ago } from '../lib/i18n.js';
import { dash, pct, bytes, hhmm } from '../lib/fmt.js';
import { hostTag, hostColor, empty } from '../components/ui.js';
import { hosts, isOnline } from '../lib/store.js';
import { rowState } from '../lib/summary.js';
import { liveness, liveHosts } from '../lib/liveness.js';
import { offChip } from '../components/offline.js';
import { pveSection } from '../components/pve.js';
import { sortUnits, unitCounts, unitLevel, unitRank, ctrLevel, memNearLimit, ctrName, ctrImage, ctrPorts } from '../lib/inv.js';
import { platformOf } from '../lib/hostos.js';
import { launchdPrint, launchdTarget } from '../lib/hints.js';
import { rph, flapLevel, flapping } from '../lib/flap.js';
import { selCls, urg, eventsWhere, kvAgo, areaAlerts } from '../components/inspect.js';

export const title = () => t('page.services');

// pm2 status -> pill level: online = ok, errored = crit, anything else (stopped, stopping, launching...) = warn.
export const pm2Level = (s) => (s === 'online' ? 'ok' : s === 'errored' ? 'crit' : 'warn');

const SHORT = 12;      // units shown before "show all"
let showAll = false;
let filter = '';
let flapOnly = false;
const flapChip = (state, kind, host, name) => { const n = rph(state.hosts[host], kind, name); return n ? h` <b class="flapchip ${flapLevel(n) || 'muted'}" title="${t('flap.title')}">${t('flap.chip', { n })}</b>` : ''; };
const isFlap = (state, kind, host, name) => !!flapLevel(rph(state.hosts[host], kind, name));

const tag = (state, n) => hostTag(n, hostColor(state, n));
// Rows of an offline host keep their last state, greyed: crit "offline" chip, muted pill, no live numbers.
const stale = (x, state) => offChip(liveness(state, x));
const isOff = (state, n) => liveness(state, n).offline;
const kpi = (k, v, d, level) => h`<div class="card kpi"><span class="k">${k}</span><span class="v" style="font-size:18px">${v}</span><span class="d"${level ? h` style="color:var(--${level})"` : ''}>${d}</span></div>`;

// Units from the inventory, or (older agents) just the failed ones from State.
export function allUnits(hs) {
  return hs.flatMap((x) => {
    const inv = x.inv && x.inv.units && x.inv.units.length ? x.inv.units : null;
    if (inv) return inv.map((u) => ({ host: x.name, ...u }));
    return ((x.state && x.state.failedUnits) || []).map((n) => ({ host: x.name, name: n, active: 'failed', sub: 'failed', since: 0, restarts: 0, desc: '' }));
  });
}

function unitsSection(state, hs, now) {
  const all = allUnits(hs);
  const q = filter.trim().toLowerCase();
  const byQ = q ? all.filter((u) => (u.host + ' ' + u.name + ' ' + (u.desc || '')).toLowerCase().includes(q)) : all;
  const matched = flapOnly ? byQ.filter((u) => isFlap(state, 'u', u.host, u.name)) : byQ;
  const sorted = sortUnits(matched, now);
  const interesting = sorted.filter((u) => unitRank(u, now) < 2).length;
  const rows = showAll || q || flapOnly ? sorted : sorted.slice(0, Math.max(SHORT, interesting));
  return h`<section class="card pad"><h2 class="sec">${t('services.units')} <span class="r">${t('services.units.order')} ·
      <button type="button" class="linkbtn" data-act="units-all" data-key="units-all">${showAll ? t('services.units.less') : t('services.units.all', { n: all.length })}</button></span></h2>
    <input class="inp" type="search" data-act="units-filter" data-key="units-filter" placeholder="${t('services.units.filter')}" value="${filter}" style="margin-bottom:8px;max-width:280px">
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.unit')}</th><th>${t('col.state')}</th><th>${t('col.since')}</th><th class="n">${t('col.restarts')}</th><th>${t('col.desc')}</th></tr></thead><tbody>
      ${rows.map((u) => { const off = isOff(state, u.host); return h`<tr class="selable${off ? ' offrow' : urg(unitLevel(u))}${selCls('u|' + u.host + '|' + u.name)}" data-sel="u|${u.host}|${u.name}" tabindex="0" data-key="u-${u.host}-${u.name}"><td>${tag(state, u.host)}${stale(u.host, state)}</td><td class="mono">${u.name}</td><td><span class="sev ${off ? 'muted' : unitLevel(u)}">${(u.sub && u.sub !== u.active ? u.active + ' · ' + u.sub : u.active || dash).toUpperCase()}</span></td><td class="t">${u.since > 0 ? ago(u.since, now) : dash}</td><td class="n"${u.restarts > 0 ? h` style="color:var(--warn)"` : ''}>${String(u.restarts || 0)}${flapChip(state, 'u', u.host, u.name)}</td><td class="muted" style="min-width:200px">${u.desc || dash}</td></tr>`; })}</tbody></table></div>` : empty('services.none_units')}</section>`;
}

function dockerSection(state, hs, now) {
  const withD = hs.filter((x) => x.inv && Array.isArray(x.inv.containers));
  if (!withD.length) return '';
  const rows = withD.flatMap((x) => x.inv.containers.map((c) => ({ host: x.name, ...c }))).filter((c) => !flapOnly || isFlap(state, 'c', c.host, c.name))
    .sort((a, b) => (ctrLevel(a) === 'ok') - (ctrLevel(b) === 'ok') || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0) || (a.name < b.name ? -1 : 1));
  const notes = rows.filter((c) => memNearLimit(c) || c.oomKilled);
  return h`<section class="card pad"><h2 class="sec">${t('services.docker')}</h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.container')}</th><th>${t('col.image')}</th><th>${t('col.status')}</th><th>${t('col.health')}</th><th class="n">${t('col.cpu')}</th><th class="n">${t('col.mem')}</th><th class="n">${t('col.restarts')}</th><th>${t('col.ports')}</th></tr></thead><tbody>
      ${rows.map((c) => { const off = isOff(state, c.host); return h`<tr class="selable${off ? ' offrow' : urg(ctrLevel(c))}${selCls('c|' + c.host + '|' + (c.id || c.name))}" data-sel="c|${c.host}|${c.id || c.name}" tabindex="0" data-key="c-${c.host}-${c.id || c.name}"><td>${tag(state, c.host)}${stale(c.host, state)}</td><td class="mono" style="max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${c.name}">${ctrName(c)}</td><td class="muted mono" style="font-size:12px;max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${c.image}">${ctrImage(c.image)}</td>
        <td>${off ? h`<span class="lastv">${t('off.last', { v: c.state || c.status || dash })}</span>` : h`<span class="sev ${ctrLevel(c)}">${c.state === 'running' && c.started > 0 ? t('services.running_for', { d: dur(now - c.started) }) : (c.status || c.state || dash)}</span>`}</td>
        <td>${c.health ? h`<span class="sev ${off ? 'muted' : c.health === 'healthy' ? 'ok' : c.health === 'unhealthy' ? 'crit' : 'warn'}">${c.health}</span>` : dash}</td>
        <td class="n">${!off && c.state === 'running' && c.cpu >= 0 ? pct(c.cpu) : dash}</td>
        <td class="n" style="white-space:nowrap${memNearLimit(c) ? ';color:var(--warn)' : ''}">${!off && c.state === 'running' && c.mem > 0 ? (c.memLimit > 0 ? bytes(c.mem) + ' / ' + bytes(c.memLimit) : bytes(c.mem)) : dash}</td>
        <td class="n"${c.restarts > 0 ? h` style="color:var(--warn)"` : ''}>${String(c.restarts || 0)}${flapChip(state, 'c', c.host, c.name)}</td>
        <td class="mono" style="font-size:12px;white-space:nowrap" title="${ctrPorts(c.ports).full}">${(c.ports || []).length ? ctrPorts(c.ports).text : dash}</td></tr>`; })}</tbody></table></div>` : empty('services.none_docker')}
    ${notes.map((c) => h`<p class="muted" style="font-size:12.5px;margin:10px 0 0" data-key="cn-${c.host}-${c.name}">${c.oomKilled ? t('services.oom_note', { name: c.name, host: c.host }) : t('services.memlimit_note', { name: c.name, pct: Math.round((100 * c.mem) / c.memLimit), limit: bytes(c.memLimit) })}</p>`)}</section>`;
}

function pm2Section(state, hs, now) {
  const rows = hs.flatMap((x) => ((x.state && x.state.pm2) || []).map((p) => ({ host: x.name, x, ...p }))).filter((p) => !flapOnly || isFlap(state, 'pm', p.host, p.name));
  return h`<section class="card pad"><h2 class="sec">${t('services.pm2')}</h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.app')}</th><th>${t('col.status')}</th><th class="n">${t('col.pid')}</th><th class="n">${t('col.cpu')}</th><th class="n">${t('col.mem')}</th><th class="n">${t('col.restarts')}</th><th class="n">${t('col.uptime')}</th></tr></thead><tbody>
      ${rows.map((p) => { const off = isOff(state, p.host); return h`<tr class="selable${off ? ' offrow' : urg(pm2Level(p.status))}${selCls('pm|' + p.host + '|' + p.name)}" data-sel="pm|${p.host}|${p.name}" tabindex="0" data-key="pm-${p.host}-${p.name}"><td>${tag(state, p.host)}${stale(p.x, state)}</td><td class="mono">${p.name}</td><td>${off ? h`<span class="lastv">${t('off.last', { v: p.status || dash })}</span>` : h`<span class="sev ${pm2Level(p.status)}">${p.status || dash}</span>`}</td><td class="n">${!off && p.pid > 0 ? String(p.pid) : dash}</td><td class="n">${off ? dash : pct(p.cpu)}</td><td class="n">${off ? dash : bytes(p.mem)}</td><td class="n">${String(p.restarts ?? 0)}${flapChip(state, 'pm', p.host, p.name)}</td><td class="n">${!off && p.since > 0 && now ? dur(now - p.since) : dash}</td></tr>`; })}</tbody></table></div>` : empty('services.none_pm2')}</section>`;
}

function timersSection(state, hs, now) {
  const rows = hs.flatMap((x) => ((x.inv && x.inv.timers) || []).map((tm) => ({ host: x.name, ...tm })))
    .sort((a, b) => (a.next || Infinity) - (b.next || Infinity));
  if (!rows.length) return '';
  return h`<section class="card pad"><details data-key="timers"><summary class="sec" style="cursor:pointer;font-weight:600">${t('services.timers')} <span class="muted" style="font-weight:400">· ${String(rows.length)}</span></summary>
    <div class="tbl-wrap" style="margin-top:8px"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.timer')}</th><th>${t('col.activates')}</th><th>${t('col.next')}</th><th>${t('col.last')}</th></tr></thead><tbody>
    ${rows.map((tm) => h`<tr class="selable${selCls('tm|' + tm.host + '|' + tm.name)}" data-sel="tm|${tm.host}|${tm.name}" tabindex="0" data-key="tm-${tm.host}-${tm.name}"><td>${tag(state, tm.host)}</td><td class="mono">${tm.name}</td><td class="mono muted">${tm.unit || dash}</td><td class="t">${tm.next > 0 ? (tm.next - now < 86400000 ? hhmm(tm.next) : t('services.in', { d: dur(tm.next - now) })) : dash}</td><td class="t">${tm.last > 0 ? t('access.ago', { ago: ago(tm.last, now) }) : dash}</td></tr>`)}</tbody></table></div></details></section>`;
}

export function kpis(hs, now) {
  const units = allUnits(hs);
  const uc = unitCounts(units);
  const ctrs = hs.flatMap((x) => (x.inv && x.inv.containers) || []);
  const dockerHosts = hs.filter((x) => x.inv && Array.isArray(x.inv.containers)).length;
  const ctrBad = ctrs.filter((c) => ctrLevel(c) === 'crit' || ctrLevel(c) === 'warn').length;
  const pm2 = hs.flatMap((x) => (x.state && x.state.pm2) || []);
  const pm2Bad = pm2.filter((p) => p.status !== 'online').length;
  const timers = hs.flatMap((x) => ((x.inv && x.inv.timers) || []).map((tm) => tm)).filter((tm) => tm.next > now).sort((a, b) => a.next - b.next);
  return { uc, hasUnits: hs.some((x) => x.inv && (x.inv.units || []).length), ctrs: ctrs.length, dockerHosts, ctrBad, pm2: pm2.length, pm2Bad, timers };
}

/** The three service figures as [label, value, detail, level], for this page and the widget. Alerts
 *  and unread sources win over "none failed" / "all healthy" (lib/summary.js). list = the hosts. */
export function serviceStats(state, list, k) {
  const one = (label, name, has, value, bad, level, badText, okText, noneText) => {
    const r = rowState(state, name, { level: bad ? level : '', has, list });
    const quiet = !has && !r.touched;
    return [label, has ? value : dash, r.note && !quiet ? r.note : bad ? badText : has ? okText : noneText, quiet || r.level === 'good' ? '' : r.level];
  };
  const hasFailed = list.some((x) => isOnline(state, x) && x.state);
  return [
    one(t('services.k.system'), 'units', k.hasUnits || k.uc.failed > 0, t('services.k.running', { n: k.uc.running }), k.uc.failed, 'crit', t('services.k.failed', { n: k.uc.failed }), t('services.k.none_failed'), hasFailed ? t('services.k.none_failed') : t('row.no_data')),
    one('Docker', 'containers', k.dockerHosts > 0, t('services.k.containers', { n: k.ctrs }), k.ctrBad, 'warn', t('services.k.ctr_bad', { n: k.ctrBad }), t('services.k.all_ok'), t('services.k.not_found')),
    one('pm2', 'pm2', k.pm2 > 0, t('services.k.apps', { n: k.pm2 }), k.pm2Bad, 'crit', t('services.k.pm2_bad', { n: k.pm2Bad }), t('services.k.all_online'), t('services.k.not_found')),
  ];
}

export function render(state) {
  const hs = hosts(state);
  const now = state.now || Date.now();
  // Counts cover reporting hosts only: an offline host's last unit / pm2 / container states are
  // not current (its rows below stay, greyed, with the offline chip).
  const k = kpis(liveHosts(state, hs), now);
  const next = k.timers[0];
  return h`<p class="sub">${t('page.services.sub')}</p>${pinBar('services', state)}
  ${areaAlerts(state, 'services')}
  <div class="flapbar"><button type="button" class="chip${flapOnly ? ' on' : ''}" data-act="flap-only" data-key="flap-only" aria-pressed="${flapOnly ? 'true' : 'false'}">${t('flap.filter')} (${String(flapping(hs).length)})</button></div>
  <div class="g4">
    ${serviceStats(state, hs, k).map((x) => kpi(...x))}
    ${kpi(t('services.timers'), k.timers.length ? t('services.k.scheduled', { n: k.timers.length }) : dash, next ? t('services.k.next', { name: next.name.replace(/\.timer$/, ''), time: hhmm(next.next) }) : dash, '')}
  </div>
  ${hs.map((x) => pveSection(x, now, { stale: isOff(state, x.name), tag: h`${tag(state, x.name)}${stale(x.name, state)}` }))}
  ${unitsSection(state, hs, now)}
  ${dockerSection(state, hs, now)}
  ${pm2Section(state, hs, now)}
  ${timersSection(state, hs, now)}`;
}

// ---- inspector ----
const splitSel = (sel) => { const i = sel.indexOf('|'); const j = sel.indexOf('|', i + 1); return [sel.slice(0, i), sel.slice(i + 1, j), sel.slice(j + 1)]; };
const lvSev = (lv) => (lv === 'crit' || lv === 'warn' ? lv : lv === 'ok' ? 'ok' : 'muted');
const mentions = (host, ...names) => (e) => e.host === host && names.filter(Boolean).some((n) => String(e.msg || '').includes(n)
  || Object.values({ ...(e.fields || {}), ...(e.params || {}) }).some((v) => v === n));
const isLinux = (x) => !x || !x.state || !x.state.platform || x.state.platform === 'linux';

export function inspect(state, sel) {
  const [kind, host, name] = splitSel(sel);
  const x = hosts(state).find((y) => y.name === host);
  const now = state.now || Date.now();
  if (kind === 'u') {
    const u = allUnits(x ? [x] : []).find((v) => v.name === name);
    if (!u) return null;
    const lv = unitLevel(u);
    const cmds = isLinux(x) ? [`systemctl status ${u.name}`, `journalctl -u ${u.name} -n 100 --no-pager`, ...(lv === 'crit' ? [`sudo systemctl restart ${u.name}`] : [])]
      : platformOf(x) === 'darwin' && launchdTarget(u) ? [launchdPrint(u), ...(lv === 'crit' ? [`${launchdTarget(u).startsWith('system/') ? 'sudo ' : ''}launchctl kickstart -k ${launchdTarget(u)}`] : [])] : [];
    return {
      sev: lvSev(lv), kind: t(isLinux(x) ? 'insp.kind.unit' : 'insp.kind.service'), title: u.name, host,
      kv: [[t('col.state'), (u.active || dash) + (u.sub && u.sub !== u.active ? ' · ' + u.sub : '')], [t('col.since'), kvAgo(u.since, now)], [t('col.restarts'), String(u.restarts || 0)], [t('col.desc'), u.desc || dash]],
      cmds, related: eventsWhere(state, mentions(host, u.name, u.name.replace(/\.service$/, ''))),
      links: [[t('insp.open_host'), '#host/' + encodeURIComponent(host)]],
    };
  }
  if (kind === 'c') {
    const c = ((x && x.inv && x.inv.containers) || []).find((v) => (v.id || v.name) === name);
    if (!c) return null;
    const n = ctrName(c);
    return {
      sev: lvSev(ctrLevel(c)), kind: t('insp.kind.container'), title: n, host,
      kv: [[t('col.image'), c.image || dash], [t('col.status'), c.status || c.state || dash], [t('col.health'), c.health || dash],
        [t('col.cpu'), c.state === 'running' && c.cpu >= 0 ? pct(c.cpu) : dash], [t('col.mem'), c.mem > 0 ? bytes(c.mem) + (c.memLimit > 0 ? ' / ' + bytes(c.memLimit) : '') : dash],
        [t('col.restarts'), String(c.restarts || 0)], [t('col.ports'), (c.ports || []).length ? ctrPorts(c.ports, 99).full : dash], [t('col.since'), kvAgo(c.started, now)], ['id', c.id || dash]],
      cmds: [`docker logs --tail 100 ${n}`, `docker inspect ${n}`, ...(ctrLevel(c) === 'ok' ? [] : [`docker restart ${n}`])],
      related: eventsWhere(state, mentions(host, n, c.name)),
      links: [[t('insp.open_host'), '#host/' + encodeURIComponent(host)]],
    };
  }
  if (kind === 'pm') {
    const p = ((x && x.state && x.state.pm2) || []).find((v) => v.name === name);
    if (!p) return null;
    return {
      sev: lvSev(pm2Level(p.status)), kind: t('insp.kind.pm2'), title: p.name, host,
      kv: [[t('col.status'), p.status || dash], [t('col.pid'), p.pid > 0 ? String(p.pid) : dash], [t('col.cpu'), pct(p.cpu)], [t('col.mem'), bytes(p.mem)], [t('col.restarts'), String(p.restarts ?? 0)], [t('col.uptime'), p.since > 0 ? dur(now - p.since) : dash]],
      cmds: [`pm2 logs ${p.name} --lines 100`, `pm2 describe ${p.name}`, ...(p.status === 'online' ? [] : [`pm2 restart ${p.name}`])],
      related: eventsWhere(state, mentions(host, p.name)),
      links: [[t('insp.open_host'), '#host/' + encodeURIComponent(host)]],
    };
  }
  if (kind === 'tm') {
    const tm = ((x && x.inv && x.inv.timers) || []).find((v) => v.name === name);
    if (!tm) return null;
    return {
      sev: 'info', kind: t('insp.kind.timer'), title: tm.name, host,
      kv: [[t('col.activates'), tm.unit || dash], [t('col.next'), tm.next > 0 ? hhmm(tm.next) + ' · ' + t('services.in', { d: dur(Math.max(0, tm.next - now)) }) : dash], [t('col.last'), kvAgo(tm.last, now)]],
      cmds: !isLinux(state.hosts[tm.host]) ? [] : [`systemctl list-timers ${tm.name}`, ...(tm.unit ? [`journalctl -u ${tm.unit} -n 50 --no-pager`] : [])],
      related: eventsWhere(state, mentions(host, tm.name, tm.unit)),
      links: [[t('insp.open_host'), '#host/' + encodeURIComponent(host)]],
    };
  }
  return null;
}

const invalidate = () => document.dispatchEvent(new Event('noc:invalidate'));

export function mount(root) {
  const onClick = (e) => {
    const f = e.target.closest && e.target.closest('[data-act="flap-only"]');
    if (f && root.contains(f)) { flapOnly = !flapOnly; invalidate(); return; }
    const b = e.target.closest && e.target.closest('[data-act="units-all"]');
    if (!b || !root.contains(b)) return;
    showAll = !showAll;
    invalidate();
  };
  const onInput = (e) => {
    if (!e.target.matches || !e.target.matches('[data-act="units-filter"]')) return;
    filter = e.target.value;
    invalidate();
  };
  root.addEventListener('click', onClick);
  root.addEventListener('input', onInput);
  return {
    destroy() { root.removeEventListener('click', onClick); root.removeEventListener('input', onInput); showAll = false; filter = ''; flapOnly = false; },
  };
}
