// Security: who is logging in and who is trying to, firewalls, what each host listens on and
// who can reach it, plus privilege/policy (sudo, AppArmor, pending updates).
import { h } from '../lib/dom.js';
import { pinBar } from '../lib/pin.js';
import { t, eventMsg, ago } from '../lib/i18n.js';
import { dash, hhmm, day, todayOf } from '../lib/fmt.js';
import { hostTag, hostColor, sevPill, empty } from '../components/ui.js';
import { hosts, isOnline } from '../lib/store.js';
import { liveness } from '../lib/liveness.js';
import { offChip } from '../components/offline.js';
import { todayEvents } from '../lib/dayevents.js';
import { platformOf } from '../lib/hostos.js';
import { fwSummary, plainRule, reachableFrom, listenRows } from '../lib/inv.js';
import { securityFacts, securityStats } from '../widgets/security.js';
import { selCls, urg, eventsWhere, areaAlerts } from '../components/inspect.js';

const row = (key, level = '') => h` class="selable${urg(level)}${selCls(key)}" data-sel="${key}" tabindex="0"`;

export const title = () => t('page.security');

// Today's SSH log lines about one address, per platform.
const SSH_LOG = {
  linux: (ip) => `sudo journalctl -t sshd --since today --no-pager | grep -F ${ip}`,
  syno: (ip) => `sudo grep sshd /var/log/auth.log | grep -F ${ip}`,
  darwin: (ip) => `log show --last 1d --predicate 'process == "sshd"' | grep -F ${ip}`,
};
// Commands to review and install updates, per platform.
const UPDATE_CMDS = { linux: ['apt list --upgradable', 'sudo apt upgrade'], syno: ['sudo synoupgrade --check'], darwin: ['softwareupdate -l'], windows: [] };
const updateCmds = (x, u) => { const p = platformOf(x); return [...UPDATE_CMDS[p], ...(u.reboot && p === 'linux' ? ['cat /var/run/reboot-required.pkgs'] : [])]; };

const ipOf = (e) => String((e.fields && e.fields.ip) || (e.params && e.params.ip) || '');
const userOf = (e) => String((e.fields && e.fields.user) || (e.params && e.params.user) || '');

// Failed SSH logins (ssh.login_failed / invalid user) of today grouped by source IP:
// [{ip, n, last, hosts, users}], most first.
export function failedByIp(events, today) {
  const m = new Map();
  for (const e of events || []) {
    if ((e.code !== 'ssh.login_failed' && e.code !== 'ssh.invalid_user') || day(e.ts) !== today) continue;
    const ip = ipOf(e) || dash;
    const g = m.get(ip) || { ip, n: 0, last: 0, hosts: [], users: [] };
    if (e.code === 'ssh.login_failed') g.n += Number(e.count) > 0 ? Number(e.count) : 1;
    g.last = Math.max(g.last, e.last || e.ts || 0);
    if (e.host && !g.hosts.includes(e.host)) g.hosts.push(e.host);
    const u = userOf(e);
    if (u && !g.users.includes(u) && g.users.length < 6) g.users.push(u);
    m.set(ip, g);
  }
  return [...m.values()].filter((g) => g.n > 0).sort((a, b) => b.n - a.n || b.last - a.last);
}

export const staleOf = (x, state) => (!isOnline(state, x) && x.metrics && x.lastSeen ? ago(x.lastSeen, state.now) : null);

const tag = (state, n) => hostTag(n, hostColor(state, n));
const offOf = (state, x) => offChip(liveness(state, x));
const kpi = (k, v, d, level) => h`<div class="card kpi"><span class="k">${k}</span><span class="v" style="font-size:18px${level ? ';color:var(--' + level + ')' : ''}">${v}</span><span class="d">${d}</span></div>`;
const fmtN = (n) => (n === null || n === undefined ? dash : Number(n).toLocaleString());

// "tcp/445 · 200× · mostly 192.0.2.7"; nft counters know no source, and `any` is a counted
// drop rule without a port match.
export function topBlocked(top) {
  if (!top) return dash;
  const port = top.port === 'any' ? t('fw.port_any') : top.port;
  return top.topSrc
    ? t('security.top_blocked', { port, n: fmtN(top.n), src: top.topSrc })
    : t('security.top_blocked_n', { port, n: fmtN(top.n) });
}

function firewallSection(state, hs) {
  const rows = hs.map((x) => ({ x, f: fwSummary(x.inv) })).filter((r) => r.f || (r.x.inv && (r.x.inv.collectors || []).some((c) => c.name === 'firewall')));
  if (!rows.length) return '';
  const ufw = rows.filter((r) => r.x.inv.firewall && (r.x.inv.firewall.rules || []).length);
  return h`<section class="card pad"><h2 class="sec">${t('security.firewall')}</h2>
    <div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.firewall')}</th><th>${t('col.status')}</th><th>${t('col.default_in')}</th><th class="n">${t('col.rules')}</th><th class="n">${t('col.blocked24')}</th><th>${t('col.most_blocked')}</th></tr></thead><tbody>
    ${rows.map(({ x, f }) => {
      const coll = (x.inv.collectors || []).find((c) => c.name === 'firewall');
      if (!f) {
        return h`<tr${row('fw|' + x.name)} data-key="fw-${x.name}"><td>${tag(state, x.name)}</td><td colspan="6" class="muted">${coll && coll.state === 'denied' ? t('security.fw_denied') : coll && coll.state === 'absent' ? t('security.fw_none') : coll ? coll.msg : dash}</td></tr>`;
      }
      return h`<tr${row('fw|' + x.name, f.active ? '' : 'warn')} data-key="fw-${x.name}"><td>${tag(state, x.name)}</td><td>${f.kind === 'none' ? dash : f.kind}</td>
        <td><span class="sev ${f.active ? 'ok' : 'warn'}">${t(f.active ? 'security.fw_on' : 'security.fw_off')}</span></td>
        <td class="mono">${f.active ? f.defaultIn || dash : dash}</td><td class="n">${String(f.rules)}</td>
        <td class="n">${fmtN(f.blocked)}${f.blocked !== null && f.blockedFrom === 'counters' ? h`<br><small class="muted" data-key="fwc-${x.name}">${t('security.blocked_counters')}</small>` : ''}</td><td class="muted">${topBlocked(f.top)}</td></tr>`;
    })}</tbody></table></div>
    ${ufw.map(({ x }) => h`<details style="margin-top:10px" data-key="fwr-${x.name}"><summary style="cursor:pointer;color:var(--accent)">${t('security.rules_on', { host: x.name, kind: x.inv.firewall.kind })}</summary>
      <div class="tbl-wrap"><table><thead><tr><th>#</th><th>${t('col.to')}</th><th>${t('col.action')}</th><th>${t('col.from')}</th><th>${t('col.plain')}</th></tr></thead><tbody>
      ${x.inv.firewall.rules.map((r, i) => { const p = plainRule(r); return h`<tr><td class="mono">${String(i + 1)}</td><td class="mono">${r.to}${r.v6 ? ' (v6)' : ''}</td><td class="mono">${r.action}</td><td class="mono">${r.from}</td><td class="muted">${t(p.key, { what: p.params.what || t('fw.any_port'), from: p.params.from || t('fw.anywhere') })}</td></tr>`; })}</tbody></table></div></details>`)}</section>`;
}

function portsSection(state, hs) {
  const rows = hs.flatMap((x) => listenRows((x.inv && x.inv.ports) || []).map((l) => ({ x, l, r: reachableFrom(l, x.inv) })));
  if (!hs.some((x) => x.inv && (x.inv.collectors || []).some((c) => c.name === 'ports'))) return '';
  const rank = { crit: 0, warn: 1, '': 2, good: 3 };
  rows.sort((a, b) => rank[a.r.level] - rank[b.r.level] || (a.x.name < b.x.name ? -1 : a.x.name > b.x.name ? 1 : 0) || a.l.port - b.l.port);
  return h`<section class="card pad"><h2 class="sec">${t('security.ports')} <span class="r">${t('security.ports.sub')}</span></h2>
    ${rows.length ? h`<div class="tbl-wrap" style="max-height:520px;overflow:auto"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.port')}</th><th>${t('col.program')}</th><th>${t('col.listens_on')}</th><th>${t('col.reachable_from')}</th></tr></thead><tbody>
    ${rows.map(({ x, l, r }) => h`<tr${row('lp|' + x.name + '|' + l.proto + '|' + l.port + '|' + l.addr, r.level === 'crit' || r.level === 'warn' ? r.level : '')} data-key="lp-${x.name}-${l.proto}-${String(l.port)}-${l.addr}"><td>${tag(state, x.name)}</td><td class="mono">${String(l.port)}/${l.proto}</td><td>${l.prog || h`<span class="muted">${dash}</span>`}</td><td class="mono">${l.addr}</td>
      <td>${r.level ? h`<span class="sev ${r.level === 'good' ? 'ok' : r.level}">${t(r.key, r.params)}</span>` : t(r.key, r.params)}</td></tr>`)}</tbody></table></div>` : empty('security.none_ports')}</section>`;
}

function policySection(state, hs, evs, today) {
  const rows = evs.filter((e) => (e.code === 'sudo.command' || e.code === 'sudo.auth_failed' || e.code === 'apparmor.denied') && day(e.ts) === today)
    .sort((a, b) => b.ts - a.ts).slice(0, 50)
    .map((e) => ({ ts: e.ts, host: e.host, kind: e.code === 'apparmor.denied' ? 'AUDIT' : 'SUDO', sev: e.sev, msg: eventMsg(e), key: e.id, sel: 'ev|' + e.id }));
  const upd = hs.filter((x) => x.inv && x.inv.updates).map((x) => {
    const u = x.inv.updates;
    const parts = [t('security.updates', { n: u.pending, s: u.security })];
    if (u.reboot) parts.push(t('security.reboot'));
    return { ts: null, host: x.name, kind: 'UPDATES', sev: u.security > 0 || u.reboot ? 'notice' : 'info', msg: parts.join(' · '), key: 'up-' + x.name, sel: 'up|' + x.name };
  });
  const all = [...upd, ...rows];
  return h`<section class="card pad"><h2 class="sec">${t('security.policy')}</h2>
    ${all.length ? h`<div class="tbl-wrap"><table><tbody>${all.map((r) => h`<tr${row(r.sel, r.sev === 'crit' || r.sev === 'warn' ? r.sev : '')} data-key="pp-${r.key}"><td class="t">${r.ts ? hhmm(r.ts) : t('security.now')}</td><td>${tag(state, r.host)}</td><td><span class="chip">${r.kind}</span></td><td>${sevPill(r.sev)}</td><td class="msg">${r.msg}</td></tr>`)}</tbody></table></div>` : empty('security.none_sudo')}</section>`;
}

// ---- inspector ----
const host = (state, n) => hosts(state).find((x) => x.name === n);
const hostLink = (n) => [t('insp.open_host'), '#host/' + encodeURIComponent(n)];

export function inspect(state, sel) {
  const parts = sel.split('|');
  const kind = parts[0];
  const today = todayOf(state);
  if (kind === 'fw') {
    const x = host(state, parts[1]);
    if (!x) return null;
    const f = fwSummary(x.inv);
    const fw = (x.inv && x.inv.firewall) || {};
    const rules = fw.rules || [];
    return {
      sev: !f ? 'muted' : f.active ? 'ok' : 'warn', kind: t('insp.kind.firewall'), title: f ? (f.kind === 'none' ? dash : f.kind) + ' · ' + t(f.active ? 'security.fw_on' : 'security.fw_off') : t('security.fw_none'), host: x.name,
      kv: f ? [[t('col.default_in'), f.defaultIn || dash], [t('col.rules'), String(f.rules)], [t('col.blocked24'), fmtN(f.blocked)], [t('col.most_blocked'), topBlocked(f.top)]] : [],
      body: rules.length ? h`<h3 class="sec">${t('col.rules')}</h3><table class="insp-kv"><tbody>${rules.map((r) => { const p = plainRule(r); return h`<tr><th class="mono">${r.to}${r.v6 ? ' (v6)' : ''}</th><td>${r.action} · ${r.from}<br><span class="muted">${t(p.key, { what: p.params.what || t('fw.any_port'), from: p.params.from || t('fw.anywhere') })}</span></td></tr>`; })}</tbody></table>` : '',
      cmds: f && f.kind === 'ufw' ? ['sudo ufw status numbered'] : f && f.kind === 'nftables' ? ['sudo nft list ruleset'] : [],
      related: eventsWhere(state, (e) => e.host === x.name && /^fw\.|^alert\.fw/.test(String(e.code || ''))),
      links: [hostLink(x.name)],
    };
  }
  if (kind === 'ip') {
    const ip = parts.slice(1).join('|');
    const evs = todayEvents(state);
    const g = failedByIp(evs, today).find((v) => v.ip === ip);
    if (!g) return null;
    return {
      sev: g.n >= 20 ? 'crit' : 'warn', kind: t('insp.kind.ip'), title: ip,
      kv: [[t('col.count'), String(g.n)], [t('col.host'), g.hosts.map((n) => tag(state, n))], [t('col.users_tried'), g.users.join(', ') || dash], [t('col.last_seen'), hhmm(g.last)]],
      cmds: [`whois ${ip}`, ...[...new Set(g.hosts.map((n) => platformOf(host(state, n))))].map((p) => SSH_LOG[p]).filter(Boolean).map((f) => f(ip))],
      related: eventsWhere(state, (e) => ipOf(e) === ip, 12),
      links: g.hosts.map(hostLink),
    };
  }
  if (kind === 'lp') {
    const [, hn, proto, port, ...rest] = parts;
    const addr = rest.join('|');
    const x = host(state, hn);
    const l = x && listenRows((x.inv && x.inv.ports) || []).find((v) => v.proto === proto && String(v.port) === port && v.addr === addr);
    if (!l) return null;
    const r = reachableFrom(l, x.inv);
    return {
      sev: r.level === 'good' ? 'ok' : r.level || 'info', kind: t('insp.kind.port'), title: port + '/' + proto + (l.prog ? ' · ' + l.prog : ''), host: hn,
      kv: [[t('col.listens_on'), l.addr], [t('col.program'), l.prog || dash], [t('col.reachable_from'), t(r.key, r.params)], ...(l.pid ? [[t('col.pid'), String(l.pid)]] : [])],
      cmds: [`sudo ss -lpn 'sport = :${port}'`],
      related: eventsWhere(state, (e) => e.host === hn && (String(e.msg || '').includes(':' + port) || (e.params && String(e.params.port) === port))),
      links: [hostLink(hn)],
    };
  }
  if (kind === 'ss') {
    const x = host(state, parts[1]);
    const s = x && ((x.state && x.state.sessions) || [])[Number(parts[2])];
    if (!s) return null;
    return {
      sev: 'info', kind: t('insp.kind.session'), title: s.user + '@' + x.name, host: x.name,
      kv: [[t('col.user'), s.user], [t('col.tty'), s.tty || dash], [t('col.from'), s.from || dash], [t('col.since'), s.since || dash]],
      cmds: ['who -a', ...(s.tty ? [`ps -t ${s.tty}`] : [])],
      related: eventsWhere(state, (e) => e.host === x.name && (userOf(e) === s.user || (s.from && ipOf(e) === s.from))),
      links: [hostLink(x.name)],
    };
  }
  if (kind === 'up') {
    const x = host(state, parts[1]);
    const u = x && x.inv && x.inv.updates;
    if (!u) return null;
    return {
      sev: u.security > 0 || u.reboot ? 'warn' : 'info', kind: t('insp.kind.policy'), title: t('security.updates', { n: u.pending, s: u.security }) + (u.reboot ? ' · ' + t('security.reboot') : ''), host: x.name,
      kv: [['pending', String(u.pending)], ['security', String(u.security)], ['reboot', u.reboot ? 'yes' : 'no']],
      cmds: updateCmds(x, u),
      links: [hostLink(x.name)],
    };
  }
  return null;
}

export function render(state) {
  const today = todayOf(state);
  const hs = hosts(state);
  const sess = hs.flatMap((x) => ((x.state && x.state.sessions) || []).map((s) => ({ host: x.name, stale: staleOf(x, state), ...s })));
  const live = hs.filter((x) => x.metrics && (x.metrics.sshConns || []).length);
  const evs = todayEvents(state);
  const fails = failedByIp(evs, today);
  const k = securityStats(state, hs, securityFacts(state, hs));
  return h`<p class="sub">${t('page.security.sub')}</p>${pinBar('security', state)}
  ${areaAlerts(state, 'security')}
  <div class="g4">
    ${kpi(t('security.k.failed'), ...k.failed)}
    ${kpi(t('security.k.sessions'), String(sess.length), sess.length ? sess.slice(0, 3).map((s) => s.user + '@' + s.host).join(', ') : t('security.k.none'), '')}
    ${kpi(t('security.k.firewalls'), ...k.firewall)}
    ${kpi(t('security.k.exposed'), ...k.exposed)}
  </div>
  ${firewallSection(state, hs)}
  <div class="g2"><section class="card pad"><h2 class="sec">${t('security.failed_today')}</h2>
    ${fails.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.ip')}</th><th>${t('col.host')}</th><th class="n">${t('col.count')}</th><th>${t('col.users_tried')}</th><th>${t('col.last_seen')}</th></tr></thead><tbody>
      ${fails.slice(0, 50).map((g) => h`<tr${row('ip|' + g.ip, g.n >= 20 ? 'crit' : 'warn')} data-key="fail-${g.ip}"><td class="mono">${g.ip}</td><td>${g.hosts.map((n) => tag(state, n))}</td><td class="n" style="color:var(--${g.n >= 20 ? 'crit' : 'warn'})">${String(g.n)}</td><td class="mono" style="font-size:12px">${g.users.join(', ') || dash}</td><td class="t">${hhmm(g.last)}</td></tr>`)}</tbody></table></div>` : empty('security.none_failed')}</section>
  <section class="card pad"><h2 class="sec">${t('security.active')}</h2>
    ${sess.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.user')}</th><th>${t('col.tty')}</th><th>${t('col.from')}</th><th>${t('col.since')}</th></tr></thead><tbody>
      ${sess.map((s, i) => h`<tr${row('ss|' + s.host + '|' + i)} data-key="ss-${s.host}-${String(i)}"><td>${tag(state, s.host)}</td><td class="mono">${s.user}</td><td class="mono">${s.tty}</td><td class="mono">${s.from || dash}</td><td class="t">${s.since || dash}${s.stale ? offOf(state, s.host) : ''}</td></tr>`)}</tbody></table></div>` : empty('security.none_sessions')}
    <h3 class="sec" style="margin-top:14px">${t('security.live')}</h3>
    ${live.length ? live.map((x) => h`<div style="margin-bottom:8px" data-key="lv-${x.name}">${tag(state, x.name)}${offOf(state, x)} ${x.metrics.sshConns.map((c) => h`<span class="chip">${c}</span> `)}</div>`) : empty('security.none_live')}</section></div>
  ${portsSection(state, hs)}
  ${policySection(state, hs, evs, today)}
  `;
}
