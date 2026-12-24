// Network: internet/DNS/Tailscale at a glance, interfaces with addresses, reachability checks
// (every 30 s from each host), Tailscale peers, top remote connections.
import { h } from '../lib/dom.js';
import { pinBar } from '../lib/pin.js';
import { t, ago } from '../lib/i18n.js';
import { dash, rate } from '../lib/fmt.js';
import { hostTag, hostColor, empty } from '../components/ui.js';
import { hosts, isOnline } from '../lib/store.js';
import { liveness } from '../lib/liveness.js';
import { offChip, offLine } from '../components/offline.js';
import { reachMatrix, internetState } from '../lib/inv.js';
import { rowState } from '../lib/summary.js';
import { platformOf } from '../lib/hostos.js';
import { configureSection, mountConfigure, getView, hostView } from '../components/configure.js';
import { hostMode } from '../lib/actions.js';
import { selCls, urg, eventsWhere, areaAlerts } from '../components/inspect.js';

const row = (key, level = '') => h` class="selable${urg(level)}${selCls(key)}" data-sel="${key}" tabindex="0"`;

export const title = () => t('page.network');

// Open connections to one address; DSM has no `ss`.
const CONN_CMD = {
  linux: (ip) => `ss -tnp dst ${ip}`, syno: (ip) => `sudo netstat -tnp | grep -F ${ip}`,
  darwin: (ip) => `netstat -anp tcp | grep -F ${ip}`, windows: (ip) => `Get-NetTCPConnection -RemoteAddress ${ip}`,
};

const num = (v) => typeof v === 'number' && Number.isFinite(v);
const tag = (state, n) => hostTag(n, hostColor(state, n));
const kpi = (k, v, d, level) => h`<div class="card kpi"><span class="k">${k}</span><span class="v" style="font-size:18px${level ? ';color:var(--' + level + ')' : ''}">${v}</span><span class="d">${d}</span></div>`;
const ms = (v) => (num(v) && v >= 0 ? (v < 10 ? v.toFixed(1) : Math.round(v)) + ' ms' : dash);
const stale = (state, x) => offChip(liveness(state, x));

export function ifaceRows(x) {
  const m = x.metrics || {};
  const addrs = (x.inv && x.inv.addrs) || [];
  const byIf = new Map();
  for (const a of addrs) byIf.set(a.iface, [...(byIf.get(a.iface) || []), a.addr]);
  return (m.ifaces || []).map((i) => ({
    ...i,
    addrs: byIf.get(i.name) || [],
    def: i.name === m.defIface,
    wifi: m.wifi && m.wifi.iface === i.name ? m.wifi : null,
  }));
}

function interfaces(state, hs) {
  const rows = hs.filter((x) => x.metrics).flatMap((x) => ifaceRows(x).map((i) => ({ x, i })));
  return h`<section class="card pad"><h2 class="sec">${t('network.interfaces')}</h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.iface')}</th><th>${t('col.kind')}</th><th>${t('col.address')}</th><th>${t('col.link')}</th><th class="n">${t('col.rx')}</th><th class="n">${t('col.tx')}</th></tr></thead><tbody>
    ${rows.map(({ x, i }) => (!isOnline(state, x) ? h`<tr class="offrow" data-key="if-${x.name}-${i.name}"><td>${tag(state, x.name)}${stale(state, x)}</td><td class="mono">${i.name}</td><td class="muted">${i.kind || dash}</td><td class="mono" style="font-size:12px">${i.addrs.length ? i.addrs.slice(0, 2).join(', ') : dash}</td><td><span class="lastv">${t('off.last', { v: i.up ? t('network.up') : t('network.down') })}</span></td><td class="n">${dash}</td><td class="n">${dash}</td></tr>` : h`<tr${row('if|' + x.name + '|' + i.name, i.up ? '' : 'warn')} data-key="if-${x.name}-${i.name}"><td>${tag(state, x.name)}${stale(state, x)}</td><td class="mono">${i.name}${i.def ? h` <span class="chip">${t('network.default')}</span>` : ''}</td><td class="muted">${i.kind || dash}</td>
      <td class="mono" style="font-size:12px">${i.addrs.length ? i.addrs.slice(0, 2).join(', ') : dash}</td>
      <td>${!i.up ? h`<span class="sev warn">${t('network.down')}</span>` : i.wifi && num(i.wifi.signal) ? t('network.signal', { signal: Math.round(i.wifi.signal), quality: Math.round(i.wifi.quality) }) : t('network.up')}</td>
      <td class="n">${rate(i.rx)}</td><td class="n">${rate(i.tx)}</td></tr>`))}</tbody></table></div>` : empty('network.none_ifaces')}</section>`;
}

const probeLabel = (r) => {
  if (r.id === 'gateway') return t('network.reach.gateway', { target: r.targets.join(', ') });
  if (r.id === 'internet') return t('network.reach.internet', { target: r.targets.join(', ') });
  if (r.id === 'dns') return t('network.reach.dns');
  return r.targets.join(', ');
};

// Worst state of one reachability row: crit when a host failed it twice, warn on one failure.
const reachLevel = (r) => {
  const ps = Object.values(r.cells || {});
  return ps.some((p) => !p.ok && p.fails >= 2) ? 'crit' : ps.some((p) => !p.ok) ? 'warn' : '';
};

function reachability(state, hs) {
  const cols = hs.filter((x) => x.inv && (x.inv.reach || []).length);
  const rows = reachMatrix(cols);
  return h`<section class="card pad"><h2 class="sec">${t('network.reach')} <span class="r">${t('network.reach.sub')}</span></h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.target')}</th>${cols.map((x) => h`<th>${x.name}${stale(state, x)}</th>`)}</tr></thead><tbody>
    ${rows.map((r) => h`<tr${row('rc|' + r.id, reachLevel(r))} data-key="rc-${r.id}"><td>${probeLabel(r)}</td>${cols.map((x) => {
      const p = r.cells[x.name];
      if (!p) return h`<td class="mono" style="color:var(--fg-3)">${dash}</td>`;
      if (!isOnline(state, x)) return h`<td class="mono"><span class="lastv">${t('off.last', { v: p.ok ? ms(p.ms) : t('network.reach.fail') })}</span></td>`;
      return p.ok ? h`<td class="mono" style="color:var(--good)">${ms(p.ms)}</td>` : h`<td class="mono" style="color:var(--${p.fails >= 2 ? 'crit' : 'warn'})" title="${p.err || ''}">${t('network.reach.fail')}</td>`;
    })}</tr>`)}</tbody></table></div>` : empty('network.none_reach')}</section>`;
}

function tailscale(state, x) {
  if (!x) return h`<section class="card pad"><h2 class="sec">${t('network.tailscale')}</h2>${empty('network.none_ts')}</section>`;
  // Peers as seen by a host that stopped reporting are not current: say so instead of listing them.
  if (!isOnline(state, x)) return h`<section class="card pad"><h2 class="sec">${t('network.tailscale')} ${tag(state, x.name)}</h2>${offLine(liveness(state, x))}</section>`;
  const ts = x.state.tailscale;
  const peers = [...(ts.peers || [])].sort((a, b) => (b.online - a.online) || (a.name < b.name ? -1 : 1));
  return h`<section class="card pad" data-key="ts"><h2 class="sec">${t('network.tailscale')} <span class="r">${t('network.ts_seen_from', { host: x.name })}</span></h2>
    <div class="tbl-wrap"><table><thead><tr><th>${t('col.peer')}</th><th>${t('col.ip')}</th><th>${t('col.os')}</th><th>${t('col.path')}</th></tr></thead><tbody>
      <tr${row('tp|' + (ts.self || ''))} data-key="tp-self"><td class="mono">${ts.self || dash}</td><td class="mono">${ts.ip || dash}</td><td>${dash}</td><td>${t('network.self')}</td></tr>
      ${peers.map((p) => h`<tr${row('tp|' + p.name)} data-key="tp-${p.name}"><td class="mono">${p.name}</td><td class="mono">${p.ip || dash}</td><td class="muted">${p.os || dash}</td><td>${!p.online ? h`<span class="sev muted">${t('network.offline')}</span>` : p.direct ? t('network.direct') : p.relay ? t('network.relay', { r: p.relay }) : t('network.relay_plain')}</td></tr>`)}</tbody></table></div></section>`;
}

function remotes(state, hs) {
  const rows = hs.filter((x) => x.metrics && isOnline(state, x)).flatMap((x) => (x.metrics.remotes || []).map((r) => ({ x, r })))
    .sort((a, b) => b.r.n - a.r.n).slice(0, 15);
  return h`<section class="card pad"><h2 class="sec">${t('network.remotes')} <span class="r">${t('network.remotes.sub')}</span></h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.host')}</th><th>${t('col.remote')}</th><th class="n">${t('col.conns')}</th></tr></thead><tbody>
    ${rows.map(({ x, r }) => h`<tr${row('rm|' + x.name + '|' + r.addr)} data-key="rm-${x.name}-${r.addr}"><td>${tag(state, x.name)}</td><td class="mono">${r.addr}</td><td class="n">${String(r.n)}</td></tr>`)}</tbody></table></div>` : empty('network.none_remotes')}</section>`;
}

// Host shown in the Configure section (kept while the page is open).
let pick = '';
export function configHost(state, v, chosen) {
  const names = hosts(state).map((x) => x.name);
  if (chosen && names.includes(chosen)) return chosen;
  return names.find((n) => hostMode(hostView(v, n)) === 'ready') || names.find((n) => hostView(v, n)) || names[0] || '';
}

// ---- inspector ----
const hostLink = (n) => [t('insp.open_host'), '#host/' + encodeURIComponent(n)];

export function inspect(state, sel) {
  const parts = sel.split('|');
  const hs = hosts(state);
  const kind = parts[0];
  if (kind === 'if') {
    const x = hs.find((y) => y.name === parts[1]);
    const i = x && x.metrics && ifaceRows(x).find((v) => v.name === parts.slice(2).join('|'));
    if (!i) return null;
    return {
      sev: i.up ? 'ok' : 'warn', kind: t('insp.kind.iface'), title: i.name + (i.def ? ' · ' + t('network.default') : ''), host: x.name,
      kv: [[t('col.kind'), i.kind || dash], [t('col.link'), i.up ? t('network.up') : t('network.down')], [t('col.address'), i.addrs.length ? i.addrs.join('\n') : dash],
        ...(i.wifi ? [['Wi-Fi', [i.wifi.ssid, i.wifi.bssid, num(i.wifi.signal) ? t('network.signal', { signal: Math.round(i.wifi.signal), quality: Math.round(i.wifi.quality) }) : ''].filter(Boolean).join(' · ')]] : []),
        [t('col.rx'), rate(i.rx)], [t('col.tx'), rate(i.tx)]],
      cmds: [`ip addr show ${i.name}`, `ip -s link show ${i.name}`, ...(i.wifi ? [`iw dev ${i.name} link`] : [])],
      related: eventsWhere(state, (e) => e.host === x.name && (String(e.msg || '').includes(i.name) || (e.fields && e.fields.iface === i.name))),
      links: [hostLink(x.name)],
    };
  }
  if (kind === 'rc') {
    const cols = hs.filter((x) => x.inv && (x.inv.reach || []).length);
    const r = reachMatrix(cols).find((v) => v.id === parts.slice(1).join('|'));
    if (!r) return null;
    const lv = reachLevel(r);
    return {
      sev: lv || 'ok', kind: t('insp.kind.reach'), title: probeLabel(r),
      body: h`<table class="insp-kv"><tbody>${cols.filter((x) => r.cells[x.name]).map((x) => { const p = r.cells[x.name]; return h`<tr><th>${tag(state, x.name)}</th><td class="mono">${p.ok ? h`<span style="color:var(--good)">${ms(p.ms)}</span>` : h`<span style="color:var(--${p.fails >= 2 ? 'crit' : 'warn'})">${t('network.reach.fail')}${p.fails > 1 ? ' ×' + p.fails : ''}</span>${p.err ? h`<br><span class="muted">${p.err}</span>` : ''}`}<br><span class="muted">${p.target || ''}</span></td></tr>`; })}</tbody></table>`,
      cmds: r.id === 'dns' ? ['resolvectl status', 'resolvectl query example.com'] : r.targets.slice(0, 2).map((tg) => (String(tg).includes(':') && !String(tg).startsWith('[') && String(tg).split(':').length === 2 ? `nc -zv -w3 ${tg.replace(':', ' ')}` : `ping -c3 ${tg}`)),
      related: eventsWhere(state, (e) => String(e.code || '').startsWith('reach') || String(e.code || '').startsWith('alert.reach')),
    };
  }
  if (kind === 'tp') {
    const x = hs.find((y) => y.state && y.state.tailscale);
    const ts = x && x.state.tailscale;
    if (!ts) return null;
    const name = parts.slice(1).join('|');
    if (name === (ts.self || '')) {
      return { sev: 'ok', kind: t('insp.kind.peer'), title: ts.self || dash, kv: [[t('col.ip'), ts.ip || dash], [t('col.path'), t('network.self')]], cmds: ['tailscale status', 'tailscale netcheck'] };
    }
    const p = (ts.peers || []).find((v) => v.name === name);
    if (!p) return null;
    return {
      sev: p.online ? 'ok' : 'muted', kind: t('insp.kind.peer'), title: p.name,
      kv: [[t('col.ip'), p.ip || dash], [t('col.os'), p.os || dash], [t('col.path'), !p.online ? t('network.offline') : p.direct ? t('network.direct') : p.relay ? t('network.relay', { r: p.relay }) : t('network.relay_plain')]],
      cmds: p.ip ? [`tailscale ping ${p.ip}`, `tailscale whois ${p.ip}`] : [],
      related: p.ip ? eventsWhere(state, (e) => String(e.msg || '').includes(p.ip) || (e.fields && e.fields.ip === p.ip)) : [],
      links: hs.some((y) => y.name === p.name) ? [hostLink(p.name)] : [],
    };
  }
  if (kind === 'rm') {
    const x = hs.find((y) => y.name === parts[1]);
    const addr = parts.slice(2).join('|');
    const r = x && x.metrics && (x.metrics.remotes || []).find((v) => v.addr === addr);
    if (!r) return null;
    const ip = String(addr).replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    return {
      sev: 'info', kind: t('insp.kind.remote'), title: addr, host: x.name,
      kv: [[t('col.conns'), String(r.n)]],
      cmds: [CONN_CMD[platformOf(x)](ip), `whois ${ip}`],
      related: eventsWhere(state, (e) => e.host === x.name && (String(e.msg || '').includes(ip) || (e.fields && e.fields.ip === ip))),
      links: [hostLink(x.name)],
    };
  }
  return null;
}

export function render(state) {
  const hs = hosts(state);
  const cfgHost = configHost(state, getView(), pick);
  const live = hs.filter((x) => isOnline(state, x));
  const inet = internetState(live);
  const gw = live.map((x) => ((x.inv && x.inv.reach) || []).find((p) => p.id === 'gateway')).filter(Boolean);
  const dns = live.map((x) => ((x.inv && x.inv.reach) || []).find((p) => p.id === 'dns')).filter(Boolean);
  const dnsOk = dns.filter((p) => p.ok);
  const tsHost = hs.find((x) => x.state && x.state.tailscale && isOnline(state, x)) || hs.find((x) => x.state && x.state.tailscale);
  const ts = tsHost && isOnline(state, tsHost) ? tsHost.state.tailscale : null;
  const peers = ts ? ts.peers || [] : [];
  const direct = peers.filter((p) => p.online && p.direct).length;
  const est = live.reduce((n, x) => n + ((x.metrics && x.metrics.tcp && x.metrics.tcp.ESTABLISHED) || 0), 0);
  const gwOk = gw.filter((p) => p.ok);
  // Alerts and hosts whose checks could not run win over "online" / "working".
  const inetR = rowState(state, 'internet', { level: inet.known && inet.ok < inet.known ? 'crit' : 'good', has: inet.known > 0 });
  const dnsR = rowState(state, 'dns', { level: dns.length && dnsOk.length < dns.length ? 'warn' : '', has: dns.length > 0 });
  return h`<p class="sub">${t('page.network.sub')}</p>${pinBar('network', state)}
  ${areaAlerts(state, 'network')}
  <div class="g4">
    ${kpi(t('network.k.internet'), inet.known ? t(inet.ok === inet.known && !inetR.alerts ? 'network.k.online' : inet.ok ? 'network.k.partial' : 'network.k.offline', { ok: inet.ok, n: inet.known }) : dash,
      inetR.note && inet.known ? inetR.note : inet.known ? t('network.k.internet_d', { gw: gwOk.length ? ms(Math.min(...gwOk.map((p) => p.ms))) : dash, inet: ms(inet.ms) }) : t('network.k.no_data'),
      inet.known || inetR.touched ? inetR.level : '')}
    ${kpi('DNS', dns.length && !(dnsR.alerts && dnsOk.length === dns.length) ? (dnsOk.length === dns.length ? t('network.k.dns_ok') : t('network.k.dns_bad', { n: dns.length - dnsOk.length })) : dash,
      dnsR.note && dns.length ? dnsR.note : dnsOk.length ? t('network.k.dns_d', { ms: ms(Math.min(...dnsOk.map((p) => p.ms))) }) : t('network.k.no_data'), dns.length || dnsR.touched ? dnsR.level : '')}
    ${kpi('Tailscale', ts ? t('network.k.peers', { n: ts.online ?? 0, m: ts.total ?? 0 }) : dash, ts ? t('network.k.direct', { n: direct }) : t('network.none_ts'), '')}
    ${kpi(t('network.k.tcp'), String(est), t('network.k.tcp_d', { n: live.length }), '')}
  </div>
  ${interfaces(state, hs)}
  <div class="g2">${reachability(state, hs)}${tailscale(state, tsHost)}</div>
  ${remotes(state, hs)}
  ${configureSection(state, getView(), cfgHost, { picker: hs.map((x) => x.name) })}`;
}

export function mount(root, state) {
  let cur = state;
  const c = mountConfigure(root, {
    host: () => configHost(cur, getView(), pick),
    onPick: (n) => { pick = n; document.dispatchEvent(new Event('noc:invalidate')); },
  });
  return {
    update(s2) { cur = s2; },
    destroy() { c.destroy(); pick = ''; },
  };
}
