// Pure helpers over the phase 3 host inventory (host.inv): units, containers, firewall,
// listening ports, reachability. No DOM; pages turn the results into markup.

const DAY = 86400000;

// Which collectors produced data; absent ones are hidden, failing ones are shown.
export function collectorList(inv) {
  return ((inv && inv.collectors) || []).filter((c) => c.state !== 'absent');
}

// ---- systemd ----
// Interesting first: failed, then restarted, then changed in the last 24 h; then by name.
export function unitRank(u, now) {
  if (u.active === 'failed') return 0;
  if (u.restarts > 0) return 1;
  if (u.since > 0 && now - u.since < DAY && u.active !== 'inactive') return 2;
  return 3;
}

export function sortUnits(rows, now) {
  return [...rows].sort((a, b) => unitRank(a, now) - unitRank(b, now)
    || (b.restarts || 0) - (a.restarts || 0) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

// {running, failed, total} over service units that are loaded.
export function unitCounts(units) {
  let running = 0, failed = 0;
  for (const u of units || []) {
    if (u.sub === 'running') running++;
    if (u.active === 'failed') failed++;
  }
  return { running, failed, total: (units || []).length };
}

export const unitLevel = (u) => (u.active === 'failed' ? 'crit' : u.active === 'activating' || u.sub === 'auto-restart' ? 'warn' : u.active === 'active' ? 'ok' : 'muted');

// ---- docker ----
export function ctrLevel(c) {
  if (c.state === 'restarting' || c.oomKilled || c.health === 'unhealthy') return 'crit';
  if (c.state === 'exited' && c.exitCode !== 0) return 'warn';
  if (c.state === 'running') return c.health === 'starting' ? 'warn' : 'ok';
  return 'muted';
}

// Short display name: swarm tasks `svc.1.<task id>` → `svc.1`.
export function ctrName(c) {
  const g = c.group || '';
  if (g && c.name.startsWith(g + '.')) {
    const m = /^(\d+)\./.exec(c.name.slice(g.length + 1));
    if (m) return g + '.' + m[1];
  }
  return c.name;
}

// Image without the digest: `postgres:16@sha256:…` → `postgres:16`.
export const ctrImage = (img) => String(img || '').replace(/@sha256:[0-9a-f]+$/, '');

// Port list for a table cell: first `n`, then "+k more" (full list goes in the title).
export function ctrPorts(ports, n = 3) {
  const a = ports || [];
  return { text: a.slice(0, n).join(', ') + (a.length > n ? ' +' + (a.length - n) : ''), full: a.join(', ') };
}

export const memNearLimit = (c) => c.memLimit > 0 && c.mem >= 0.9 * c.memLimit;

// ---- firewall ----
const PORTNAMES = { 22: 'SSH', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS', 445: 'Samba', 139: 'Samba', 2049: 'NFS', 3389: 'RDP', 5432: 'PostgreSQL', 3306: 'MySQL', 6379: 'Redis', 27017: 'MongoDB', 631: 'printing (CUPS)', 41641: 'Tailscale' };

export function portName(to) {
  const m = /^(\d+)/.exec(String(to || ''));
  return m ? PORTNAMES[Number(m[1])] || '' : '';
}

// A ufw rule in plain words, as an i18n key + params (pages call t()).
export function plainRule(r) {
  const act = String(r.action || '').toUpperCase();
  const out = act.includes('OUT');
  const verb = act.startsWith('ALLOW') ? 'allow' : act.startsWith('LIMIT') ? 'limit' : act.startsWith('REJECT') ? 'reject' : 'deny';
  const what = r.to && r.to !== 'Anywhere' ? (portName(r.to) ? portName(r.to) + ' (' + r.to + ')' : r.to) : '';
  const from = !r.from || r.from === 'Anywhere' ? '' : r.from;
  // Empty what/from mean "every port" / "anywhere"; the page fills those in its language.
  return { key: 'fw.rule.' + verb + (out ? '_out' : ''), params: { what, from } };
}

// Firewall table row values for one host (null when the host does not report a firewall).
export function fwSummary(inv) {
  const f = inv && inv.firewall;
  if (!f) return null;
  return {
    kind: f.kind,
    active: !!f.active,
    defaultIn: f.defaultIn || '',
    rules: f.kind === 'ufw' ? (f.rules || []).length : f.ruleCount || (f.rules || []).length,
    blocked: typeof f.blocked24h === 'number' && f.blocked24h >= 0 ? f.blocked24h : null,
    top: (f.topBlocked || [])[0] || null,
    blockedFrom: f.blockedFrom || '',
  };
}

// ---- addresses ----
const v4 = (a) => /^\d+\.\d+\.\d+\.\d+$/.test(a);
const oct = (a) => a.split('.').map(Number);
export function addrClass(addr) {
  const a = String(addr || '').split('/')[0];
  if (a === '0.0.0.0' || a === '::' || a === '*') return 'any';
  if (a === '::1' || a.startsWith('127.')) return 'local';
  if (v4(a)) {
    const [x, y] = oct(a);
    if (x === 10 || (x === 172 && y >= 16 && y < 32) || (x === 192 && y === 168)) return 'lan';
    if (x === 100 && y >= 64 && y < 128) return 'tailscale';
    if (x === 169 && y === 254) return 'link';
    return 'public';
  }
  const l = a.toLowerCase();
  if (l.startsWith('fd7a:115c:a1e0')) return 'tailscale';
  if (l.startsWith('fe80')) return 'link';
  if (/^f[cd]/.test(l)) return 'lan';
  return l.includes(':') ? 'public' : 'lan';
}

const ruleMatches = (r, l) => {
  const m = /^(\d+)(?::(\d+))?(?:\/(\w+))?$/.exec(String(r.to || '').trim());
  if (!m) return r.to === 'Anywhere';
  const lo = Number(m[1]), hi = m[2] ? Number(m[2]) : lo;
  return l.port >= lo && l.port <= hi && (!m[3] || m[3] === l.proto);
};

// Who can connect to a listening socket: {key, params, level} (i18n key `reach.*`).
// level: good = this host only, '' = expected, warn = wide open on a LAN, crit = internet.
export function reachableFrom(l, inv) {
  let cls = addrClass(l.addr);
  // A socket bound to one global IPv6 (often a tunnel such as WARP): treat like a LAN address.
  if (cls === 'public' && String(l.addr).includes(':')) cls = 'lan';
  if (cls === 'local') return { key: 'reach.local', params: {}, level: 'good' };
  const f = inv && inv.firewall;
  // Public IPv4 only (global IPv6 is often a tunnel or held by the router): same as the hub's rule.
  const publicAddr = ((inv && inv.addrs) || []).some((a) => !String(a.addr).includes(':') && addrClass(a.addr) === 'public');
  const filtering = f && f.active && /^(deny|drop|reject)$/.test(f.defaultIn || '');
  if (cls === 'tailscale') return { key: 'reach.tailscale', params: {}, level: '' };
  if (!filtering) {
    if (cls === 'public' || (cls === 'any' && publicAddr)) return { key: 'reach.internet_open', params: {}, level: 'crit' };
    if (!f) return { key: cls === 'any' ? 'reach.all_nofw' : 'reach.lan_nofw', params: {}, level: cls === 'any' ? 'warn' : '' };
    return { key: 'reach.all_fwoff', params: {}, level: 'warn' };
  }
  // ufw: find ALLOW IN rules for this port (nftables rules are not translated: say "filtered").
  if (f.kind !== 'ufw') return { key: 'reach.filtered', params: {}, level: '' };
  const allow = (f.rules || []).filter((r) => /^(ALLOW|LIMIT) IN/.test(String(r.action || '')) && ruleMatches(r, l));
  if (!allow.length) return { key: 'reach.blocked', params: {}, level: 'good' };
  const froms = [...new Set(allow.map((r) => r.from || 'Anywhere'))];
  if (froms.includes('Anywhere')) {
    return publicAddr ? { key: 'reach.internet_allowed', params: {}, level: 'crit' } : { key: 'reach.anywhere', params: {}, level: 'warn' };
  }
  return { key: 'reach.from', params: { from: froms.join(', ') }, level: '' };
}

// Listening sockets worth showing: drop exact v4/v6 twins of the same program and port.
export function listenRows(ports) {
  const seen = new Set();
  const out = [];
  for (const p of ports || []) {
    const fam = p.addr === '::' ? '0.0.0.0' : p.addr;
    const k = p.proto + '|' + p.port + '|' + fam + '|' + (p.prog || '');
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(p);
  }
  return out;
}

// ---- reachability matrix ----
// Rows: probe ids in a stable order (gateway, internet, dns, then custom), columns: hosts.
export function reachMatrix(hostList) {
  const order = ['gateway', 'internet', 'dns'];
  const rows = new Map();
  for (const x of hostList) {
    for (const p of (x.inv && x.inv.reach) || []) {
      const r = rows.get(p.id) || { id: p.id, kind: p.kind, targets: new Set(), cells: {} };
      r.targets.add(p.target);
      r.cells[x.name] = p;
      rows.set(p.id, r);
    }
  }
  const rank = (id) => (order.includes(id) ? order.indexOf(id) : 9);
  return [...rows.values()].sort((a, b) => rank(a.id) - rank(b.id) || (a.id < b.id ? -1 : 1))
    .map((r) => ({ ...r, targets: [...r.targets] }));
}

// Internet tile: hosts whose internet probe is ok vs reporting it.
export function internetState(hostList) {
  const probes = hostList.map((x) => ((x.inv && x.inv.reach) || []).find((p) => p.id === 'internet')).filter(Boolean);
  const ok = probes.filter((p) => p.ok);
  return { known: probes.length, ok: ok.length, ms: ok.length ? Math.min(...ok.map((p) => p.ms)) : null };
}
