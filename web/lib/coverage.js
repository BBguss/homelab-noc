// Data coverage: what each host's agent can read, and what to do where it cannot. Built from the
// collector statuses in the inventory (CollectorStatus{name,state,msg,reason,tool,ok_at}); agents
// that send no reason or no status at all are read from the message, or shown as unknown. No DOM.
import { platformOf } from './hostos.js';

const MIN = 60000;
/** A good reading older than this is old data ... */
export const STALE_MS = 10 * MIN;
const arr = (v) => (Array.isArray(v) ? v : []);
const inv = (x) => (x && x.inv) || {};
const st = (x) => (x && x.state) || {};
const met = (x) => (x && x.metrics) || null;

export const GROUPS = ['system', 'storage', 'network', 'security', 'services', 'backup'];

// names: collector names of new and old agents (Linux and macOS may use different ones);
// optional: a missing program only means this host does not use it; every: how often it runs
// when that is rarer than STALE_MS; seen: an older agent sent data although it reports no status.
export const SOURCES = [
  { id: 'metrics', group: 'system', names: [], seen: (x) => !!met(x) },
  { id: 'hardware', group: 'system', names: ['hardware'], seen: (x) => !!inv(x).hardware },
  { id: 'cpu_temp', group: 'system', names: ['cpu_temp'], seen: (x) => !!met(x) && met(x).cpuTemp > 0 },
  { id: 'gpu', group: 'system', names: ['gpu'], seen: (x) => arr(met(x) && met(x).gpus).length > 0 },
  { id: 'pressure', group: 'system', names: ['psi', 'mem_pressure'], seen: (x) => !!(met(x) && met(x).psi) },
  { id: 'oom', group: 'system', names: ['oom'] },
  { id: 'log', group: 'system', names: ['log', 'journald', 'journal'] },
  { id: 'updates', group: 'system', names: ['updates'], every: 360 * MIN, seen: (x) => !!inv(x).updates },
  { id: 'ups', group: 'system', names: ['ups'], optional: true, seen: (x) => arr(inv(x).ups).length > 0 },
  { id: 'mounts', group: 'storage', names: ['mounts'], seen: (x) => arr(inv(x).mounts).length > 0 },
  { id: 'smart', group: 'storage', names: ['smart'], seen: (x) => arr(inv(x).smart).length > 0 },
  { id: 'zfs', group: 'storage', names: ['zfs'], optional: true, seen: (x) => arr(inv(x).zpools).length > 0 },
  { id: 'syno', group: 'storage', names: ['syno'], optional: true, seen: (x) => !!inv(x).syno },
  { id: 'reach', group: 'network', names: ['reach'], seen: (x) => arr(inv(x).reach).length > 0 },
  { id: 'wifi', group: 'network', names: ['wifi'], seen: (x) => !!(met(x) && met(x).wifi) },
  { id: 'tailscale', group: 'network', names: ['tailscale'], optional: true, seen: (x) => !!st(x).tailscale },
  { id: 'firewall', group: 'security', names: ['firewall'], seen: (x) => !!inv(x).firewall },
  { id: 'ports', group: 'security', names: ['ports'], seen: (x) => arr(inv(x).ports).length > 0 },
  { id: 'sessions', group: 'security', names: ['sessions'], seen: (x) => Array.isArray(st(x).sessions) },
  { id: 'certs', group: 'security', names: ['certs'], config: true, seen: (x) => arr(inv(x).certs).length > 0 },
  { id: 'units', group: 'services', names: ['units', 'systemd'], seen: (x) => arr(inv(x).units).length > 0 },
  { id: 'docker', group: 'services', names: ['docker'], optional: true, seen: (x) => Array.isArray(inv(x).containers) },
  { id: 'pm2', group: 'services', names: ['pm2'], optional: true, seen: (x) => arr(st(x).pm2).length > 0 },
  { id: 'virt', group: 'services', names: ['virt'], optional: true, seen: (x) => !!inv(x).virt },
  { id: 'backups', group: 'backup', names: ['backups'], config: true, seen: (x) => arr(inv(x).backups).length > 0 },
];
// Part of "CPU, memory, load": no row of their own.
const FOLDED = new Set(['load', 'top_procs']);
const KNOWN = new Set(SOURCES.flatMap((s) => s.names));

// Why an older agent (no `reason`) has no data, from its message.
function reasonOf(c) {
  if (c.reason) return { reason: c.reason, tool: c.tool || '' };
  const msg = String(c.msg || '');
  if (c.state === 'denied') return { reason: 'denied', tool: '' };
  if (c.state === 'error') return { reason: /timed out/i.test(msg) ? 'timeout' : 'failed', tool: '' };
  if (/not supported/i.test(msg)) return { reason: 'unsupported', tool: '' };
  const m = /^(\S+) not installed/.exec(msg);
  if (m) return { reason: 'not_installed', tool: m[1] };
  if (/^no ufw or nft/i.test(msg)) return { reason: 'not_installed', tool: 'ufw' };
  if (/^no apt-check/i.test(msg)) return { reason: 'not_installed', tool: 'update-notifier' };
  return { reason: 'not_present', tool: '' };
}

const FIXABLE = new Set(['denied', 'error', 'timeout', 'stale']);
const rank = (c) => (c.state === 'ok' ? 0 : reasonOf(c).reason === 'unsupported' ? 2 : 1);

/** One source on one host: {id, group, state, tool, msg, okAt, fix (needs action), counts (part of
 *  "n of m"), source}. state: read | unsupported | not_present | not_installed | denied | error |
 *  timeout | stale | unknown. `now` = the time the host last reported: the age of a reading on a
 *  host that is down says nothing about the collector. */
export function sourceStatus(host, src, now) {
  const cs = arr(inv(host).collectors).filter((c) => src.names.includes(c.name)).sort((a, b) => rank(a) - rank(b));
  const c = cs[0];
  const base = { id: src.id, group: src.group, source: src, tool: '', msg: '', okAt: 0 };
  const done = (state, more = {}) => {
    const optional = src.optional && state === 'not_installed';
    return { ...base, ...more, state, fix: FIXABLE.has(state) || (state === 'not_installed' && !optional),
      counts: !(optional || state === 'unsupported' || state === 'not_present') };
  };
  if (!c) return done(src.seen && src.seen(host) ? 'read' : 'unknown');
  const more = { msg: String(c.msg || ''), okAt: Number(c.ok_at) || 0 };
  if (c.state === 'ok') {
    const limit = Math.max(STALE_MS, (src.every || 0) * 2 + STALE_MS);
    return done(more.okAt > 0 && now - more.okAt > limit ? 'stale' : 'read', more);
  }
  const r = reasonOf(c);
  return done(r.reason === 'failed' ? 'error' : r.reason, { ...more, tool: r.tool });
}

/** Every source of a host, in group order, plus collectors this UI does not know (shown by name). */
export function hostCoverage(host, now) {
  const at = Math.min(now || Infinity, (host && host.lastSeen) || now || 0);
  const extra = arr(inv(host).collectors).filter((c) => c.name && !KNOWN.has(c.name) && !FOLDED.has(c.name))
    .map((c) => ({ id: c.name, group: 'system', names: [c.name], other: true }));
  const all = [...SOURCES, ...extra].map((s) => sourceStatus(host, s, at));
  return all.sort((a, b) => GROUPS.indexOf(a.group) - GROUPS.indexOf(b.group));
}

/** {read, total, fix, unknown} of hostCoverage(); sources the host cannot have are not in `total`. */
export function coverageSummary(list) {
  const c = list.filter((x) => x.counts);
  return { read: c.filter((x) => x.state === 'read').length, total: c.length,
    fix: c.filter((x) => x.fix).length, unknown: c.filter((x) => x.state === 'unknown').length };
}

/** State of one source by id. */
export function coverageOf(host, id, now) {
  const src = SOURCES.find((s) => s.id === id);
  return src ? sourceStatus(host, src, Math.min(now || Infinity, (host && host.lastSeen) || now || 0)) : null;
}

// ---- how to fix ----
// Program -> package per package manager. No entry = say what is missing, without a command.
const PKG = {
  smartctl: { apt: 'smartmontools', brew: 'smartmontools', winget: 'smartmontools.smartmontools' },
  ufw: { apt: 'ufw' }, nft: { apt: 'nftables' },
  'update-notifier': { apt: 'update-notifier-common' }, 'apt-check': { apt: 'update-notifier-common' },
  zpool: { apt: 'zfsutils-linux' }, zfs: { apt: 'zfsutils-linux' },
  upsc: { apt: 'nut-client', brew: 'nut' }, apcaccess: { apt: 'apcupsd', brew: 'apcupsd' },
  docker: { apt: 'docker.io' }, sensors: { apt: 'lm-sensors' }, nvme: { apt: 'nvme-cli' },
  tailscale: { brew: 'tailscale' }, ss: { apt: 'iproute2' },
};
const OTHER_LINUX = /fedora|red hat|rhel|centos|alma|rocky|suse|arch|alpine|manjaro|nixos|void/i;

/** Exact install command for `tool` on this host, or ''. */
export function installCmd(host, tool) {
  // "upsc/apcaccess", "ufw/nft": either will do, the first is the usual one.
  const pkg = PKG[String(tool || '').split('/')[0]];
  if (!pkg) return '';
  const p = platformOf(host);
  const os = String(st(host).os || '');
  if (p === 'linux') {
    if (!pkg.apt || OTHER_LINUX.test(os)) return '';
    // Proxmox VE is administered as root and ships without sudo.
    const pve = /proxmox/i.test(os) || (inv(host).virt && inv(host).virt.kind === 'pve');
    return (pve ? '' : 'sudo ') + 'apt install ' + pkg.apt;
  }
  if (p === 'darwin') return pkg.brew ? 'brew install ' + pkg.brew : '';
  if (p === 'windows') return pkg.winget ? 'winget install ' + pkg.winget : '';
  return '';
}

const AGENT_STATUS = { linux: 'systemctl status noc-agent', syno: 'sudo systemctl status noc-agent', darwin: 'sudo launchctl print system/local.noc.agent', windows: 'Get-Service noc-agent' };
const AGENT_LOG = { linux: 'journalctl -u noc-agent -n 50', syno: 'sudo journalctl -u noc-agent -n 50', darwin: 'tail -n 50 /var/log/noc-agent.log', windows: 'Get-Content "$env:ProgramData\\noc\\agent.log" -Tail 50' };

/** What to do about a source status: {key: i18n key, cmd}. */
export function fixFor(host, s) {
  const p = platformOf(host);
  switch (s.state) {
    case 'not_installed': {
      const cmd = installCmd(host, s.tool);
      return { key: cmd ? 'cov.fix.not_installed' : p === 'syno' ? 'cov.fix.not_installed_syno' : 'cov.fix.not_installed_manual', cmd };
    }
    case 'denied': return { key: 'cov.fix.denied', cmd: AGENT_STATUS[p] };
    case 'error': return { key: 'cov.fix.error', cmd: AGENT_LOG[p] };
    case 'timeout': return { key: 'cov.fix.timeout', cmd: AGENT_LOG[p] };
    case 'stale': return { key: 'cov.fix.stale', cmd: AGENT_STATUS[p] };
    case 'unknown': return { key: 'cov.fix.unknown', cmd: '' };
    case 'not_present': return { key: s.source.config ? 'cov.fix.config' : 'cov.fix.none', cmd: '' };
    default: return { key: 'cov.fix.none', cmd: '' };
  }
}
