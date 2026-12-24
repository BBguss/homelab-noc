// Host actions ("Configure"): pure helpers for the firewall / sharing / port-forward UI.
// No DOM access. Server contract: crates/noc-web/src/actions.rs and noc_domain::action
// (Action is {kind, ...} in snake_case; Plan steps are {op: run|input|write|remove}).
import { t } from './i18n.js';

// Same names as noc_domain::action::service_name.
const SERVICES = {
  21: 'FTP', 22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 139: 'NetBIOS', 443: 'HTTPS', 445: 'Samba',
  1194: 'OpenVPN', 2049: 'NFS', 3389: 'RDP', 5900: 'VNC', 8080: 'HTTP-alt', 51820: 'WireGuard',
};

// Quick choices for the add-rule form; "custom" leaves the fields to the user.
export const PRESETS = [
  { id: 'ssh', label: 'SSH', ports: '22', proto: 'tcp' },
  { id: 'http', label: 'HTTP', ports: '80', proto: 'tcp' },
  { id: 'https', label: 'HTTPS', ports: '443', proto: 'tcp' },
  { id: 'samba', label: 'Samba', ports: '445', proto: 'tcp' },
  { id: 'dns', label: 'DNS', ports: '53', proto: 'any' },
  { id: 'rdp', label: 'RDP', ports: '3389', proto: 'tcp' },
  { id: 'vnc', label: 'VNC', ports: '5900', proto: 'tcp' },
  { id: 'wireguard', label: 'WireGuard', ports: '51820', proto: 'udp' },
  { id: 'custom', label: '', ports: '', proto: 'tcp' },
];
export const presetById = (id) => PRESETS.find((p) => p.id === id) || null;

export const VERDICTS = ['allow', 'deny', 'reject', 'limit'];
export const POLICIES = ['allow', 'deny', 'reject'];
export const PROTOS = ['tcp', 'udp', 'any'];
export const GROUPS = ['firewall', 'sharing'];

export const DEFAULT_ALLOW_FILE = '/etc/noc/actions.allow';
// The installed agent unit has ProtectSystem=full (/etc read-only): actions need these paths.
export const RW_PATHS = ['/etc/noc', '/etc/ufw', '/etc/default', '/etc/sysctl.d', '/etc/dnsmasq.d', '/etc/systemd/system'];

const has = (k) => t(k) !== k;

// "22/tcp", "6000:6007/udp", "53" (tcp+udp), or "all ports".
export function portsText(proto, ports) {
  if (!ports) return proto && proto !== 'any' ? t('act.all_ports_proto', { proto }) : t('act.all_ports');
  return proto && proto !== 'any' ? ports + '/' + proto : ports;
}

// "SSH (22/tcp)" or "8000/tcp".
export function whatText(proto, ports) {
  const p = portsText(proto, ports);
  const name = ports && /^\d+$/.test(ports) ? SERVICES[Number(ports)] : null;
  return name ? name + ' (' + p + ')' : p;
}

const fromText = (from) => (from ? t('act.from', { from }) : t('act.from_any'));

export function ruleText(r) {
  const x = r || {};
  return t('act.verdict.' + x.verdict) + ' ' + whatText(x.proto, x.ports) + ' ' + fromText(x.from) + (x.comment ? ' · ' + x.comment : '');
}

// Plain-language summary of an action in the current language.
export function actionSummary(a) {
  const x = a || {};
  switch (x.kind) {
    case 'fw_enable': return t('act.sum.fw_enable');
    case 'fw_disable': return t('act.sum.fw_disable');
    case 'fw_default': return t('act.sum.fw_default', { policy: t('act.policy.' + x.policy) });
    case 'fw_add': return ruleText(x.rule);
    case 'fw_delete': return t('act.sum.fw_delete', { rule: ruleText(x.rule) });
    case 'share_on': return t('act.sum.share_on', { uplink: x.share.uplink, lan: x.share.lan }) + (x.share.dhcp ? ' · DHCP' : '');
    case 'share_off': return t('act.sum.share_off');
    case 'agent_update': return t('act.sum.agent_update', { build: x.build || '?' });
    case 'forward_add':
    case 'forward_delete': {
      const f = x.fwd || {};
      const p = { what: whatText(f.proto, String(f.port)), iface: f.iface, to: f.to + ':' + (f.to_port || f.port) };
      return t('act.sum.' + x.kind, p);
    }
    default: return x.kind || '';
  }
}

// A hub/agent Msg {code, msg, params} in the current language (falls back to its English text).
export function msgText(m) {
  if (!m) return '';
  const k = 'act.msg.' + m.code;
  return has(k) ? t(k, m.params || {}) : m.msg || m.code;
}

// Job state → status colour (blue while in flight, green done, red failed, yellow undone).
export function stateLevel(s) {
  if (s === 'done') return 'good';
  if (s === 'failed') return 'crit';
  if (s === 'rolled_back' || s === 'refused' || s === 'lost') return 'warn';
  return 'info';
}
export const isFinal = (s) => ['done', 'failed', 'rolled_back', 'refused', 'lost'].includes(s);

const quote = (a) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(a) ? a : "'" + String(a).replace(/'/g, "'\\''") + "'");

// One entry per plan step: the command line (or file operation) and, for files/stdin, the body.
export function stepLines(steps) {
  return (steps || []).map((s) => {
    const cmd = (s.argv || []).map(quote).join(' ');
    switch (s.op) {
      case 'run': return { line: cmd + (s.check === false ? '  ' + t('act.step.may_fail') : ''), body: '' };
      case 'input': return { line: cmd + ' <<EOF', body: s.input || '' };
      case 'write': return { line: t('act.step.write', { path: s.path, mode: '0' + Number(s.mode || 0).toString(8) }), body: s.content || '' };
      case 'remove': return { line: t('act.step.remove', { path: s.path }), body: '' };
      default: return { line: JSON.stringify(s), body: '' };
    }
  });
}

// Rules the host's firewall backend applies (ufw: what ufw reports; nft: the agent's table).
export function currentRules(ctx) {
  const c = ctx || {};
  if (c.backend === 'ufw') return c.ufwRules || [];
  return (c.managed && c.managed.fw && c.managed.fw.rules) || [];
}

export function enabledGroups(ctx) {
  return ((ctx && ctx.groups) || []).filter((g) => GROUPS.includes(g));
}

// Shell command that turns actions on for the given groups (run as root on the host).
export function enableCmd(ctx, groups = GROUPS) {
  const file = (ctx && ctx.allowFile) || DEFAULT_ALLOW_FILE;
  const dropDir = '/etc/systemd/system/noc-agent.service.d';
  const rw = RW_PATHS.map((p) => '-' + p).join(' ');
  return `echo ${groups.join(',')} | sudo tee ${file} && sudo mkdir -p ${dropDir} && printf '[Service]\\nReadWritePaths=${rw}\\n' | sudo tee ${dropDir}/actions.conf >/dev/null && sudo systemctl daemon-reload && sudo systemctl restart noc-agent`;
}
export const disableCmd = (ctx) => `echo none | sudo tee ${(ctx && ctx.allowFile) || DEFAULT_ALLOW_FILE}`;

// What the Configure section can show for a host: 'none' (agent does not take actions: too old
// or never polled), 'unsupported', 'off' (no group enabled), 'stale' (not polling now), 'ready'.
export function hostMode(hv) {
  if (!hv) return 'none';
  const c = hv.ctx || {};
  if (!c.supported) return 'unsupported';
  if (!enabledGroups(c).length) return 'off';
  if (!hv.connected) return 'stale';
  return 'ready';
}

// ---- form → action (client-side checks; the hub and agent validate again) ----
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
export const isIpv4 = (s) => IPV4.test(String(s || ''));
export function isCidr(s) {
  const v = String(s || '').trim();
  if (v.includes(':')) return /^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(v);
  const [ip, p, ...rest] = v.split('/');
  if (rest.length || !isIpv4(ip)) return false;
  return p === undefined || (/^\d{1,2}$/.test(p) && Number(p) <= 32);
}
const portOk = (n) => /^\d{1,5}$/.test(n) && Number(n) >= 1 && Number(n) <= 65535;
const COMMENT = /^[A-Za-z0-9 _.,:()-]{0,40}$/;

// Port text → canonical "22" / "6000:6007" ('' for none); null when invalid.
export function normPorts(s) {
  const v = String(s || '').trim().replace('-', ':');
  if (!v) return '';
  const [lo, hi, ...rest] = v.split(':');
  if (rest.length || !portOk(lo) || (hi !== undefined && (!portOk(hi) || Number(hi) <= Number(lo)))) return null;
  return hi === undefined ? String(Number(lo)) : Number(lo) + ':' + Number(hi);
}

// {verdict, proto, ports, from, comment} → {action} | {err: i18n key}
export function ruleAction(f) {
  const ports = normPorts(f.ports);
  if (ports === null) return { err: 'act.err.ports' };
  const from = String(f.from || '').trim();
  if (from && !isCidr(from)) return { err: 'act.err.from' };
  if (!ports && !from) return { err: 'act.err.target' };
  if (ports && ports.includes(':') && f.proto === 'any') return { err: 'act.err.range_proto' };
  if (f.verdict === 'limit' && (f.proto === 'udp' || !ports)) return { err: 'act.err.limit' };
  const comment = String(f.comment || '').trim();
  if (!COMMENT.test(comment)) return { err: 'act.err.comment' };
  if (!VERDICTS.includes(f.verdict) || !PROTOS.includes(f.proto)) return { err: 'act.err.form' };
  const rule = { verdict: f.verdict, proto: f.proto };
  if (ports) rule.ports = ports;
  if (from) rule.from = from;
  if (comment) rule.comment = comment;
  return { action: { kind: 'fw_add', rule } };
}

// {uplink, lan, addr, dhcp} → {action} | {err}
export function shareAction(f, ctx) {
  const uplink = String(f.uplink || ''), lan = String(f.lan || '');
  if (!uplink || !lan) return { err: 'act.err.iface' };
  if (uplink === lan) return { err: 'act.err.same_iface' };
  const addr = String(f.addr || '').trim();
  const li = ((ctx && ctx.ifaces) || []).find((i) => i.name === lan);
  if (addr && !(isCidr(addr) && !addr.includes(':') && addr.includes('/'))) return { err: 'act.err.lan_addr' };
  if (!addr && li && !(li.v4 || []).length) return { err: 'act.err.lan_needs_addr' };
  const share = { uplink, lan, dhcp: !!f.dhcp };
  if (addr) share.addr = addr;
  return { action: { kind: 'share_on', share } };
}

// {proto, port, iface, to, toPort, comment} → {action} | {err}
export function forwardAction(f) {
  const port = String(f.port || '').trim(), toPort = String(f.toPort || '').trim();
  if (!portOk(port) || (toPort && !portOk(toPort))) return { err: 'act.err.ports' };
  const to = String(f.to || '').trim();
  if (!isIpv4(to)) return { err: 'act.err.to' };
  if (!f.iface) return { err: 'act.err.iface' };
  if (!PROTOS.includes(f.proto)) return { err: 'act.err.form' };
  const comment = String(f.comment || '').trim();
  if (!COMMENT.test(comment)) return { err: 'act.err.comment' };
  const fwd = { proto: f.proto, port: Number(port), iface: f.iface, to, to_port: toPort ? Number(toPort) : 0 };
  if (comment) fwd.comment = comment;
  return { action: { kind: 'forward_add', fwd } };
}

// What a failed preview/run answer means for the confirm dialog.
// Returns {key, params?} or {msg} (a server Msg) plus `then`: 'login' | 'repreview' | ''.
export function runError(status, data) {
  const d = data || {};
  if (status === 401) return { key: 'act.err.session', then: 'login' };
  if (status === 429) return { key: 'act.err.locked', then: '' };
  if (d.error === 'invalid') return { key: 'act.err.reauth', then: '' };
  if (d.error === 'pin_not_allowed' || d.error === 'pin_disabled') return { key: 'act.err.pin_here', then: '' };
  if (d.error === 'changed') return { msg: d.msg, then: 'repreview' };
  if (d.msg) return { msg: d.msg, then: '' };
  return { key: 'act.err.failed', params: { status }, then: '' };
}
