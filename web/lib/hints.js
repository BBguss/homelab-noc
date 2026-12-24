// Hints: why an alert/event matters, what to do, and a read-only diagnostic command that exists
// on the host's platform (systemctl on Linux, launchctl on macOS, DSM tools, PowerShell).
import { platformOf } from './hostos.js';

// Rule -> command. A string is a Linux command; an object has one per platform. No entry for a
// platform = no command is shown there: a missing command is better than one that cannot run.
const TOP_WIN = 'Get-Process | Sort-Object WS -Descending | Select-Object -First 8';
const SSH_CMD = {
  linux: 'journalctl -u ssh --since -1h',
  syno: 'sudo grep sshd /var/log/auth.log | tail -n 20',
  darwin: "log show --last 1h --predicate 'process == \"sshd\"'",
  windows: 'Get-WinEvent -LogName OpenSSH/Operational -MaxEvents 20',
};
const DF = { linux: 'df -h', syno: 'df -h', darwin: 'df -h', windows: 'Get-Volume' };
const NVIDIA = (q) => { const c = 'nvidia-smi --query-gpu=' + q + ' --format=csv'; return { linux: c, windows: c }; };
const DOCKER = (args) => ({ linux: 'docker ' + args, syno: 'sudo docker ' + args, darwin: 'docker ' + args, windows: 'docker ' + args });
const ALL = (c) => ({ linux: c, syno: c, darwin: c, windows: c });
const RULES = {
  // alert keys (alert id = "<host>/<key>")
  stale: { linux: 'systemctl status noc-agent', syno: 'systemctl status noc-agent', darwin: 'sudo launchctl print system/local.noc.agent', windows: 'Get-Service noc-agent' },
  outage: {},
  disk: { ...DF, linux: 'df -h /', darwin: 'df -h /System/Volumes/Data' },
  mem: { linux: 'free -h', syno: 'free -m', darwin: 'top -l 1 -o mem -n 8', windows: TOP_WIN },
  mempressure: { linux: 'cat /proc/pressure/memory; free -h; ps -eo pid,user,rss,comm --sort=-rss | head -6', syno: 'free -m; top -b -n 1 | head -n 15', darwin: 'memory_pressure', windows: TOP_WIN },
  oom: { linux: "journalctl -k -g 'out of memory|oom' --since -1h", syno: "sudo dmesg | grep -i 'out of memory'", darwin: "log show --last 1h --predicate 'eventMessage CONTAINS \"memorystatus\"'", windows: "Get-WinEvent -FilterHashtable @{LogName='System'; Id=2004} -MaxEvents 5" },
  mlock: { linux: "grep -E 'Mlocked|Unevictable' /proc/meminfo", syno: "grep -E 'Mlocked|Unevictable' /proc/meminfo" },
  load: { linux: 'uptime', syno: 'uptime', darwin: 'uptime', windows: 'Get-Process | Sort-Object CPU -Descending | Select-Object -First 8' },
  wifi: { linux: 'nmcli -f IN-USE,SSID,SIGNAL dev wifi', darwin: 'system_profiler SPAirPortDataType', windows: 'netsh wlan show interfaces' },
  route: { linux: 'ip route', syno: 'ip route', darwin: 'netstat -rn -f inet', windows: 'Get-NetRoute -DestinationPrefix 0.0.0.0/0' },
  units: { linux: 'systemctl --failed', syno: 'systemctl --failed', darwin: 'sudo launchctl list', windows: "Get-Service | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' }" },
  nopid: ALL('pm2 ls'),
  pm2: ALL('pm2 ls'),
  flap: {},
  sshfail: SSH_CMD,
  webaccess: {},
  gputemp: NVIDIA('temperature.gpu,fan.speed'),
  gpulost: { linux: "journalctl -k -g 'NVRM: Xid'" },
  gpuvram: NVIDIA('memory.used,memory.total'),
  ctr: DOCKER('ps -a'),
  fw: { linux: 'ufw status verbose', syno: 'sudo iptables -S | head -n 20', darwin: '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate', windows: 'Get-NetFirewallProfile | Select-Object Name, Enabled' },
  exposed: { linux: 'ss -tulpn', syno: 'sudo netstat -tulpn', darwin: 'sudo lsof -nP -iTCP -sTCP:LISTEN', windows: 'Get-NetTCPConnection -State Listen' },
  smart: { linux: 'smartctl --scan', syno: 'sudo smartctl --scan', darwin: 'smartctl --scan', windows: 'smartctl --scan' },
  updates: { linux: 'apt list --upgradable', syno: 'sudo synoupgrade --check', darwin: 'softwareupdate -l' },
  reboot: { linux: 'cat /var/run/reboot-required.pkgs' },
  reach: { linux: 'ip route', syno: 'ip route', darwin: 'netstat -rn -f inet', windows: 'Test-NetConnection' },
  zpool: { linux: 'zpool status -x', darwin: 'zpool status -x' },
  mount: DF,
  capacity: DF,
  raid: { linux: 'cat /proc/mdstat', syno: 'cat /proc/mdstat' },
  raidrisk: { linux: 'cat /proc/mdstat', syno: 'cat /proc/mdstat' },
  temp: { linux: 'sensors; smartctl --scan', syno: 'sudo smartctl --scan', darwin: 'pmset -g therm' },
  backup: {},
  cert: {},
  ups: { linux: 'upsc -l' },
  vm: { linux: 'qm list; pct list' },
  vmbackup: { linux: 'pvesh get /cluster/backup' },
  vmnobackup: { linux: 'pvesh get /cluster/backup' },
  synovolume: { syno: 'cat /proc/mdstat' },
  synopackage: { syno: 'synopkg list' },
  synobackup: {},
  agentold: {},
  // event codes
  'kernel.oom': "journalctl -k -g 'out of memory|oom' --since -24h",
  'kernel.io_error': 'journalctl -k -p err --since -24h',
  'kernel.fault': 'journalctl -k -g segfault --since -24h',
  'nfs.down': 'findmnt -t nfs,nfs4',
  'link.down': 'ip -br link',
  'nm.offline': 'nmcli general status',
  'nm.device_down': 'nmcli device status',
  'wifi.down': 'nmcli -f IN-USE,SSID,SIGNAL dev wifi',
  'unit.failed': { linux: 'systemctl --failed', syno: 'systemctl --failed', darwin: 'sudo launchctl list', windows: "Get-Service | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' }" },
  'ssh.login_failed': SSH_CMD,
  'ssh.invalid_user': SSH_CMD,
  'ssh.max_auth': SSH_CMD,
  'sudo.auth_failed': 'journalctl _COMM=sudo --since -24h',
  'apparmor.denied': "journalctl -k -g 'apparmor=\"DENIED\"' --since -1h",
  'gpu.driver': 'nvidia-smi',
  'usb.disconnect': 'lsusb',
  'docker.died': DOCKER('ps -a --filter status=exited'),
  'docker.oom': DOCKER('ps -a --filter status=exited'),
  'docker.unhealthy': DOCKER('ps --filter health=unhealthy'),
};

// Alert code (contract) -> rule. Codes win over the alert id; alerts of an older hub have only the id.
const CODE_RULE = {
  'host.down': 'stale', 'hub.link': 'outage', 'disk.full': 'disk', 'mem.high': 'mem', 'mem.locked': 'mlock',
  'mem.pressure': 'mempressure', 'mem.oom': 'oom', 'load.high': 'load', 'wifi.weak': 'wifi', 'route.none': 'route',
  'units.failed': 'units', 'pm2.nopid': 'nopid', 'pm2.stopped': 'pm2', 'pm2.waiting': 'pm2', 'pm2.down': 'pm2',
  'ssh.brute': 'sshfail', 'web.repeat': 'webaccess', 'service.flap': 'flap', 'gpu.temp': 'gputemp', 'gpu.vram': 'gpuvram', 'gpu.lost': 'gpulost',
  'temp.cpu': 'temp', 'temp.disk': 'temp', 'reach.internet': 'reach', 'reach.gateway': 'reach', 'reach.dns': 'reach', 'reach.host': 'reach',
  'ctr.stopped': 'ctr', 'ctr.unhealthy': 'ctr', 'ctr.restarting': 'ctr', 'ctr.oom': 'ctr', 'fw.off': 'fw', 'port.exposed': 'exposed',
  'smart.failed': 'smart', 'smart.sectors': 'smart', 'smart.wear': 'smart', 'smart.trend': 'smart',
  'updates.security': 'updates', 'reboot.required': 'reboot', 'zpool.bad': 'zpool', 'raid.degraded': 'raid', 'raid.none': 'raidrisk',
  'mount.full': 'mount', 'capacity.soon': 'capacity', 'backup.stale': 'backup', 'backup.missing': 'backup', 'cert.expiring': 'cert',
  'ups.battery': 'ups', 'vm.stopped': 'vm', 'vm.backup': 'vmbackup', 'vm.neverbackup': 'vmbackup', 'vm.nobackup': 'vmnobackup', 'syno.volume': 'synovolume', 'syno.package': 'synopackage',
  'syno.backup': 'synobackup', 'agent.old': 'agentold',
};

/** Rule-like key of an alert id: `<host>/pm2-api` -> `pm2`, `<host>/disk` -> `disk`. */
export function alertKey(alert) {
  const id = String((alert && alert.id) || '');
  const i = id.indexOf('/');
  const k = i >= 0 ? id.slice(i + 1) : id;
  if (k.startsWith('pm2-')) return 'pm2';
  if (k.startsWith('sshfail-')) return 'sshfail';
  if (/^gpu\d+-temp$/.test(k)) return 'gputemp';
  if (/^gpu\d+-vram$/.test(k)) return 'gpuvram';
  const pre = /^(gpulost|ctr|exposed|open|smart|reach|zpool|mount|temp|flap|capacity|raidrisk|raid|webaccess|backup|cert|ups|vmbackup|vm|syno)-/.exec(k);
  if (pre) return pre[1];
  return k;
}

export function ruleFor(x) {
  if (!x) return null;
  const code = String(x.code || '');
  if (code.startsWith('alert.')) {
    const f = x.fields || {};
    const p = x.params || {};
    const acode = f.acode || p.acode;
    return f.alert || acode ? ruleFor({ id: f.alert || '', code: acode || '', title: p.title || '' }) : null;
  }
  if (Object.hasOwn(CODE_RULE, code)) return CODE_RULE[code];
  if (code && Object.hasOwn(RULES, code)) return code;
  if (x.id) {
    const k = alertKey(x);
    if (k === 'pm2' && /tanpa PID|no PID/i.test(x.title || '')) return 'nopid';
    return Object.hasOwn(RULES, k) ? k : null;
  }
  return null;
}

// Names come from hosts: only a plain word goes into a command somebody may paste in a shell.
const plain = (v) => (/^[A-Za-z0-9/][\w./@-]*$/.test(String(v || '')) ? String(v) : '');

/** `launchctl print` for a launchd job. The agent names its domain in desc: "launchd system", or
 *  "launchd gui/501" when it runs as a user. */
export function launchdPrint(u) {
  const target = launchdTarget(u);
  return target ? (target.startsWith('system/') ? 'sudo ' : '') + 'launchctl print ' + target : '';
}
export function launchdTarget(u) {
  const m = /^launchd (system|(?:gui|user)\/\d+)$/.exec((u && u.desc) || '');
  const label = plain(u && u.name);
  return label && (m ? m[1] : 'system') + '/' + label;
}

// A command about the very thing the alert names, where one exists.
function ownCmd(rule, x, platform, host) {
  const p = x.params || {};
  const name = plain(p.name);
  if (rule === 'ctr' && name) return DOCKER('logs --tail 50 ' + name)[platform];
  if (rule === 'pm2' && name) return 'pm2 logs ' + name + ' --lines 50 --nostream';
  if ((rule === 'units' || rule === 'unit.failed') && platform === 'darwin') {
    const label = plain(rule === 'units' ? String(p.units || '').split(',')[0].trim() : p.unit || (x.fields || {}).unit);
    const u = (((host || {}).inv || {}).units || []).find((v) => v.name === label);
    return label ? launchdPrint(u || { name: label }) : '';
  }
  if (rule === 'units' && platform === 'linux') {
    const unit = plain(String(p.units || '').split(',')[0].trim());
    return unit ? 'journalctl -u ' + unit + ' -n 50' : '';
  }
  if (rule === 'smart' && plain(p.dev).startsWith('/dev/')) return (platform === 'syno' ? 'sudo ' : '') + 'smartctl -a ' + plain(p.dev);
  return '';
}

/** Hint of an alert or event: {why, fix: i18n keys, cmd: read-only command or ''} or null.
 *  `host` (the host record) picks the command for its platform; without it, Linux. */
export function hintFor(x, host = null) {
  const r = ruleFor(x);
  if (!r) return null;
  const rule = RULES[r];
  const platform = platformOf(host);
  const cmd = ownCmd(r, x, platform, host) || (typeof rule === 'string' ? (platform === 'linux' ? rule : '') : rule[platform]) || '';
  return { why: `hint.${r}.why`, fix: `hint.${r}.fix`, cmd };
}
