// Restart rate ("flapping") helpers. The hub counts restarts per service over the last hour and
// sends them on each host as `flaps: {"u|<unit>": n, "c|<container>": n, "pm|<app>": n}`.
// Thresholds mirror crates/noc-domain/src/flap.rs.
export const FLAP_WARN = 3;
export const FLAP_CRIT = 10;

// kind: 'u' (systemd unit), 'c' (container), 'pm' (pm2 app).
export const rph = (host, kind, name) => {
  const n = host && host.flaps ? host.flaps[kind + '|' + name] : 0;
  return Number.isFinite(n) && n > 0 ? n : 0;
};

export const flapLevel = (n) => (n >= FLAP_CRIT ? 'crit' : n >= FLAP_WARN ? 'warn' : '');

// Flapping services over all hosts: [{host, kind, name, n, level}], worst first.
export function flapping(hosts) {
  const out = [];
  for (const x of hosts || []) {
    for (const [k, n] of Object.entries((x && x.flaps) || {})) {
      const level = flapLevel(n);
      if (!level) continue;
      const i = k.indexOf('|');
      out.push({ host: x.name, kind: k.slice(0, i), name: k.slice(i + 1), n, level });
    }
  }
  return out.sort((a, b) => b.n - a.n || (a.host + a.name < b.host + b.name ? -1 : 1));
}
