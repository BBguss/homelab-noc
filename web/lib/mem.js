// Memory detail of one host: available, swap, PSI, locked memory and the top processes the
// agent attaches while memory is tight (crates/noc-agent/src/collect/topproc.rs). No DOM.
// Thresholds mirror crates/noc-domain/src/memwatch.rs and alert/memrules.rs.
export const PSI = Object.freeze({ warn: 10, crit: 30 });
export const SWAP = Object.freeze({ warn: 80, crit: 95 });
export const MLOCK_WARN = 25;
// Alert keys whose inspector shows the top-process list.
export const MEM_ALERT_KEYS = Object.freeze(['mem', 'mempressure', 'oom', 'mlock']);

const num = (v) => typeof v === 'number' && Number.isFinite(v);
const ratio = (a, b) => (num(a) && num(b) && b > 0 ? (100 * a) / b : null);

// "docker:<id12>" -> the container name from the host's inventory; anything else as it is.
export function unitName(unit, inv) {
  const u = String(unit || '');
  const i = u.indexOf(':');
  if (i > 0 && i < u.length - 1) {
    const id = u.slice(i + 1);
    const c = ((inv && inv.containers) || []).find((x) => String(x.id || '').startsWith(id));
    if (c) return String(c.name || '').replace(/^\//, '');
  }
  return u;
}

// host -> null (no metrics) or { total, avail, availP, swapTotal, swapUsed, swapP, psi, mlocked,
// mlockP, shmem, unevictable, oomKills, procs: [{pid, name, user, rss, unit}] }
export function memInfo(host) {
  const m = host && host.metrics;
  if (!m || !num(m.memTotal) || m.memTotal <= 0) return null;
  const avail = num(m.memAvailable) && m.memAvailable > 0 ? m.memAvailable : m.memTotal - (m.memUsed || 0);
  const inv = host.inv || null;
  return {
    total: m.memTotal,
    avail,
    availP: ratio(avail, m.memTotal),
    swapTotal: m.swapTotal || 0,
    swapUsed: m.swapUsed || 0,
    swapP: ratio(m.swapUsed, m.swapTotal),
    psi: m.psi && typeof m.psi === 'object' ? m.psi : null,
    mlocked: m.mlocked || 0,
    mlockP: ratio(m.mlocked || 0, m.memTotal),
    shmem: m.shmem || 0,
    unevictable: m.unevictable || 0,
    oomKills: num(m.oomKills) ? m.oomKills : null,
    procs: (Array.isArray(m.topProcs) ? m.topProcs : []).map((p) => ({
      pid: p.pid, name: p.name || '', user: p.user || '', rss: p.rss || 0, unit: unitName(p.unit, inv),
    })),
  };
}

// level ('' | 'warn' | 'crit') for PSI memory full avg10 and for swap with little available.
export const psiLevel = (full) => (!num(full) ? '' : full >= PSI.crit ? 'crit' : full >= PSI.warn ? 'warn' : '');
export function swapLevel(info) {
  if (!info || info.swapP === null) return '';
  const a = info.availP ?? 100;
  if (info.swapP >= SWAP.crit && a < 5) return 'crit';
  if (info.swapP >= SWAP.warn && a < 10) return 'warn';
  return '';
}
