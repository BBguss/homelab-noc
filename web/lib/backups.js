// Pure helpers for the Backups page: rows and levels from inv.backups / inv.certs.
// Thresholds mirror crates/noc-domain/src/alert/backups.rs.
export const CERT_WARN_DAYS = 21;
export const CERT_CRIT_DAYS = 7;
const DAY = 86400000;
const num = (v) => typeof v === 'number' && Number.isFinite(v);
const WORST = { crit: 3, warn: 2, good: 1, muted: 0 };
const byLevel = (a, b) => (WORST[b.level] - WORST[a.level]) || String(a.host + a.name).localeCompare(String(b.host + b.name));

// crit when nothing matches or older than 2x max age, warn older than max age, else good.
export function backupLevel(b, now) {
  if (!b || !num(b.last) || b.last <= 0) return 'crit';
  const max = (num(b.maxAge) && b.maxAge > 0 ? b.maxAge : 1) * 1000;
  const age = Math.max(0, now - b.last);
  return age > 2 * max ? 'crit' : age > max ? 'warn' : 'good';
}

// Whole days left (negative when expired) and the level; muted when the cert could not be read.
export function certLevel(c, now) {
  if (!c || !num(c.notAfter) || c.notAfter <= 0) return { level: 'muted', days: null };
  const left = c.notAfter - now;
  const days = left <= 0 ? -Math.ceil(-left / DAY) : Math.floor(left / DAY);
  if (left <= 0 || left < CERT_CRIT_DAYS * DAY) return { level: 'crit', days };
  return { level: left < CERT_WARN_DAYS * DAY ? 'warn' : 'good', days };
}

// One row per host x target, worst first.
export function backupRows(hosts, now) {
  const out = [];
  for (const x of hosts || []) {
    for (const b of (x.inv && x.inv.backups) || []) {
      out.push({ host: x.name, name: b.name, path: b.path, last: b.last, size: b.size, count: b.count, maxAge: b.maxAge, level: backupLevel(b, now) });
    }
  }
  return out.sort(byLevel);
}

export function certRows(hosts, now) {
  const out = [];
  for (const x of hosts || []) {
    for (const c of (x.inv && x.inv.certs) || []) {
      const { level, days } = certLevel(c, now);
      out.push({ host: x.name, name: c.target, kind: c.kind, issuer: c.issuer, subject: c.subject, notAfter: c.notAfter, err: c.err, level, days });
    }
  }
  return out.sort(byLevel);
}
