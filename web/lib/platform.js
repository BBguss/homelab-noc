// NAS (Synology DSM) and Proxmox VE facts of the inventory: levels and wording keys.
// Unknown is never shown as healthy. No DOM access.
const low = (s) => String(s || '').trim().toLowerCase();

export const synoOf = (host) => (host && host.inv && host.inv.syno) || null;
export const pveOf = (host) => { const v = host && host.inv && host.inv.virt; return v && v.kind === 'pve' ? v : null; };

/** How many disks may fail before the volume is lost: 0 | 1 | 2 | null (unknown). */
export function diskFailures(raid) {
  const r = low(raid).replace(/[\s_-]/g, '');
  if (['raid0', 'basic', 'single', 'jbod', 'linear'].includes(r)) return 0;
  if (['raid1', 'raid5', 'raid10', 'shr', 'shr1', 'raidf1'].includes(r)) return 1;
  if (['raid6', 'shr2'].includes(r)) return 2;
  return null;
}

export function volumeLevel(status) {
  const s = low(status);
  if (!s || s === 'unknown') return 'muted';
  if (s === 'normal') return 'good';
  if (/crash|degrad|fail|read_?only|error/.test(s)) return 'crit';
  if (/repair|check|expand|creat|migrat|scrub|sync|convert|background/.test(s)) return 'info';
  return 'warn';
}

export const packageLevel = (p) => (p.status === 'running' ? 'good' : p.status === 'broken' ? 'crit' : p.status === 'stopped' ? (p.enabled ? 'warn' : 'muted') : 'muted');
const PKG = { crit: 0, warn: 1, good: 2, muted: 3 };
export const sortPackages = (ps) => [...(ps || [])].sort((a, b) => PKG[packageLevel(a)] - PKG[packageLevel(b)] || (low(a.name) < low(b.name) ? -1 : 1));

export const taskLevel = (b) => ({ ok: 'good', failed: 'crit', running: 'info', never: 'warn' }[b.result] || 'muted');

/** A guest's backup: {level, key, at?}. */
export function guestBackup(g) {
  if (g.template) return { level: 'muted', key: 'pve.bk.template' };
  if (g.backupErr) return { level: 'crit', key: 'pve.bk.failed' };
  if (g.lastBackup > 0) return g.backupJob === false ? { level: 'warn', key: 'pve.bk.manual' } : { level: 'good', key: 'pve.bk.ok' };
  if (g.backupJob === true) return { level: 'info', key: 'pve.bk.waiting' };
  if (g.backupJob === false) return { level: 'warn', key: 'pve.bk.none' };
  return { level: 'muted', key: 'pve.bk.unknown' };
}

/** running = good; stopped although it starts with the host = crit; stopped = neutral. */
export function guestLevel(g) {
  if (g.template) return 'muted';
  if (g.status === 'running') return 'good';
  if (g.status === 'stopped') return g.onboot ? 'crit' : 'muted';
  return g.status ? 'warn' : 'muted';
}
const G = { crit: 0, warn: 1, good: 2, muted: 3 };
export const sortGuests = (gs) => [...(gs || [])].sort((a, b) => (a.template ? 1 : 0) - (b.template ? 1 : 0) || G[guestLevel(a)] - G[guestLevel(b)] || a.id - b.id);

export function guestCounts(gs) {
  const vs = (gs || []).filter((g) => !g.template);
  return {
    total: vs.length,
    running: vs.filter((g) => g.status === 'running').length,
    down: vs.filter((g) => g.status === 'stopped' && g.onboot).length,
    nobackup: vs.filter((g) => ['pve.bk.none', 'pve.bk.failed'].includes(guestBackup(g).key)).length,
    noboot: vs.filter((g) => g.status === 'running' && g.onboot === false).length,
  };
}
