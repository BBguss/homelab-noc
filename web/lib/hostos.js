// Which kind of system a host runs, for texts and commands that differ per platform.
// 'linux' | 'syno' (Synology DSM) | 'darwin' | 'windows'. Pure, no DOM.

const SYNO = /synology|\bdsm\b/i;

/** Platform of a host record. Older agents send no `state.platform`: it is read from the OS name,
 *  and Linux is assumed when nothing else fits (every agent of that age ran on Linux). */
export function platformOf(host) {
  const s = (host && host.state) || {};
  const inv = (host && host.inv) || {};
  const sys = (inv.hardware && inv.hardware.system) || {};
  if (inv.syno || SYNO.test(sys.vendor || '') || SYNO.test(s.os || '')) return 'syno';
  if (s.platform === 'darwin' || s.platform === 'windows' || s.platform === 'linux') return s.platform;
  if (/windows/i.test(s.os || '')) return 'windows';
  if (/mac ?os|darwin/i.test(s.os || '')) return 'darwin';
  return 'linux';
}
