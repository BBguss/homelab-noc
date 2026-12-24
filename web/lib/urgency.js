// What needs attention now: crit/warn alert counts for the topbar chip and per nav area.
import { alertKey } from './hints.js';
import { activeAlerts } from './alerts.js';

const SERVICES = new Set(['units', 'pm2', 'ctr', 'flap', 'vm']);
const SECURITY = new Set(['sshfail', 'fw', 'exposed', 'open', 'updates', 'reboot', 'webaccess']);
const NETWORK = new Set(['reach', 'outage', 'route', 'wifi']);

/** Nav area of an alert: services | security | network | hosts. */
export function areaOf(alert) {
  const id = String((alert && alert.id) || '');
  const k = alertKey(alert);
  if (SERVICES.has(k)) return 'services';
  if (SECURITY.has(k) || /\/(webaccess|open)-/.test(id)) return 'security';
  if (NETWORK.has(k)) return 'network';
  return 'hosts';
}

/** Acked/snoozed/muted alerts are left out.
 *  { crit, warn, areas: { alerts|services|security|network|hosts: { n, sev } } } (crit + warn only). */
export function urgency(state) {
  const out = { crit: 0, warn: 0, areas: {} };
  const bump = (area, sev) => {
    const a = out.areas[area] || (out.areas[area] = { n: 0, sev: '' });
    a.n += 1;
    if (sev === 'crit' || !a.sev) a.sev = sev;
  };
  for (const a of activeAlerts(state)) {
    if (a.sev !== 'crit' && a.sev !== 'warn') continue;
    out[a.sev] += 1;
    bump('alerts', a.sev);
    bump(areaOf(a), a.sev);
  }
  return out;
}
