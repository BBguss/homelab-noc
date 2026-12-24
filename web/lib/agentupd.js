// Agent updates (GET /api/agents `hosts` rows {host, build, built, status, canUpdate,
// updateReason?: {code, msg, params}, updateTo?: build}, POST
// /api/agents/update {host} -> {job}; progress through the jobs of GET /api/actions). No DOM access.
import { t } from './i18n.js';
import { msgText } from './actions.js';

export const STATUSES = ['old', 'unknown', 'current'];
export const statusLevel = (s) => ({ current: 'good', old: 'warn' }[s] || 'muted');

/** Rows with build facts (`hosts` of GET /api/agents), outdated first; [] when the hub is too old to know builds. */
export function updateRows(view) {
  const as = ((view && view.hosts) || []).filter((a) => a.status !== undefined);
  const rank = (a) => { const i = STATUSES.indexOf(a.status); return i < 0 ? 1 : i; };
  return as.sort((a, b) => rank(a) - rank(b) || (a.host < b.host ? -1 : 1));
}

/** Why the hub cannot update this agent, in the viewer's language. The hub says not_connected for
 *  any agent that does not ask it for changes, also one that reports; `offline`: it is silent too. */
export function reasonText(a, offline = false) {
  const r = a && a.updateReason;
  const code = (r && typeof r === 'object' ? r.code : r) || '';
  const k = 'agu.why.' + (offline && code === 'not_connected' ? 'offline' : String(code).toLowerCase());
  if (code && t(k) !== k) return t(k, (r && r.params) || {});
  if (r && typeof r === 'object') return msgText(r) || t('agu.why.default');
  return code || t('agu.why.default');
}

/** The newest update job of `host` ({id, state, ...}) among the action jobs; `id` from this visit wins. */
export function jobOf(jobs, host, id) {
  const mine = (jobs || []).filter((j) => j.host === host);
  return (id && mine.find((j) => j.id === id)) || mine.filter((j) => /update/.test((j.action && j.action.kind) || ''))
    .sort((a, b) => b.createdMs - a.createdMs)[0] || null;
}

/** Re-running the installer without a token updates in place and keeps the token and name. */
export function manualCmd(base, platform) {
  return platform === 'windows' ? `& ([scriptblock]::Create((irm ${base}/install.ps1)))` : `curl -fsSL ${base}/install.sh | sudo sh`;
}
