// Backups: last success of every configured backup target and TLS certificate expiry, per host.
import { h } from '../lib/dom.js';
import { t, ago } from '../lib/i18n.js';
import { dash, bytes } from '../lib/fmt.js';
import { hosts } from '../lib/store.js';
import { hostTag, hostColor } from '../components/ui.js';
import { backupRows, certRows } from '../lib/backups.js';
import { urg } from '../components/inspect.js';

export const title = () => t('page.backups');

const tag = (state, n) => hostTag(n, hostColor(state, n));
const pill = (level, key) => h`<span class="sev ${level === 'good' ? 'ok' : level}">${t(key)}</span>`;

const backupStatus = (r) => (r.level === 'crit' ? (r.last > 0 ? 'bk.st.stale' : 'bk.st.none') : r.level === 'warn' ? 'bk.st.late' : 'bk.st.ok');
const certStatus = (r) => (r.level === 'muted' ? 'bk.st.unread' : r.days < 0 ? 'bk.st.expired' : r.level === 'crit' ? 'bk.st.crit' : r.level === 'warn' ? 'bk.st.soon' : 'bk.st.ok');
const expires = (r) => (r.days === null ? (r.err || dash) : r.days < 0 ? t('bk.expired_ago', { n: -r.days }) : t('bk.in_days', { n: r.days }));

function backups(state, rows) {
  return h`<section class="card pad bkp" data-key="bk-backups"><h2 class="sec">${t('bk.backups')} <span class="r">${t('bk.backups.sub')}</span></h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('bk.col.name')}</th><th>${t('col.host')}</th><th>${t('bk.col.last')}</th><th class="n">${t('bk.col.size')}</th><th>${t('col.status')}</th></tr></thead><tbody>
    ${rows.map((r) => h`<tr class="${urg(r.level).trim()}" data-key="bk-${r.host}-${r.name}"><td><b>${r.name}</b><div class="muted mono bk-path" title="${r.path}">${r.path}</div></td><td>${tag(state, r.host)}</td>
      <td>${r.last > 0 ? ago(r.last, state.now) : dash}</td><td class="n">${r.last > 0 && r.size > 0 ? bytes(r.size) : dash}</td><td>${pill(r.level, backupStatus(r))}</td></tr>`)}</tbody></table></div>`
    : h`<div class="empty bk-empty">${t('bk.backups.none')}<code>noc agent --backup 'db=/srv/backup/db-*.sql.gz,max-age=26h'</code><code># /etc/noc/backups.conf\ndb=/srv/backup/db-*.sql.gz,max-age=26h</code></div>`}</section>`;
}

function certs(state, rows) {
  return h`<section class="card pad bkp" data-key="bk-certs"><h2 class="sec">${t('bk.certs')} <span class="r">${t('bk.certs.sub')}</span></h2>
    ${rows.length ? h`<div class="tbl-wrap"><table><thead><tr><th>${t('col.target')}</th><th>${t('col.host')}</th><th>${t('bk.col.issuer')}</th><th>${t('bk.col.expires')}</th><th>${t('col.status')}</th></tr></thead><tbody>
    ${rows.map((r) => h`<tr class="${urg(r.level).trim()}" data-key="ct-${r.host}-${r.name}"><td class="mono">${r.name}</td><td>${tag(state, r.host)}</td>
      <td>${r.issuer || dash}</td><td title="${r.notAfter > 0 ? new Date(r.notAfter).toISOString().slice(0, 10) : ''}">${expires(r)}</td><td>${pill(r.level, certStatus(r))}</td></tr>`)}</tbody></table></div>`
    : h`<div class="empty bk-empty">${t('bk.certs.none')}<code>noc agent --cert example.com:443 --cert-file /etc/ssl/site.pem</code></div>`}</section>`;
}

export function render(state) {
  const hs = hosts(state);
  return h`<p class="sub">${t('page.backups.sub')}</p>${backups(state, backupRows(hs, state.now))}${certs(state, certRows(hs, state.now))}`;
}
