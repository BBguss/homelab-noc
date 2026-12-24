// Proxmox VE guests of a host: status, start at boot, memory, newest backup. '' for other hosts.
import { h } from '../lib/dom.js';
import { t, dur, ago } from '../lib/i18n.js';
import { bytes, dash } from '../lib/fmt.js';
import { pveOf, sortGuests, guestLevel, guestBackup, guestCounts } from '../lib/platform.js';

const word = (pre, v) => { const k = pre + String(v || '').toLowerCase(); const s = t(k); return s === k ? v || t('nas.unknown') : s; };
const yes = (v) => (v === true ? t('pve.yes') : v === false ? t('pve.no') : dash);

function backupCell(g, now, stale) {
  const b = guestBackup(g);
  if (b.level === 'muted' && b.key === 'pve.bk.template') return h`<span class="muted">${dash}</span>`;
  const last = g.lastBackup > 0 ? h`<span class="muted">${t('pve.bk.last', { ago: ago(g.lastBackup, now) })}</span>` : '';
  return h`<span class="sevm ${stale ? 'muted' : b.level === 'good' ? 'ok' : b.level}">${t(b.key)}</span>${last ? h`<br>${last}` : ''}${g.backupErr ? h`<br><span class="${stale ? 'muted' : 'crit'} pve-err">${g.backupErr}</span>` : ''}`;
}

/** Card for one host; `tag` = host tag markup (Services page), empty on the host page. */
export function pveSection(host, now, { stale = false, tag = '' } = {}) {
  const v = pveOf(host);
  if (!v) return '';
  const gs = sortGuests(v.guests);
  const c = guestCounts(gs);
  const facts = [
    t('pve.running', { n: c.running, m: c.total }),
    c.down && !stale ? h`<b class="crit">${t('pve.down', { n: c.down })}</b>` : '',
    c.nobackup && !stale ? h`<b class="warn">${t('pve.nobackup', { n: c.nobackup })}</b>` : '',
    c.noboot && !stale ? h`<b class="warn">${t('pve.noboot', { n: c.noboot })}</b>` : '',
  ].filter(Boolean);
  return h`<section class="card pad pl-sec" data-key="pve-${host.name}"><h2 class="sec"><span>${t('pve.title')}${tag ? h` ${tag}` : ''}</span><span class="r">${v.version ? 'Proxmox VE ' + v.version : ''}</span></h2>
    <p class="muted sec-sub">${t('pve.sub')}</p>
    <div class="hf pl-facts">${facts.map((x) => h`<span>${x}</span>`)}</div>
    ${gs.length ? h`<div class="tbl-wrap"><table class="pve"><thead><tr><th>${t('pve.col.guest')}</th><th>${t('col.status')}</th><th>${t('pve.col.boot')}</th><th>${t('col.mem')}</th><th>${t('pve.col.backup')}</th></tr></thead><tbody>
      ${gs.map((g) => { const lv = guestLevel(g); return h`<tr class="${stale ? 'offrow' : lv === 'crit' ? 'u-crit' : ''}" data-key="g-${host.name}-${g.id}"><td data-l="${t('pve.col.guest')}"><b>${g.name || g.id}</b> <span class="muted mono">${g.id}</span><br><span class="muted">${g.template ? t('pve.template') : word('pve.kind.', g.kind)}${g.cpus > 0 ? ' · ' + t('unit.cores', { n: g.cpus }) : ''}</span></td>
        <td data-l="${t('col.status')}"><span class="sev ${stale ? 'muted' : lv}">${g.template ? t('pve.template') : word('pve.st.', g.status)}</span>${g.status === 'running' && g.uptime > 0 && !stale ? h`<br><span class="muted">${dur(g.uptime * 1000)}</span>` : ''}</td>
        <td data-l="${t('pve.col.boot')}">${g.template ? dash : g.status === 'running' && g.onboot === false && !stale ? h`<span class="warn" title="${t('pve.boot.tip')}">${yes(g.onboot)}</span>` : yes(g.onboot)}</td>
        <td data-l="${t('col.mem')}">${g.memMax > 0 ? (g.status === 'running' && g.mem > 0 ? bytes(g.mem) + ' / ' : '') + bytes(g.memMax) : dash}</td>
        <td data-l="${t('pve.col.backup')}">${backupCell(g, now, stale)}</td></tr>`; })}</tbody></table></div>` : h`<p class="muted" style="margin:0">${t('pve.none')}</p>`}</section>`;
}
