// Hosts list: one card per host (status, os/uptime, CPU/memory/disk meters, temperatures).
import { h } from '../lib/dom.js';
import { t, dur } from '../lib/i18n.js';
import { dash } from '../lib/fmt.js';
import { hosts, hostRow, hostStatus, THRESH } from '../lib/store.js';
import { meter, hostTag, hostColor, empty, lvl, osBadge } from '../components/ui.js';
import { tempChips } from '../components/hw.js';
import { legendEditor, mountLegend } from '../components/hostlegend.js';
import { liveness } from '../lib/liveness.js';
import { maintChip, maintButton } from '../components/maint.js';
import { hostPill, offLine, offMeters, lastTemps } from '../components/offline.js';

export function render(state) {
  const hs = hosts(state);
  if (!hs.length) return empty('hosts.none');
  return h`<div class="mnt-top"><p class="sub">${t('page.hosts.sub')}</p>${maintButton(state)}</div>
  ${legendEditor(state)}
  <div class="g2">${hs.map((x) => {
    const n = x.name;
    const r = hostRow(state, n);
    const st = hostStatus(state, n);
    const lv = liveness(state, x);
    const on = lv.online;
    const os = x.state && x.state.os ? x.state.os : dash;
    // Offline: no live-looking meters, uptime or temperature levels; the old values stay, muted.
    return h`<article class="card hostcard${on ? '' : ' offline'}" data-go="#host/${encodeURIComponent(n)}" tabindex="0" data-key="hc-${n}">
      <div class="hd"><b><a href="#host/${encodeURIComponent(n)}" style="color:inherit;text-decoration:none">${hostTag(n, hostColor(state, n))}</a></b><span class="hb">${osBadge(x.state)}${hostPill(lv, st, state.now)}</span></div>
      ${on ? h`<div class="muted" style="font-size:12.5px">${os} · ${t('col.uptime')} ${dur(r.uptime)}</div>` : h`${offLine(lv)}<div class="muted" style="font-size:12.5px">${os}</div>`}
      <div class="g3" style="gap:10px">${on ? h`${meter(t('col.cpu'), r.cpu, lvl(r.cpu, THRESH.cpu.warn, THRESH.cpu.crit))}${meter(t('col.mem'), r.memPct, lvl(r.memPct, THRESH.mem.warn, THRESH.mem.crit))}${meter(t('col.disk'), r.diskPct, lvl(r.diskPct, THRESH.disk.warn, THRESH.disk.crit))}` : offMeters(r)}</div>${on ? tempChips(x) : lastTemps(x, lv)}${maintChip(state, n)}</article>`;
  })}
  <a class="card addcard" href="#access" data-key="hc-add"><b>${t('hosts.add')}</b><span class="muted">${t('hosts.add.sub')}</span></a></div>`;
}

export function mount(root) { return mountLegend(root); }
