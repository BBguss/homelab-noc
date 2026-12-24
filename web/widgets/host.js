// One host as a card: status, OS and uptime, CPU / memory / disk meters, load and network.
import { h } from '../lib/dom.js';
import { t, dur } from '../lib/i18n.js';
import { dash, rate } from '../lib/fmt.js';
import { hosts, hostRow, hostStatus, THRESH } from '../lib/store.js';
import { liveness } from '../lib/liveness.js';
import { hostPill, offLine, offMeters } from '../components/offline.js';
import { meter, lvl } from '../components/ui.js';
import { icon } from '../components/icons.js';
import { hostField, scope, tag, missingHost } from './common.js';

export default {
  type: 'host',
  title: 'widget.host.title',
  desc: 'widget.host.desc',
  sizes: [3, 4, 6, 8],
  size: 4,
  settings: [hostField({ allowAll: false })],
  // New cards pick the first host that has no card yet.
  init(state, layout) {
    const used = new Set(layout.widgets.filter((w) => w.type === 'host').map((w) => w.settings.host));
    const names = hosts(state).map((x) => x.name);
    return { host: names.find((n) => !used.has(n)) || names[0] || '' };
  },
  render(state, s) {
    if (!s.host) return h`<section class="card hostcard">${h`<div class="empty">${t('widget.host.choose')}</div>`}</section>`;
    const { list, missing } = scope(state, s.host);
    if (missing) return h`<section class="card hostcard"><div class="hd"><b>${tag(state, missing)}</b></div>${missingHost(missing)}</section>`;
    const x = list[0];
    const n = x.name;
    const r = hostRow(state, n);
    const st = hostStatus(state, n);
    const lv = liveness(state, x);
    const on = lv.online;
    const os = x.state && x.state.os ? x.state.os : dash;
    const load = typeof r.load1 === 'number' ? r.load1.toFixed(2) : dash;
    if (!on) {
      return h`<article class="card hostcard offline" data-go="#host/${encodeURIComponent(n)}" tabindex="0">
      <div class="hd"><b><a href="#host/${encodeURIComponent(n)}" style="color:inherit;text-decoration:none">${tag(state, n)}</a></b><span class="hb">${hostPill(lv, st, state.now)}</span></div>
      ${offLine(lv)}<div class="muted" style="font-size:12.5px">${os}</div>
      <div class="wmeters">${offMeters(r)}</div></article>`;
    }
    return h`<article class="card hostcard" data-go="#host/${encodeURIComponent(n)}" tabindex="0">
      <div class="hd"><b><a href="#host/${encodeURIComponent(n)}" style="color:inherit;text-decoration:none">${tag(state, n)}</a></b><span class="hb">${hostPill(lv, st, state.now)}</span></div>
      <div class="muted" style="font-size:12.5px">${os} · ${t('col.uptime')} ${dur(r.uptime)}</div>
      <div class="wmeters">${meter(t('col.cpu'), r.cpu, lvl(r.cpu, THRESH.cpu.warn, THRESH.cpu.crit))}${meter(t('col.mem'), r.memPct, lvl(r.memPct, THRESH.mem.warn, THRESH.mem.crit))}${meter(t('col.disk'), r.diskPct, lvl(r.diskPct, THRESH.disk.warn, THRESH.disk.crit))}</div>
      <div class="hf"><span>${t('col.load')} <b>${load}</b></span><span>${t('col.net')} <b class="nr">${icon('arrow-down', 12)}${rate(r.rx)} ${icon('arrow-up', 12)}${rate(r.tx)}</b></span>${r.problems ? h`<span>${t('col.problems')} <b class="warn">${String(r.problems)}</b></span>` : ''}</div></article>`;
  },
};
