// Health checks: eight one-line checks (hosts online, SSH failures, units, pm2, disk, memory,
// Tailscale, links), each linking to the page that explains it.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash } from '../lib/fmt.js';
import { checks } from '../lib/store.js';
import { stDot } from '../components/ui.js';
import { todayEvents } from '../lib/dayevents.js';

// Destination per check key (the store's own `go` for ssh points at events).
const GO = { hosts: '#hosts', ssh: '#security', units: '#services', pm2: '#services', disk: '#hosts', mem: '#hosts', tailscale: '#network', links: '#network' };

export default {
  type: 'checks',
  title: 'overview.checks',
  desc: 'widget.checks.desc',
  sizes: [4, 6, 8, 12],
  size: 12,
  render(state) {
    return h`<section class="card checks"><div class="ih"><h2 class="sec">${t('overview.checks')}</h2></div><div class="cgrid">
      ${checks(state, todayEvents(state)).map((c) => h`<a class="chk" data-key="chk-${c.key}" data-check="${c.key}" href="${GO[c.key] || c.go}">${stDot(c.level)}<span class="ck">${t('check.' + c.key + '.label')}${c.note ? h`<span class="ms">${c.note}</span>` : c.detail ? h`<span class="ms">${t('check.' + c.key + '.detail', { detail: c.detail })}</span>` : ''}</span><span class="cv ${c.level}">${c.value === null || c.value === undefined ? dash : String(c.value)}</span></a>`)}</div></section>`;
  },
};
