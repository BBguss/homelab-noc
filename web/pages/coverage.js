// Data coverage: every data source on every host, whether the agent can read it, and what to do
// where it cannot. Wide screens get one table (sources down, hosts across); phones get one host at
// a time. A cell opens the reason and the fix in the inspector.
import { h } from '../lib/dom.js';
import { t, ago, tpl } from '../lib/i18n.js';
import { displayName } from '../lib/hostprefs.js';
import { hosts, isOnline } from '../lib/store.js';
import { GROUPS, hostCoverage, coverageSummary, fixFor } from '../lib/coverage.js';
import { platformOf } from '../lib/hostos.js';
import { liveness } from '../lib/liveness.js';
import { offChip } from '../components/offline.js';
import { hostTag, hostColor, empty, osBadge, stDot, cmdCopy } from '../components/ui.js';
import { selCls, kvAgo } from '../components/inspect.js';
import { icon } from '../components/icons.js';

export const title = () => t('page.coverage');

const PILL = { read: 'good', not_installed: 'warn', denied: 'warn', error: 'crit', timeout: 'warn', stale: 'warn', unknown: 'muted', unsupported: 'muted', not_present: 'muted' };
const level = (c) => (c.fix || c.state === 'read' ? PILL[c.state] : 'muted');
const srcName = (c) => (c.source.other ? c.id : t('cov.src.' + c.id));
const stateName = (c) => t('cov.st.' + c.state);
const keyOf = (host, id) => 'cov|' + host + '|' + id;

let picked = ''; // host shown on phones

const cellBody = (c) => (c.state === 'read' ? h`${icon('check', 14)}<span class="cov-w">${stateName(c)}</span>`
  : h`<span class="cov-w">${stateName(c)}</span>${c.fix && c.tool ? h`<span class="cov-tool mono">${c.tool}</span>` : ''}`);
const cell = (host, c) => h`<button type="button" class="cov-c lv-${level(c)}${c.state === 'read' ? ' ok' : ''}${selCls(keyOf(host, c.id))}" data-sel="${keyOf(host, c.id)}" data-key="cv-${host}-${c.id}" aria-label="${displayName(host)}, ${srcName(c)}: ${stateName(c)}">${cellBody(c)}</button>`;

function sumLine(s) {
  return h`<span class="cov-n">${t('cov.summary', { read: s.read, total: s.total })}</span>${s.fix ? h`<span class="sev warn">${t('cov.action', { n: s.fix })}</span>` : ''}${s.unknown ? h`<span class="sev muted">${t('cov.unknown_n', { n: s.unknown })}</span>` : ''}${!s.fix && !s.unknown ? h`<span class="muted">${t('cov.no_action')}</span>` : ''}`;
}

export function render(state, params) {
  const hs = hosts(state);
  if (!hs.length) return empty('hosts.none');
  const now = state.now || Date.now();
  const data = hs.map((x) => { const list = hostCoverage(x, now); return { x, list, by: new Map(list.map((c) => [c.id, c])), sum: coverageSummary(list), lv: liveness(state, x) }; });
  // Rows: the sources of every host, in group order; a source only one agent knows still shows.
  const rows = new Map();
  for (const d of data) for (const c of d.list) if (!rows.has(c.id)) rows.set(c.id, c);
  const groups = GROUPS.map((g) => [g, [...rows.values()].filter((c) => c.group === g)]).filter(([, r]) => r.length);
  const want = picked || (params && params.host) || '';
  const one = data.find((d) => d.x.name === want) || data.find((d) => d.sum.fix) || data[0];
  return h`<p class="sub">${t('page.coverage.sub')}</p>
  <section class="card cov-sums">${data.map((d) => h`<div class="cov-sum" data-key="cs-${d.x.name}">${stDot(d.sum.fix ? 'warn' : d.sum.unknown || d.lv.offline ? 'muted' : 'good')}<a class="cov-h" href="#host/${encodeURIComponent(d.x.name)}">${hostTag(d.x.name, hostColor(state, d.x.name))}</a>${sumLine(d.sum)}${offChip(d.lv)}</div>`)}</section>
  <section class="card pad cov-wide"><div class="tbl-wrap"><table class="cov"><thead><tr><th scope="col">${t('cov.col.source')}</th>${data.map((d) => h`<th scope="col">${hostTag(d.x.name, hostColor(state, d.x.name))}</th>`)}</tr></thead>
    ${groups.map(([g, r]) => h`<tbody data-key="cg-${g}"><tr class="cov-g"><th scope="colgroup" colspan="${String(data.length + 1)}">${t('cov.group.' + g)}</th></tr>${r.map((c) => h`<tr data-key="cr-${c.id}"><th scope="row"${c.source.other ? h` class="mono"` : ''}>${srcName(c)}</th>${data.map((d) => h`<td${d.lv.offline ? h` class="offrow"` : ''}>${d.by.has(c.id) ? cell(d.x.name, d.by.get(c.id)) : ''}</td>`)}</tr>`)}</tbody>`)}</table></div></section>
  <section class="card pad cov-one" data-key="cov-one"><label class="field"><span>${t('cov.pick')}</span><select data-cov-host>${data.map((d) => h`<option value="${d.x.name}"${d === one ? h` selected` : ''}>${displayName(d.x.name)}</option>`)}</select></label>
    <div class="cov-sum">${osBadge(one.x.state)}${sumLine(one.sum)}</div>${one.lv.offline ? h`<p class="muted cov-off">${t('cov.offline')}</p>` : ''}
    ${GROUPS.map((g) => [g, one.list.filter((c) => c.group === g)]).filter(([, r]) => r.length).map(([g, r]) => h`<h3 class="cov-gh">${t('cov.group.' + g)}</h3><div class="cov-l">${r.map((c) => h`<div class="cov-r" data-key="c1-${c.id}"><span${c.source.other ? h` class="mono"` : ''}>${srcName(c)}</span>${cell(one.x.name, c)}</div>`)}</div>`)}</section>`;
}

export function mount(root) {
  picked = '';
  if (!root || typeof root.addEventListener !== 'function') return undefined;
  const onChange = (e) => {
    const s = e.target instanceof Element ? e.target.closest('[data-cov-host]') : null;
    if (!s) return;
    picked = s.value;
    document.dispatchEvent(new Event('noc:invalidate'));
  };
  root.addEventListener('change', onChange);
  return () => root.removeEventListener('change', onChange);
}

export function inspect(state, sel) {
  const [kind, name, ...rest] = String(sel).split('|');
  const x = kind === 'cov' && Object.hasOwn(state.hosts, name) ? state.hosts[name] : null;
  if (!x) return null;
  const now = state.now || Date.now();
  const c = hostCoverage(x, now).find((v) => v.id === rest.join('|'));
  if (!c) return null;
  const fix = fixFor(x, c);
  const lv = level(c);
  const tool = c.tool || '?';
  const why = t('cov.why.' + c.state, { tool, ago: c.okAt ? ago(c.okAt, now) : '' });
  // Certificates and backups are read only after somebody lists them: how, from the Backups page.
  const how = c.state === 'not_present' && c.source.config && platformOf(x) !== 'windows'
    ? [c.id === 'certs' ? 'noc agent --cert example.com:443' : "noc agent --backup 'db=/srv/backup/db-*.sql.gz,max-age=26h'"] : [];
  return {
    sev: lv === 'good' ? 'ok' : lv === 'crit' ? 'crit' : lv,
    pill: h`<span class="sev ${lv === 'good' ? 'ok' : lv}">${stateName(c)}</span>`,
    kind: t('cov.kind'), title: srcName(c), host: name,
    body: h`<div class="why"><p>${why}${isOnline(state, x) ? '' : ' ' + t('cov.offline')}</p>${c.state === 'read' ? '' : h`<b>${t('al.todo')}</b> <span>${tpl(fix.key) ? t(fix.key, { tool }) : ''}</span>`}${(fix.cmd ? [fix.cmd] : how).map(cmdCopy)}</div>`,
    kv: [
      ...(c.msg ? [[t('cov.kv.message'), c.msg]] : []),
      ...(c.tool ? [[t('cov.kv.tool'), c.tool]] : []),
      ...(c.okAt ? [[t('cov.kv.last_ok'), kvAgo(c.okAt, now)]] : []),
    ],
    links: [[t('insp.open_host'), '#host/' + encodeURIComponent(name)]],
  };
}
