// Shared bits for widgets: settings fields, host scoping, card header, compact stats.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { hosts } from '../lib/store.js';
import { hostTag, hostColor } from '../components/ui.js';
import { icon } from '../components/icons.js';

// Settings fields (see lib/layout.js normSettings for the types).
export const hostField = (extra = {}) => ({ key: 'host', type: 'host', label: 'wset.host', allowAll: true, default: '', ...extra });
export const sevField = (values, def) => ({ key: 'min', type: 'select', label: 'wset.min', default: def,
  options: values.map((v) => ({ v, label: v === 'all' ? 'wopt.sev.all' : 'wopt.sev.' + v })) });
export const rowsField = (def, min, max) => ({ key: 'rows', type: 'number', label: 'wset.rows', default: def, min, max });

// Hosts a widget shows for its `host` setting ('' = all). A chosen host that is not reporting
// (renamed, revoked, never seen) yields missing = its name: widgets render an empty state for it.
export function scope(state, host) {
  const all = hosts(state);
  if (!host) return { list: all, missing: '' };
  const list = all.filter((x) => x.name === host);
  return { list, missing: list.length ? '' : host };
}

export const tag = (state, n) => hostTag(n, hostColor(state, n));

// Card header row: title, optional host tag, optional link on the right.
export function head(state, title, { host, link, linkText, extra } = {}) {
  return h`<div class="ih"><h2 class="sec">${title}</h2>${host ? tag(state, host) : ''}${extra || ''}${link ? h`<a href="${link}" class="wg-link">${linkText || t('widget.more')}${icon('arrow-right', 14)}</a>` : ''}</div>`;
}

export const missingHost = (name) => h`<div class="empty">${t('widget.host_missing', { host: name })}</div>`;

// Compact stat: label, value (coloured only by a status level), detail line.
const LEVELS = new Set(['good', 'warn', 'crit', 'info', 'muted']);
export function stat(label, value, detail, level) {
  return h`<div class="wk"><span class="k">${label}</span><span class="v ${LEVELS.has(level) ? level : ''}">${value}</span><span class="d">${detail}</span></div>`;
}
