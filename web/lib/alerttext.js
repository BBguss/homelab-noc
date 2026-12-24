// Plain-language text of an alert, from its stable `code` and `params` (contract:
// docs/alert-codes.md). Everything that shows an alert reads it through
// alertText(): title (what happened), detail (value and limit), hint (why it matters, what to
// do, a command) and how often it came back. No DOM.
//
// Templates are `al.<code>.title` and `al.<code>.detail`. A part in [square brackets] is left out
// when one of its params is missing; if a param outside brackets is missing, or there is no
// template, the hub's own title/detail is used. Older hubs send no code at all.
import { t, lang, tpl, dur, plural } from './i18n.js';
import { displayName } from './hostprefs.js';
import { hintFor } from './hints.js';

/** Every code of the contract; test/alerttext.test.js fails when one has no en or id text. */
export const ALERT_CODES = [
  'host.down', 'hub.link', 'disk.full', 'mem.high', 'mem.locked', 'mem.pressure', 'mem.oom', 'load.high',
  'wifi.weak', 'route.none', 'units.failed', 'pm2.nopid', 'pm2.stopped', 'pm2.waiting', 'pm2.down',
  'ssh.brute', 'web.repeat', 'service.flap', 'gpu.temp', 'gpu.vram', 'gpu.lost', 'temp.cpu', 'temp.disk',
  'reach.internet', 'reach.gateway', 'reach.dns', 'reach.host', 'ctr.stopped', 'ctr.unhealthy',
  'ctr.restarting', 'ctr.oom', 'fw.off', 'port.exposed', 'smart.failed', 'smart.sectors', 'smart.wear',
  'smart.trend', 'updates.security', 'reboot.required', 'zpool.bad', 'raid.degraded', 'mount.full',
  'capacity.soon', 'raid.none', 'backup.stale', 'backup.missing', 'cert.expiring', 'ups.battery',
  'vm.stopped', 'vm.backup', 'vm.neverbackup', 'vm.nobackup', 'syno.volume', 'syno.package', 'syno.backup', 'agent.old',
];

const locale = () => (lang() === 'id' ? 'id-ID' : 'en-GB');
const LIST_MAX = 4;

// ---- value formatters: param text -> shown text; undefined = leave it out ----
const numOf = (v) => (v === null || v === undefined || String(v).trim() === '' ? NaN : Number(v));
/** A number in the viewer's locale (id: 1.234,5). */
export function fmtNum(v, digits = 1) {
  const n = numOf(v);
  return Number.isFinite(n) ? new Intl.NumberFormat(locale(), { maximumFractionDigits: digits }).format(n) : undefined;
}
const withUnit = (unit, digits = 0) => (v) => { const s = fmtNum(v, digits); return s === undefined ? undefined : s + unit; };
const bytes = (v) => {
  let n = numOf(v);
  if (!Number.isFinite(n) || n < 0) return undefined;
  const u = ['B', 'kB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 999.5 && i < u.length - 1) { n /= 1000; i++; }
  return fmtNum(n, i > 0 && n < 10 ? 1 : 0) + ' ' + u[i];
};
const unit = (name) => (v) => {
  const n = numOf(v);
  return Number.isFinite(n) ? new Intl.NumberFormat(locale(), { style: 'unit', unit: name, unitDisplay: 'long', maximumFractionDigits: 0 }).format(n) : undefined;
};
const days = unit('day');
const hours = unit('hour');
// A length of time in ms. A plain small number has no known unit: leave it out rather than guess.
const span = (v) => {
  const n = numOf(v);
  if (Number.isFinite(n)) return n >= 60000 ? dur(n) : undefined;
  // The hub's short form: "26h", "3d".
  const m = /^(\d+)\s*([mhd])$/.exec(String(v || '').trim());
  if (!m) return undefined;
  return m[2] === 'd' ? days(m[1]) : m[2] === 'h' ? hours(m[1]) : dur(Number(m[1]) * 60000);
};
const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
/** "14:02" today, "7 Dec 14:02" on another day, in the viewer's language. */
export function fmtWhen(v, now) {
  const n = numOf(v);
  if (!(n > 0)) return undefined;
  const o = { hour: '2-digit', minute: '2-digit', hour12: false };
  const time = new Intl.DateTimeFormat('en-GB', o).format(n);
  return sameDay(n, now) ? time : new Intl.DateTimeFormat(locale(), { day: 'numeric', month: 'short' }).format(n) + ' ' + time;
}
const listOf = (v) => String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
const list = (v, name = (x) => x) => {
  const a = listOf(v).map(name);
  if (!a.length) return undefined;
  return a.length > LIST_MAX ? t('al.hosts_more', { hosts: a.slice(0, LIST_MAX).join(', '), n: a.length - LIST_MAX }) : a.join(', ');
};

const PCT = withUnit('%');
const TEMP = withUnit(' °C');
const DBM = withUnit(' dBm');
const FMT = {
  pct: PCT, temp: TEMP, warn: TEMP, crit: TEMP, dbm: DBM, bytes, free: bytes, total: bytes, days, age: span,
  last_seen: fmtWhen, n: (v) => fmtNum(v, 0), security: (v) => fmtNum(v, 0), pending: (v) => fmtNum(v, 0),
  restarts: (v) => fmtNum(v, 0), load: (v) => fmtNum(v, 1), cores: (v) => fmtNum(v, 0),
  names: (v) => list(v),
  hosts: (v) => list(v, displayName), units: (v) => list(v), pkgs: (v) => list(v), ports: (v) => list(v),
};
// `limit` and a few others mean something else per code.
const LIMIT = { 'disk.full': PCT, 'mem.high': PCT, 'mount.full': PCT, 'gpu.temp': TEMP, 'wifi.weak': DBM, 'load.high': (v) => fmtNum(v, 1), 'backup.stale': span };
const BY_CODE = { 'smart.wear': { n: PCT }, 'hub.link': { total: (v) => fmtNum(v, 0) } };

function shown(code, params, now) {
  const own = BY_CODE[code] || {};
  const out = {};
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === '') continue;
    const f = own[k] || (k === 'limit' ? LIMIT[code] || ((x) => String(x)) : FMT[k]);
    const s = f ? f(v, now) : String(v);
    // A value the formatter does not understand but that is text already ("3 days") stays as it is.
    if (s !== undefined) out[k] = s;
    else if (Number.isNaN(numOf(v))) out[k] = String(v);
  }
  return out;
}

/** Fill a template; null when a param outside [brackets] is missing. */
export function fill(template, p) {
  if (template === undefined || template === null) return null;
  const has = (s) => [...s.matchAll(/\{(\w+)\}/g)].every((m) => p[m[1]] !== undefined && p[m[1]] !== '');
  // Params go in last, so brackets inside a value ("exit [1]") are never read as template syntax.
  const kept = plural(template, p).replace(/\[([^\]]*)\]/g, (_, part) => (has(part) ? part : ''));
  if (!has(kept)) return null;
  // A value that ends in a full stop must not double the template's own.
  return kept.replace(/\{(\w+)\}(\.?)/g, (_, k, dot) => (dot && /[.!?]$/.test(p[k]) ? p[k] : p[k] + dot)).trim();
}

/** Code + params of an alert, or of an `alert.*` event (fields.acode). */
function source(x) {
  const event = typeof x.code === 'string' && x.code.startsWith('alert.');
  const f = x.fields || {};
  const p = { ...(event ? f : {}), ...(x.params || {}) };
  return {
    event,
    code: event ? String(f.acode || p.acode || '') : String(x.code || ''),
    params: p,
    title: (event ? p.title : x.title) || '',
    detail: (event ? p.detail : x.detail) || '',
  };
}

/** alertText(alert | alert event, {now, host}) -> {code, title, detail, recur, hosts, hint}
 *  now: hub clock (ms), host: the host record (for commands that fit its platform).
 *  recur: "36x in 24 h" or ''. hosts: names behind a shared outage. hint: see hintFor(). */
export function alertText(x, { now = Date.now(), host = null } = {}) {
  if (!x) return { code: '', title: '', detail: '', recur: '', hosts: [], hint: null };
  const s = source(x);
  const known = ALERT_CODES.includes(s.code) || tpl('al.' + s.code + '.title') !== undefined;
  // A certificate past its date is not "expires soon".
  const code = s.code === 'cert.expiring' && numOf(s.params.days) <= 0 ? 'cert.expired' : s.code;
  const p = known ? shown(s.code, s.params, now) : {};
  const title = known ? fill(tpl('al.' + code + '.title'), p) : null;
  const detail = known ? fill(tpl('al.' + code + '.detail'), p) : null;
  const n = numOf(s.params.recur);
  return {
    code: s.code,
    title: title || s.title || String(x.id || ''),
    // The hub's detail belongs to its own title; an empty translation still falls back to it.
    detail: detail || s.detail,
    recur: n > 1 ? t('al.recur', { n: fmtNum(n, 0) }) : '',
    hosts: s.code === 'hub.link' ? listOf(s.params.hosts) : [],
    hint: hintFor(x, host),
  };
}

/** Host record an alert belongs to, or null. */
export const hostOf = (state, a) => (a && state && state.hosts && Object.hasOwn(state.hosts, a.host) ? state.hosts[a.host] : null);
/** alertText() with the hub clock and the alert's own host filled in. */
export const textFor = (state, a) => alertText(a, { now: (state && state.now) || Date.now(), host: hostOf(state, a) });
