// Reducer store + pure selectors. Host record shape:
// {name, metrics, state, lastSeen, online, hist: columnar HistOut}
// `online` is the hub's verdict at receipt time only; read liveness through isOnline(state, host).
import { day, todayOf } from './fmt.js';
import { activeAlerts } from './alerts.js';
import { rowState } from './summary.js';

export const HIST_CAP = 1800;
const EVENT_CAP = 500;
const SEV_RANK = { info: 0, notice: 1, warn: 2, crit: 3 };
// Percent thresholds shared by checks, overview, hosts and host pages: >= warn → warn, >= crit → crit.
export const THRESH = Object.freeze({
  cpu: Object.freeze({ warn: 85, crit: 95 }),
  mem: Object.freeze({ warn: 90, crit: 97 }),
  disk: Object.freeze({ warn: 85, crit: 95 }),
});
// Failed SSH logins today: sum of e.count||1 over ssh.login_failed only. invalid_user / max_auth are
// excluded: sshd logs them alongside the "Failed password" line, so counting them would double up.
export function sshFailCount(events, today) {
  let n = 0;
  for (const e of events || []) if (e.code === 'ssh.login_failed' && day(e.ts) === today) n += Number(e.count) > 0 ? Number(e.count) : 1;
  return n;
}

export const emptyHist = () => ({ ts: [], cpu: [], mem: [], load1: [], rx: [], tx: [], gutil: [], gtemp: [], gmem: [], ctemp: [], dtemp: [] });
const initial = () => ({ version: '', now: 0, hosts: {}, events: [], alerts: [], link: 'connecting' });

// Wire hosts may be flat ({name,...,hist}) or nested ({host:{...},hist}).
function normHost(w) {
  const o = w && w.host ? w.host : w;
  return {
    name: o.name,
    metrics: o.metrics || null,
    state: o.state || null,
    lastSeen: o.lastSeen ?? o.last_seen ?? 0,
    online: !!o.online,
    inv: o.inv || null,
    flaps: o.flaps || {},
    link: o.link || '',
    maintenance: o.maintenance || null,
    hist: normHist(w.hist),
  };
}
function normHist(h) {
  const e = emptyHist();
  if (!h) return e;
  for (const k of Object.keys(e)) if (Array.isArray(h[k])) e[k] = h[k];
  return e;
}

// Mirrors Point::from_metrics in crates/noc-app/src/hostrec.rs.
export function pointFrom(m) {
  const gpus = m.gpus || [];
  return {
    ts: m.ts, cpu: m.cpu, load1: m.load1, rx: m.netRx, tx: m.netTx,
    mem: m.memTotal > 0 ? (100 * m.memUsed) / m.memTotal : 0,
    gutil: gpus.map((g) => g.util),
    gtemp: gpus.map((g) => g.temp),
    gmem: gpus.map((g) => (g.memTotal > 0 ? (100 * g.memUsed) / g.memTotal : 0)),
    ctemp: m.cpuTemp > 0 ? m.cpuTemp : 0,
    dtemp: m.diskTemp > 0 ? m.diskTemp : 0,
  };
}

function appendPoint(hist, p) {
  const cap = (a, v) => { const n = a.concat([v]); return n.length > HIST_CAP ? n.slice(n.length - HIST_CAP) : n; };
  const len = hist.ts.length;
  // Temperature columns from an older hub may be missing or short: left-pad with 0 (= no data).
  const pad = (a) => { const c = a || []; return c.length >= len ? c : new Array(len - c.length).fill(0).concat(c); };
  const ng = Math.max(hist.gutil.length, p.gutil.length);
  const gcol = (cols, vals) => {
    const out = [];
    for (let g = 0; g < ng; g++) {
      const col = cols[g] || new Array(len).fill(-1); // backfill a newly seen GPU
      out.push(cap(col, g < vals.length ? vals[g] : -1));
    }
    return out;
  };
  return {
    ts: cap(hist.ts, p.ts), cpu: cap(hist.cpu, p.cpu), mem: cap(hist.mem, p.mem),
    load1: cap(hist.load1, p.load1), rx: cap(hist.rx, p.rx), tx: cap(hist.tx, p.tx),
    gutil: gcol(hist.gutil, p.gutil), gtemp: gcol(hist.gtemp, p.gtemp), gmem: gcol(hist.gmem, p.gmem),
    ctemp: cap(pad(hist.ctemp), p.ctemp || 0), dtemp: cap(pad(hist.dtemp), p.dtemp || 0),
  };
}

// The hub's snapshot lists events oldest first; the store keeps them newest first (live events
// are prepended). Stable sort, so same-ms events keep their relative (reversed) order.
const newestFirst = (evs) => (Array.isArray(evs) ? [...evs].reverse().sort((x, y) => (y.ts || 0) - (x.ts || 0)) : []);

export function reduce(s, a) {
  switch (a.type) {
    case 'snapshot': {
      const hosts = {};
      for (const w of a.snap.hosts || []) { const r = normHost(w); hosts[r.name] = r; }
      return { ...s, version: a.snap.version || '', build: a.snap.build || '', built: a.snap.built || 0, now: a.snap.now ?? s.now, hosts,
        events: newestFirst(a.snap.events).slice(0, EVENT_CAP), alerts: a.snap.alerts || [] };
    }
    case 'host': {
      const o = a.host;
      const prev = s.hosts[o.name];
      let hist = prev ? prev.hist : emptyHist();
      const m = o.metrics;
      if (m && hist.ts[hist.ts.length - 1] !== m.ts) hist = appendPoint(hist, pointFrom(m));
      const rec = { name: o.name, metrics: m || null, state: o.state || null,
        lastSeen: o.lastSeen ?? o.last_seen ?? 0, online: !!o.online, hist,
        // Live updates carry the inventory only when it changed: keep the previous one.
        inv: o.inv !== undefined ? (o.inv || null) : (prev ? prev.inv : null), flaps: o.flaps || {},
        link: o.link || '', maintenance: o.maintenance || null };
      return { ...s, hosts: { ...s.hosts, [o.name]: rec } };
    }
    case 'event': {
      const ev = a.ev;
      const rest = ev.id ? s.events.filter((e) => e.id !== ev.id) : s.events;
      return { ...s, events: [ev, ...rest].slice(0, EVENT_CAP) };
    }
    case 'alerts': return { ...s, alerts: a.alerts || [] };
    case 'link': return { ...s, link: a.state };
    case 'now': return { ...s, now: a.now };
    default: return s;
  }
}

export function createStore() {
  let state = initial();
  const subs = new Set();
  return {
    get: () => state,
    subscribe(fn) { subs.add(fn); return () => subs.delete(fn); },
    dispatch(a) {
      const next = reduce(state, a);
      if (next === state) return;
      state = next;
      for (const fn of [...subs]) fn(state, a);
    },
  };
}

// ---- selectors ----
// Mirrors STALE_AFTER_MS in crates/noc-app/src/hostrec.rs: a host is online while its last report
// is younger than this on the hub clock (state.now, advanced by the shell between snapshots).
// A hub that sends `link` gives a host more time: from STALE_AFTER_MS it is "late" (still online),
// from DOWN_AFTER_MS (or when the hub says so) it is down. An older hub knows only online/offline.
export const STALE_AFTER_MS = 15000;
export const DOWN_AFTER_MS = 75000;
export function linkOf(s, h) {
  if (!h) return 'down';
  const age = s.now - h.lastSeen;
  if (!h.link) return age < STALE_AFTER_MS ? 'live' : 'down';
  if (h.link === 'down' || age >= DOWN_AFTER_MS) return 'down';
  return h.link === 'late' || age >= STALE_AFTER_MS ? 'late' : 'live';
}
export const isOnline = (s, h) => linkOf(s, h) !== 'down';
/** The host's maintenance window while it runs, else null. */
export const maintOf = (s, h) => (h && h.maintenance && (!(h.maintenance.until > 0) || h.maintenance.until > s.now) ? h.maintenance : null);

export const hosts = (s) => Object.values(s.hosts).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
// Alerts of one host that need attention (acked ones excluded: they never count).
export const alertsFor = (s, name) => activeAlerts(s).filter((a) => a.host === name);
// Every active alert of one host, acked ones included (for listing).
export const allAlertsFor = (s, name) => (s.alerts || []).filter((a) => a.host === name);

export function hostStatus(s, name) {
  const h = s.hosts[name];
  if (!isOnline(s, h)) return 'offline';
  let max = 0;
  for (const a of alertsFor(s, name)) max = Math.max(max, SEV_RANK[a.sev] ?? 0);
  return max >= 3 ? 'crit' : max >= 2 ? 'warn' : 'good';
}

/** Hosts that are down although nobody is working on them (no maintenance window). */
export const lostHosts = (s) => hosts(s).filter((h) => !isOnline(s, h) && !maintOf(s, h));

export function overall(s) {
  const hs = hosts(s);
  const online = hs.filter((h) => isOnline(s, h)).length;
  const act = activeAlerts(s);
  const crit = act.filter((a) => a.sev === 'crit').length;
  const warn = act.filter((a) => a.sev === 'warn').length;
  const status = crit > 0 || lostHosts(s).length ? 'crit' : warn > 0 ? 'warn' : 'good';
  return { status, crit, warn, online, total: hs.length };
}

const ratio = (a, b) => (b > 0 ? (100 * a) / b : null);
const diskPctOf = (m) => (m ? ratio(m.diskUsed, m.diskTotal) : null);
const memPctOf = (m) => (m ? ratio(m.memUsed, m.memTotal) : null);

// uptime is returned in milliseconds (agent reports seconds) so it feeds fmt.dur directly.
export function hostRow(s, name) {
  const h = s.hosts[name];
  const m = h && h.metrics;
  return {
    cpu: m ? m.cpu : null,
    load1: m ? m.load1 : null,
    load5: m ? m.load5 : null,
    load15: m ? m.load15 : null,
    cores: m ? m.cores : null,
    cpuTemp: m && m.cpuTemp > 0 ? m.cpuTemp : null,
    memUsed: m ? m.memUsed : null,
    memTotal: m ? m.memTotal : null,
    diskFree: m && m.diskTotal > 0 ? m.diskTotal - m.diskUsed : null,
    memPct: memPctOf(m),
    diskPct: diskPctOf(m),
    gpus: m ? (m.gpus || []).map((g) => ({ util: g.util, temp: g.temp })) : [],
    rx: m ? m.netRx : null,
    tx: m ? m.netTx : null,
    uptime: m && typeof m.uptime === 'number' ? m.uptime * 1000 : null,
    problems: h ? alertsFor(s, name).length : null,
  };
}

const lvl = (v, warn, crit) => (v >= crit ? 'crit' : v >= warn ? 'warn' : 'good');

// evs: the events to count today's failed SSH logins from (pages pass dayevents.todayEvents(s),
// which includes today's day file; the snapshot alone holds only the newest 500 events).
export function checks(s, evs = s.events) {
  const hs = hosts(s);
  const total = hs.length;
  const online = hs.filter((h) => isOnline(s, h)).length;
  const today = todayOf(s);
  const ssh = sshFailCount(evs, today);
  // Everything below 'hosts' counts reporting hosts only: an offline host's last values are not
  // current (it is already counted as a problem by the 'hosts' check).
  const live = hs.filter((h) => isOnline(s, h));
  const units = live.reduce((n, h) => n + (h.state ? (h.state.failedUnits || []).length : 0), 0);
  const pm2Down = live.reduce((n, h) => n + (h.state ? (h.state.pm2 || []).filter((p) => p.status !== 'online').length : 0), 0);
  const disks = live.map((h) => diskPctOf(h.metrics)).filter((v) => v !== null);
  const mems = live.map((h) => memPctOf(h.metrics)).filter((v) => v !== null);
  const diskN = disks.filter((v) => v >= THRESH.disk.warn).length;
  const memN = mems.filter((v) => v >= THRESH.mem.warn).length;
  // Tailscale from the hub host: first host (sorted) reporting tailscale state.
  const tsHost = live.find((h) => h.state && h.state.tailscale);
  const ts = tsHost ? tsHost.state.tailscale : null;
  const withM = live.filter((h) => h.metrics);
  const linksUp = withM.filter((h) => (h.metrics.ifaces || []).some((i) => i.name === h.metrics.defIface && i.up === true)).length;
  // What each row's own data says; `has` = that data was read on at least one reporting host.
  const has = { ssh: live.length > 0, units: live.some((h) => h.state || (h.inv && h.inv.units)), pm2: live.some((h) => h.state), disk: disks.length > 0, mem: mems.length > 0, links: withM.length > 0, tailscale: !!ts, hosts: total > 0 };
  const rows = [
    { key: 'hosts', level: online === total ? 'good' : lostHosts(s).length ? 'crit' : 'info', value: online + '/' + total, detail: hs.filter((h) => !isOnline(s, h)).map((h) => h.name).join(', '), go: '#hosts' },
    { key: 'ssh', level: lvl(ssh, 10, 100), value: ssh, detail: today, go: '#events?sev=warn&q=ssh' },
    { key: 'units', level: units > 0 ? 'warn' : 'good', value: units, detail: live.filter((h) => h.state && (h.state.failedUnits || []).length).map((h) => h.name).join(', '), go: '#services' },
    { key: 'pm2', level: pm2Down > 0 ? 'warn' : 'good', value: pm2Down, detail: '', go: '#services' },
    { key: 'disk', level: disks.some((v) => v >= THRESH.disk.crit) ? 'crit' : diskN > 0 ? 'warn' : 'good', value: diskN, detail: THRESH.disk.warn + '%', go: '#hosts' },
    { key: 'mem', level: mems.some((v) => v >= THRESH.mem.crit) ? 'crit' : memN > 0 ? 'warn' : 'good', value: memN, detail: THRESH.mem.warn + '%', go: '#hosts' },
    { key: 'tailscale', level: !ts ? 'muted' : ts.online < ts.total ? 'warn' : 'good', value: ts ? ts.online + '/' + ts.total : null, detail: tsHost ? tsHost.name : '', go: '#network' },
    { key: 'links', level: linksUp < withM.length ? 'warn' : 'good', value: linksUp + '/' + withM.length, detail: '', go: '#network' },
  ];
  // Alerts and unread sources have the last word: note replaces the row's own detail.
  return rows.map((r) => { const x = rowState(s, r.key, { level: r.level, has: has[r.key] }); 
    // A count of 0 beside an active alert would contradict it: count the alerts then.
    // A 0 that no host could back up (nobody read the source) is no value at all.
    return { ...r, value: r.value === 0 && x.alerts ? x.alerts : r.value === 0 && x.blind ? null : r.value, level: x.level, note: x.note }; });
}
