// Access & agents: which hosts may send data (per-host or shared token), revoke, and "Add a host"
// (one-time enroll token → install command); "Sign-in & sessions": signed-in browsers (revoke),
// change password, set/clear the PIN.
import { h } from '../lib/dom.js';
import { t, ago } from '../lib/i18n.js';
import { dash, hhmm, day } from '../lib/fmt.js';
import { accountError, MIN_PASSWORD, PIN_RE } from '../lib/auth.js';
import { hosts, isOnline } from '../lib/store.js';
import { hostTag, hostColor, cmdCopy, empty, table } from '../components/ui.js';
import { agentVersions, mountAgentUpdates } from '../components/agentupd.js';

export const title = () => t('page.access');

// View state outside the store: the hub's agent list and the command made in this visit.
let view = null;     // {agents:[{host, createdMs}], pending:[{id, createdMs, expiresMs}]} | {err}
let made = null;     // {token, expiresMs, before: [host names]}
let osTab = null;    // chosen tab in "Add a host" (null = first available)
let busy = false;
let upd = null;      // agent update progress (components/agentupd.js)
let auth = null;     // {sessions:[{id, device, ip, createdMs, lastSeenMs, current}], pinEnabled} | {err}

const origin = () => (typeof location !== 'undefined' ? location.origin : 'http://<hub>:5195');
// Install command per OS: Linux and macOS share install.sh (root shell); Windows runs
// install.ps1 in an elevated PowerShell.
export function installCmd(token, base = origin(), os = 'linux') {
  if (os === 'windows') return `& ([scriptblock]::Create((irm ${base}/install.ps1))) -Token ${token}`;
  return `curl -fsSL ${base}/install.sh | sudo sh -s -- --token ${token}`;
}

// Tabs for the OSes whose agent binary the hub serves (`downloads` from /api/agents, e.g.
// `noc-darwin-arm64`). An older hub that sends no list serves Linux only.
const OS_PREFIX = [['linux', 'noc-linux-'], ['macos', 'noc-darwin-'], ['windows', 'noc-windows-']];
export function installOses(downloads) {
  if (!Array.isArray(downloads)) return ['linux'];
  return OS_PREFIX.filter(([, p]) => downloads.some((d) => String(d).startsWith(p))).map(([os]) => os);
}

// The "Add a host" command block: OS tabs (WAI-ARIA tabs pattern) and the chosen command.
export function installTabs(token, downloads, sel, base = origin()) {
  const oses = installOses(downloads);
  if (!oses.length) return h`<div class="empty">${t('access.os.none')}</div>`;
  const cur = oses.includes(sel) ? sel : oses[0];
  return h`<div class="seg ostabs" role="tablist" aria-label="${t('access.os.label')}">${oses.map((os) => h`<button type="button" role="tab" id="ostab-${os}" aria-controls="ospanel" aria-selected="${os === cur ? 'true' : 'false'}" tabindex="${os === cur ? '0' : '-1'}" class="${os === cur ? 'on' : ''}" data-act="ostab" data-os="${os}" data-key="ost-${os}">${t('os.' + os)}</button>`)}</div>
    <div class="ospanel" role="tabpanel" id="ospanel" aria-labelledby="ostab-${cur}" data-key="ospanel">${cmdCopy(installCmd(token, base, cur))}
      <p class="muted" style="font-size:12.5px;margin:6px 0 0">${t('access.os.' + cur + '.hint')}</p></div>`;
}

// What the agent reports, as the mockup's "Collectors found". Phase 3 agents report each
// collector's status; failing ones are listed with a warning, absent ones are left out.
export function collectors(host) {
  const m = host.metrics || {};
  const s = host.state || {};
  const p = s.platform;
  const out = [p === 'darwin' ? 'launchd' : p === 'windows' ? 'services' : 'systemd'];
  if ((s.pm2 || []).length) out.push('pm2');
  if (s.tailscale) out.push('tailscale');
  const g = (m.gpus || []).length;
  if (g) out.push(g > 1 ? 'nvidia ×' + g : 'nvidia');
  if (m.wifi) out.push('wifi');
  if ((s.sessions || []).length) out.push('sessions');
  const inv = (host.inv && host.inv.collectors) || [];
  for (const c of inv) {
    if (c.state === 'ok' && c.name !== 'units') out.push(c.name === 'docker' ? 'docker' : c.name);
  }
  return out.join(', ');
}

export const collectorProblems = (host) => ((host.inv && host.inv.collectors) || []).filter((c) => c.state === 'denied' || c.state === 'error');

// "Sign-in & sessions". The two forms sit in data-keep nodes so re-renders (every live update)
// keep what is typed in fields without focus; their result line is written by mount().
export function signinSection(state, view) {
  const ss = (view && view.sessions) || [];
  const when = (ms) => (ms ? day(ms) + ' ' + hhmm(ms) : dash);
  const rows = ss.map((s) => ({
    device: s.current ? h`${s.device} <span class="sev good">${t('access.session.current')}</span>` : s.device,
    ip: h`<span class="mono">${s.ip}</span>`,
    created: when(s.createdMs),
    used: s.lastSeenMs ? t('access.ago', { ago: ago(s.lastSeenMs, state.now) }) : dash,
    act: s.current ? h`` : h`<button type="button" class="btn sm" data-act="srevoke" data-id="${s.id}" data-device="${s.device}" data-ip="${s.ip}" data-key="sr-${s.id}">${t('access.session.revoke')}</button>`,
  }));
  const pinOn = !!(view && view.pinEnabled);
  return h`<section class="card pad" data-key="signin"><h2 class="sec">${t('access.signin')} <span class="r">${ss.length || ''}</span></h2>
    <p class="sub" style="margin-bottom:8px">${t('access.sessions.sub')}</p>
    ${view && view.err ? h`<div class="empty">${t('access.sessions.err')}</div>` : ''}
    ${rows.length ? table([
      { key: 'device', label: t('access.col.device') }, { key: 'ip', label: t('access.col.ip') },
      { key: 'created', label: t('access.col.created'), cls: 't' }, { key: 'used', label: t('access.col.used'), cls: 't' }, { key: 'act', label: '' },
    ], rows) : ''}
    <div class="acct">
      <div class="card pad addhost"><h2 class="sec">${t('access.pw.title')}</h2>
        <div data-keep="acct-pw"><form data-form="password" autocomplete="off">
          <label class="field"><span>${t('access.pw.current')}</span><input type="password" name="current" autocomplete="current-password" required></label>
          <label class="field"><span>${t('access.pw.new')}</span><input type="password" name="new" autocomplete="new-password" minlength="${MIN_PASSWORD}" required></label>
          <label class="field"><span>${t('access.pw.confirm')}</span><input type="password" name="confirm" autocomplete="new-password" minlength="${MIN_PASSWORD}" required></label>
          <div class="row-btns"><button type="submit" class="btn pri">${t('access.pw.submit')}</button></div>
          <p class="msg" data-msg role="status"></p>
        </form></div>
      </div>
      <div class="card pad addhost"><h2 class="sec">${t('access.pin.title')} <span class="r" data-key="pin-state">${view && !view.err ? t(pinOn ? 'access.pin.on' : 'access.pin.off') : ''}</span></h2>
        <p class="muted" style="font-size:12.5px;margin:0 0 8px">${t('access.pin.sub')}</p>
        <div data-keep="acct-pin"><form data-form="pin" autocomplete="off">
          <label class="field"><span>${t('access.pin.new')}</span><input type="password" name="pin" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="off"></label>
          <label class="field"><span>${t('access.pin.password')}</span><input type="password" name="password" autocomplete="current-password" required></label>
          <div class="row-btns"><button type="submit" class="btn pri">${t('access.pin.save')}</button><button type="button" class="btn" data-act="pinclear">${t('access.pin.clear')}</button></div>
          <p class="msg" data-msg role="status"></p>
        </form></div>
      </div>
    </div></section>`;
}

export function render(state) {
  const hs = hosts(state);
  const enrolled = new Map(((view && view.agents) || []).map((a) => [a.host, a]));
  const names = new Set(hs.map((x) => x.name));
  for (const a of enrolled.keys()) names.add(a);
  const rows = [...names].sort().map((n) => {
    const x = state.hosts[n];
    const e = enrolled.get(n);
    const tok = e ? h`<span class="sev good">${t('access.token.own')}</span>` : h`<span class="sev muted">${t('access.token.shared')}</span>`;
    return {
      host: hostTag(n, hostColor(state, n)),
      agent: x && x.state && x.state.agentVer ? h`<span class="mono">${x.state.agentVer}</span>` : dash,
      token: view ? tok : dash,
      seen: x && x.lastSeen ? h`<span class="${x && isOnline(state, x) ? '' : 'offchip'}">${t('access.ago', { ago: ago(x.lastSeen, state.now) })}</span>` : h`<span class="muted">${t('access.never')}</span>`,
      coll: x ? h`<span class="muted" style="font-size:12.5px">${collectors(x)}</span>${collectorProblems(x).map((c) => h`<br><span class="warn" style="font-size:12px" title="${c.msg}">${c.name}: ${t('access.coll.' + c.state)}</span>`)}` : dash,
      // A shared-token host that still reports would come straight back: only offline ones can go.
      act: e || !(x && isOnline(state, x)) ? h`<button type="button" class="btn sm" data-act="revoke" data-host="${n}" data-key="rv-${n}">${t(e ? 'access.revoke' : 'access.remove')}</button>` : '',
    };
  });
  const arrived = made ? hs.filter((x) => !made.before.includes(x.name)).map((x) => x.name) : [];
  const pending = ((view && view.pending) || []).filter((p) => p.expiresMs > state.now);

  return h`<p class="sub">${t('page.access.sub')}</p>
  <section class="card pad"><h2 class="sec">${t('access.agents')} <span class="r">${t('access.count', { n: names.size })}</span></h2>
    ${view && view.err ? h`<div class="empty">${t('access.load_err')}</div>` : ''}
    ${rows.length ? table([
      { key: 'host', label: t('col.host') }, { key: 'agent', label: t('col.agent') }, { key: 'token', label: t('access.col.token') },
      { key: 'seen', label: t('access.col.seen'), cls: 't' }, { key: 'coll', label: t('access.col.collectors') }, { key: 'act', label: '' },
    ], rows, null, 'cards') : empty('hosts.none')}
    <div class="card pad addhost" data-key="addhost"><h2 class="sec">${t('access.add')}</h2>
      <p class="sub" style="margin-bottom:8px">${t('access.add.sub')}</p>
      ${made ? h`${installTabs(made.token, view && view.downloads, osTab)}
        <p class="muted" style="font-size:12.5px;margin:8px 0 0">${made.expiresMs > state.now ? t('access.add.valid', { time: hhmm(made.expiresMs) }) : t('access.add.expired')}
        ${arrived.length ? h` · <b class="good">${t('access.add.arrived', { host: arrived.join(', ') })}</b>` : made.expiresMs > state.now ? h` · ${t('access.add.waiting')}` : ''}</p>` : ''}
      <div class="row-btns"><button type="button" class="btn pri" data-act="enroll" data-key="enroll"${busy ? h` disabled` : ''}>${t(made ? 'access.add.again' : 'access.add.make')}</button></div>
      <p class="muted" style="font-size:12.5px;margin:8px 0 0">${t('access.add.note')}</p>
      ${pending.length ? h`<div class="hf" style="margin-top:10px">${pending.map((p) => h`<span>${t('access.pending', { id: p.id, time: hhmm(p.expiresMs) })} <button type="button" class="btn sm" data-act="cancel" data-id="${p.id}" data-key="pc-${p.id}">${t('access.cancel')}</button></span>`)}</div>` : ''}
    </div></section>
  ${agentVersions(state, { hosts: view && view.hosts, ...((upd && upd.view) || {}) }, origin())}
  ${signinSection(state, auth)}`;
}

const invalidate = () => document.dispatchEvent(new Event('noc:invalidate'));
const post = (url, body) => fetch(url, {
  method: 'POST', cache: 'no-store',
  headers: { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' },
  body: body ? JSON.stringify(body) : '',
});

async function loadAuth() {
  try {
    const [rs, rst] = await Promise.all([
      fetch('/api/auth/sessions', { cache: 'no-store' }),
      fetch('/api/auth/state', { cache: 'no-store' }),
    ]);
    if (rs.status === 401) { location.href = '/login'; return; }
    const st = rst.ok ? await rst.json() : {};
    auth = rs.ok ? { sessions: await rs.json(), pinEnabled: !!st.pin_enabled } : { err: rs.status };
  } catch { auth = { err: 'net' }; }
  invalidate();
}

// Result line of an account form (inside its data-keep node).
function say(form, ok, text) {
  const m = form.querySelector('[data-msg]');
  if (!m) return;
  m.className = 'msg ' + (ok ? 'ok' : 'err');
  m.textContent = text;
}

// POST an account change; returns true on 204, else shows why.
async function change(form, url, body) {
  const btns = [...form.querySelectorAll('button')];
  btns.forEach((b) => { b.disabled = true; });
  say(form, true, '');
  try {
    const r = await post(url, body);
    if (r.status === 204) return true;
    if (r.status === 401) { location.href = '/login'; return false; }
    let data = null;
    try { data = await r.json(); } catch { /* not JSON */ }
    const e = accountError(r.status, data);
    say(form, false, t(e.key, e.params));
  } catch {
    say(form, false, t('access.err.failed', { status: 'net' }));
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
  return false;
}

async function onSubmit(e) {
  const f = e.target.closest && e.target.closest('form[data-form]');
  if (!f) return;
  e.preventDefault();
  const v = (n) => (f.elements[n] ? f.elements[n].value : '');
  if (f.getAttribute('data-form') === 'password') {
    if ([...v('new')].length < MIN_PASSWORD) { say(f, false, t('access.err.weak')); return; }
    if (v('new') !== v('confirm')) { say(f, false, t('access.err.mismatch')); return; }
    if (await change(f, '/api/auth/password', { current: v('current'), new: v('new') })) {
      f.reset();
      say(f, true, t('access.pw.done'));
      loadAuth();
    }
  } else if (f.getAttribute('data-form') === 'pin') {
    if (!PIN_RE.test(v('pin').trim())) { say(f, false, t('access.err.bad_pin')); return; }
    if (await change(f, '/api/auth/pin', { current_password: v('password'), pin: v('pin').trim() })) {
      f.reset();
      say(f, true, t('access.pin.saved'));
      loadAuth();
    }
  }
}

async function clearPin(b) {
  const f = b.closest('form');
  const pw = f.elements.password;
  if (!pw.value) { pw.reportValidity(); pw.focus(); return; }
  if (await change(f, '/api/auth/pin', { current_password: pw.value, pin: null })) {
    f.reset();
    say(f, true, t('access.pin.cleared'));
    loadAuth();
  }
}

async function load() {
  try {
    const r = await fetch('/api/agents', { cache: 'no-store' });
    if (r.status === 401) { location.href = '/login'; return; }
    view = r.ok ? await r.json() : { err: r.status };
  } catch { view = { err: 'net' }; }
  invalidate();
}

export function mount(root, state) {
  let cur = state;
  const onClick = async (e) => {
    const b = e.target.closest && e.target.closest('button[data-act]');
    if (!b || !root.contains(b) || busy) return;
    const act = b.getAttribute('data-act');
    if (act === 'ostab') {
      osTab = b.getAttribute('data-os');
      invalidate();
      return;
    }
    if (act === 'enroll') {
      busy = true; invalidate();
      try {
        const r = await post('/api/agents/enroll');
        if (r.ok) { const v = await r.json(); made = { token: v.token, expiresMs: v.expiresMs, before: hosts(cur).map((x) => x.name) }; }
      } catch { /* shown by the reload below */ }
      busy = false;
      await load();
    } else if (act === 'cancel') {
      await post('/api/agents/cancel', { id: b.getAttribute('data-id') }).catch(() => {});
      await load();
    } else if (act === 'revoke') {
      const host = b.getAttribute('data-host');
      if (!confirm(t('access.revoke.confirm', { host }))) return;
      await post('/api/agents/revoke', { host }).catch(() => {});
      document.dispatchEvent(new Event('noc:resync'));
      await load();
    } else if (act === 'srevoke') {
      const device = b.getAttribute('data-device'), ip = b.getAttribute('data-ip');
      if (!confirm(t('access.session.revoke.confirm', { device, ip }))) return;
      await post('/api/auth/sessions/revoke', { id: b.getAttribute('data-id') }).catch(() => {});
      await loadAuth();
    } else if (act === 'pinclear') {
      await clearPin(b);
    }
  };
  // Arrow keys / Home / End move between the OS tabs (focus follows the selection).
  const onKey = (e) => {
    const b = e.target.closest && e.target.closest('[role="tab"][data-os]');
    if (!b || !root.contains(b)) return;
    const tabs = [...b.parentElement.querySelectorAll('[role="tab"][data-os]')];
    const i = tabs.indexOf(b);
    const j = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (j === undefined) return;
    e.preventDefault();
    const next = tabs[(j + tabs.length) % tabs.length];
    osTab = next.getAttribute('data-os');
    invalidate();
    next.focus();
    // The re-render runs on the next frame; keep focus on the tab if it was replaced.
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const n = root.querySelector('#ostab-' + osTab);
      if (n && document.activeElement !== n) n.focus();
    }));
  };
  root.addEventListener('click', onClick);
  root.addEventListener('keydown', onKey);
  root.addEventListener('submit', onSubmit);
  load();
  loadAuth();
  upd = mountAgentUpdates(root, { agents: () => view, state: () => cur, reload: load });
  return {
    update(s2) { cur = s2; },
    destroy() {
      root.removeEventListener('click', onClick);
      root.removeEventListener('keydown', onKey);
      root.removeEventListener('submit', onSubmit);
      upd.destroy(); upd = null;
      view = null; made = null; busy = false; auth = null; osTab = null;
    },
  };
}
