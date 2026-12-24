// Sign-in page: first-run setup (setup code + password + optional PIN), password sign-in, and PIN
// sign-in (offered only when the hub has a PIN and this client is on a nearby network).
import { t, loadLang, pickLang, applyDom, lang } from './lib/i18n.js';
import { waitText, startMode, loginError, setupProblem, PIN_RE } from './lib/auth.js';

// Honour the dashboard's stored theme choice on the sign-in page too.
try {
  const th = localStorage.getItem('noc.theme');
  if (th === 'light' || th === 'dark') document.documentElement.setAttribute('data-theme', th);
} catch { /* storage unavailable */ }

const $ = (id) => document.getElementById(id);
const err = $('err');
const FORMS = { setup: $('setup'), password: $('pw'), pin: $('pinf') };
let state = null;   // GET /api/auth/state answer, null when unknown
let mode = 'password';
let lockEnd = 0;
let lockTimer = null;

function showErr(text) {
  err.textContent = text;
  err.hidden = !text;
}

function setBusy(on) {
  for (const f of Object.values(FORMS)) for (const b of f.querySelectorAll('button')) b.disabled = on || lockEnd > Date.now();
}

function show(m) {
  mode = m;
  for (const [k, f] of Object.entries(FORMS)) f.hidden = k !== m;
  $('to-pin').hidden = !(state && state.pin_enabled && state.pin_allowed_here);
  const first = FORMS[m].querySelector('input');
  if (first) first.focus();
}

// Lockout: countdown in the error line, buttons disabled until it ends.
function lockFor(secs) {
  lockEnd = Date.now() + secs * 1000;
  clearInterval(lockTimer);
  const tick = () => {
    const left = (lockEnd - Date.now()) / 1000;
    if (left <= 0) {
      clearInterval(lockTimer);
      lockEnd = 0;
      showErr('');
      setBusy(false);
      return;
    }
    showErr(t('login.locked', { time: waitText(left) }));
  };
  tick();
  lockTimer = setInterval(tick, 1000);
  setBusy(false);
}

async function loadState() {
  try {
    const r = await fetch('/api/auth/state', { cache: 'no-store' });
    state = r.ok ? await r.json() : null;
  } catch { state = null; }
  show(startMode(state));
  if (state && state.retry_after) lockFor(state.retry_after);
}

async function send(url, body) {
  showErr('');
  setBusy(true);
  try {
    const r = await fetch(url, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (r.status === 204) { location.replace('/'); return; }
    let data = null;
    try { data = await r.json(); } catch { /* not JSON */ }
    const e = loginError(r.status, data, mode);
    setBusy(false);
    if (e.then === 'locked') { lockFor(e.secs); return; }
    if (e.then === 'setup') { await loadState(); return; }
    if (e.then === 'reload') await loadState();
    if (e.then === 'password') show('password');
    showErr(t(e.key, e.params));
    if (mode === 'pin') { $('pin').value = ''; $('pin').focus(); }
  } catch {
    setBusy(false);
    showErr(t('login.unreachable'));
  }
}

FORMS.setup.addEventListener('submit', (e) => {
  e.preventDefault();
  const v = { code: $('s-code').value.trim(), password: $('s-pw').value, confirm: $('s-pw2').value, pin: $('s-pin').value.trim() };
  const problem = setupProblem(v);
  if (problem) { showErr(t(problem)); return; }
  send('/api/auth/setup', { code: v.code, password: v.password, pin: v.pin || null });
});
FORMS.password.addEventListener('submit', (e) => {
  e.preventDefault();
  send('/api/login', { password: $('p').value });
});
FORMS.pin.addEventListener('submit', (e) => {
  e.preventDefault();
  const pin = $('pin').value.trim();
  if (!PIN_RE.test(pin)) { showErr(t('login.pin.invalid')); return; }
  send('/api/login', { pin });
});
// Six digits typed: sign in without a click.
$('pin').addEventListener('input', () => {
  const pin = $('pin').value;
  if (PIN_RE.test(pin) && !lockEnd) FORMS.pin.requestSubmit();
});
$('to-pin').addEventListener('click', () => { showErr(''); show('pin'); });
$('to-pw').addEventListener('click', () => { showErr(''); show('password'); });

loadLang(pickLang()).catch(() => loadLang('en')).then(() => {
  document.documentElement.lang = lang();
  document.title = t('login.title');
  applyDom(document);
}, () => { /* keep the English literals in the markup */ }).finally(loadState);
