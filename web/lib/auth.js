// Sign-in helpers shared by login.js and the Access page. No DOM access.
//
// Server contract (crates/noc-web/src/authapi.rs): errors are JSON {error: <code>}; a locked
// client gets 429 {error: 'locked', retry_after: <s>}; /api/login answers 409 {setup: true}
// while the hub is not set up yet.

// "m:ss" ("h:mm:ss" from an hour on) for a lockout countdown (at least 0:01 while still locked).
export function waitText(secs) {
  const s = Math.max(0, Math.ceil(Number(secs) || 0));
  const two = (n) => String(n).padStart(2, '0');
  const h = Math.floor(s / 3600);
  const m = Math.floor(s / 60) % 60;
  return (h ? h + ':' + two(m) : m) + ':' + two(s % 60);
}

export const PIN_RE = /^[0-9]{6}$/;
export const MIN_PASSWORD = 10;

// Which mode the sign-in page starts in for a GET /api/auth/state answer (null: unknown).
export function startMode(st) {
  if (!st) return 'password';
  if (!st.configured) return 'setup';
  return st.pin_enabled && st.pin_allowed_here ? 'pin' : 'password';
}

// What to show after a failed POST to /api/login or /api/auth/setup.
// mode: 'password' | 'pin' | 'setup'. Returns {key, params?, then?} where `then` asks the page to
// switch mode ('setup' | 'password' | 'reload') or start the lockout countdown ('locked').
export function loginError(status, data, mode) {
  const d = data || {};
  if (status === 429) return { key: 'login.locked', then: 'locked', secs: Number(d.retry_after) || 60 };
  if (status === 409) return d.setup ? { key: '', then: 'setup' } : { key: 'login.setup.taken', then: 'reload' };
  switch (d.error) {
    case 'invalid': return { key: mode === 'pin' ? 'login.pin.invalid' : 'login.invalid' };
    case 'pin_not_allowed':
    case 'pin_disabled': return { key: 'login.pin.not_here', then: 'password' };
    case 'bad_code': return { key: 'login.setup.bad_code' };
    case 'weak_password': return { key: 'login.setup.weak' };
    case 'bad_pin': return { key: 'login.setup.bad_pin' };
    default: return { key: 'login.failed', params: { status } };
  }
}

// Client-side checks of the setup form before it is sent; returns an i18n key or ''.
export function setupProblem({ password, confirm, pin }) {
  if ([...String(password || '')].length < MIN_PASSWORD) return 'login.setup.weak';
  if (password !== confirm) return 'login.setup.mismatch';
  if (pin && !PIN_RE.test(pin)) return 'login.setup.bad_pin';
  return '';
}

// Access page: message for a failed account change (POST /api/auth/password or /api/auth/pin).
export function accountError(status, data) {
  const d = data || {};
  if (status === 429) return { key: 'access.err.locked', params: { time: waitText(d.retry_after) } };
  switch (d.error) {
    case 'invalid': return { key: 'access.err.invalid' };
    case 'weak_password': return { key: 'access.err.weak' };
    case 'bad_pin': return { key: 'access.err.bad_pin' };
    default: return { key: 'access.err.failed', params: { status } };
  }
}
