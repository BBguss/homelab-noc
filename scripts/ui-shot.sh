#!/usr/bin/env bash
# ui-shot.sh <base-url> <out-dir> — screenshot every page of a running NOC hub with headless Chrome.
#
#   NOC_PASSWORD=... scripts/ui-shot.sh http://127.0.0.1:5198 /tmp/ui-shots
#
# Login: the dashboard password is taken from $NOC_PASSWORD by Node, wrapped as JSON and piped
#   on stdin to curl -> POST /api/login, which stores the session cookie in a private cookie jar
#   (mktemp dir, removed on exit). The password never appears in argv, in output or in the out
#   dir. The hub must already be set up (sign in once in a browser, or POST /api/auth/setup);
#   the old NOC_KEY_FILE login is gone with the shared login key.
# Browser: chrome-headless-shell is started with --remote-debugging-port=0 (the port is read from
#   DevToolsActivePort in its throwaway profile); a small Node CDP client (Node >= 22: global
#   WebSocket) injects the cookie with Network.setCookie and drives the pages.
#   Chrome binary: $CHROME, else the portfolio-preview chrome-headless-shell below. GPU flags
#   (--use-angle=vulkan ...) need DISPLAY=:0 + the gdm XAUTHORITY; --no-sandbox is required on
#   this host (AppArmor user-namespace restriction).
# Output (<out-dir>, keep it OUTSIDE the repo: screenshots of a live hub show real data):
#   <variant>-<page>.png + <variant>-<page>.console.txt for variants light, dark, id (pages:
#   overview hosts host/<first host> events alerts services security network access) and
#   mobile-overview (390 px), plus summary.json (per page: canvases, chart values, horizontal
#   overflow, English strings found in the id variant).
# Exit status: 1 when any page logs a console error, an uncaught exception, a CSP violation, or
#   the mobile overview scrolls horizontally; 2 on usage/login errors.
set -euo pipefail

if [ $# -ne 2 ]; then echo "usage: NOC_PASSWORD=<password> $0 <base-url> <out-dir>" >&2; exit 2; fi
BASE=${1%/}
OUT=$2
[ -n "${NOC_PASSWORD:-}" ] || { echo "set NOC_PASSWORD to the dashboard password" >&2; exit 2; }
CHROME=${CHROME:-$(command -v chromium || command -v google-chrome || echo chrome-headless-shell)}
[ -x "$CHROME" ] || { echo "chrome not found: $CHROME (set \$CHROME)" >&2; exit 2; }
NODE=$(command -v node || echo /usr/local/bin/node)
ROOT=$(cd "$(dirname "$0")/.." && pwd)

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
case "$OUT/" in "$ROOT"/*) echo "refusing to write screenshots inside the repo: $OUT" >&2; exit 2;; esac

TMP=$(mktemp -d)
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT

code=$(NOC_PASSWORD="$NOC_PASSWORD" "$NODE" -e \
  'process.stdout.write(JSON.stringify({password: process.env.NOC_PASSWORD}))' |
  curl -sS -o /dev/null -w '%{http_code}' -c "$TMP/jar" -H 'Content-Type: application/json' \
    --data-binary @- "$BASE/api/login") || code=000
unset NOC_PASSWORD
case "$code" in
  2??) ;;
  409) echo "login failed: the hub is not set up yet (open /login and set a password)" >&2; exit 2;;
  429) echo "login failed: too many attempts, this address is locked for a while" >&2; exit 2;;
  *) echo "login failed (HTTP $code)" >&2; exit 2;;
esac

export DISPLAY=${DISPLAY:-:0}
export XAUTHORITY=${XAUTHORITY:-/run/user/1000/gdm/Xauthority}

"$NODE" --input-type=module - "$BASE" "$OUT" "$TMP" "$CHROME" "$ROOT/web/i18n" <<'JS'
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

const [base, out, tmp, chromeBin, i18nDir] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Cookie jar (Netscape format; HttpOnly lines start with #HttpOnly_).
const cookies = fs.readFileSync(path.join(tmp, 'jar'), 'utf8').split('\n')
  .filter((l) => l && (!l.startsWith('#') || l.startsWith('#HttpOnly_')))
  .map((l) => l.split('\t')).filter((c) => c.length >= 7);
if (!cookies.length) { console.error('no session cookie after login'); process.exit(2); }
const cookieHeader = cookies.map((c) => c[5] + '=' + c[6]).join('; ');

const snap = await (await fetch(base + '/api/snapshot', { headers: { Cookie: cookieHeader } })).json();
// Snapshot hosts are a list of flat ({name, ...}) or nested ({host: {name}}) records.
const hostNames = (Array.isArray(snap.hosts) ? snap.hosts : []).map((w) => w.name ?? w.host?.name).filter(Boolean).sort();
const pages = ['overview', 'hosts', ...(hostNames.length ? ['host/' + hostNames[0]] : []),
  'events', 'alerts', 'services', 'security', 'network', 'access', 'notify'];

// English strings that the id dictionary translates differently (for the id leak check).
const en = JSON.parse(fs.readFileSync(path.join(i18nDir, 'en.json'), 'utf8'));
const id = JSON.parse(fs.readFileSync(path.join(i18nDir, 'id.json'), 'utf8'));
const enOnly = [...new Set(Object.keys(en).filter((k) => en[k] !== id[k] && !/\{/.test(en[k]) && en[k].length > 2)
  .map((k) => en[k]))];

const profile = path.join(tmp, 'profile');
const chrome = spawn(chromeBin, ['--headless', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-sandbox', '--enable-gpu', '--ignore-gpu-blocklist', '--use-angle=vulkan', '--enable-features=Vulkan',
  '--hide-scrollbars', '--no-first-run', '--window-size=1400,1000', 'about:blank'],
  { stdio: ['ignore', 'ignore', 'ignore'] });
process.on('exit', () => { try { chrome.kill('SIGTERM'); } catch { /* gone */ } });
let port;
for (let i = 0; i < 100 && !port; i++) {
  try { port = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]; } catch { await sleep(100); }
}
if (!port) { chrome.kill('SIGTERM'); console.error('chrome did not start'); process.exit(2); }
let tabs;
for (let i = 0; i < 50 && !tabs; i++) { try { tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(); } catch { await sleep(100); } }
const ws = new WebSocket(tabs.find((t) => t.type === 'page').webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r));

let seq = 0;
const pend = new Map();
let log = [];
ws.addEventListener('message', (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pend.has(d.id)) {
    const p = pend.get(d.id); pend.delete(d.id);
    d.error ? p.rej(new Error(d.error.message)) : p.res(d.result);
    return;
  }
  const p = d.params || {};
  if (d.method === 'Runtime.exceptionThrown') {
    log.push({ level: 'error', text: 'exception: ' + (p.exceptionDetails.exception?.description || p.exceptionDetails.text) });
  } else if (d.method === 'Runtime.consoleAPICalled') {
    const level = ['error', 'assert'].includes(p.type) ? 'error' : p.type;
    log.push({ level, text: 'console.' + p.type + ': ' + p.args.map((a) => a.value ?? a.description).join(' ') });
  } else if (d.method === 'Log.entryAdded') {
    const e = p.entry;
    log.push({ level: e.level === 'error' ? 'error' : e.level, text: `log[${e.source}]: ${e.text} ${e.url || ''}`.trim() });
  }
});
const cmd = (method, params = {}) => new Promise((res, rej) => {
  const i = ++seq; pend.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params }));
});
const ev = async (expression) => {
  const r = await cmd('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
  return r.result.value;
};

await cmd('Runtime.enable'); await cmd('Log.enable'); await cmd('Page.enable'); await cmd('Network.enable');
for (const c of cookies) await cmd('Network.setCookie', { name: c[5], value: c[6], url: base, httpOnly: true });
await cmd('Page.addScriptToEvaluateOnNewDocument', { source:
  "window.__csp=[];document.addEventListener('securitypolicyviolation',e=>window.__csp.push(e.violatedDirective+' '+e.blockedURI));" });

const variants = [
  { name: 'light', theme: 'light', lang: 'en', width: 1400, height: 1000, mobile: false, pages },
  { name: 'dark', theme: 'dark', lang: 'en', width: 1400, height: 1000, mobile: false, pages },
  { name: 'id', theme: 'light', lang: 'id', width: 1400, height: 1000, mobile: false, pages },
  { name: 'mobile', theme: 'light', lang: 'en', width: 390, height: 844, mobile: true, pages: ['overview'] },
  { name: 'wide', theme: 'dark', lang: 'id', width: 1920, height: 1080, mobile: false, pages: ['overview', 'services', 'events'] },
];

const summary = { base, hosts: hostNames, shots: [] };
let failed = false;
let prefsScript;
for (const v of variants) {
  await cmd('Emulation.setDeviceMetricsOverride', { width: v.width, height: v.height, deviceScaleFactor: v.mobile ? 2 : 1, mobile: v.mobile });
  await cmd('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: v.theme }] });
  if (prefsScript) await cmd('Page.removeScriptToEvaluateOnNewDocument', { identifier: prefsScript });
  prefsScript = (await cmd('Page.addScriptToEvaluateOnNewDocument', { source:
    `try{localStorage.setItem('noc.theme',${JSON.stringify(v.theme)});localStorage.setItem('noc.lang',${JSON.stringify(v.lang)});}catch(e){}` })).identifier;
  for (const pg of v.pages) {
    const file = `${v.name}-${pg.replace(/[^a-z0-9-]+/gi, '_')}`;
    await cmd('Page.navigate', { url: 'about:blank' });
    await sleep(100);
    log = [];
    await cmd('Page.navigate', { url: `${base}/#${pg.split('/').map(encodeURIComponent).join('/')}` });
    for (let i = 0; i < 50; i++) {
      await sleep(100);
      try { if (await ev(`document.readyState==='complete' && document.getElementById('page')?.childElementCount>0`)) break; } catch { /* navigating */ }
    }
    await ev('document.fonts.ready.then(()=>1)').catch(() => {});
    await sleep(2000); // charts, async day fetches
    const info = await ev(`({
      url: location.href, title: document.title,
      scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth,
      canvases: document.querySelectorAll('#page canvas').length,
      chartValues: [...document.querySelectorAll('#page .cur')].map(e => e.textContent.trim()),
      csp: window.__csp || [],
      text: document.body.innerText,
    })`);
    const hScroll = info.scrollW > info.clientW;
    const enLeaks = v.lang === 'id' ? enOnly.filter((s) => new RegExp('(^|\\n|\\s)' + s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|\\n|\\s)').test(info.text)) : [];
    for (const c of info.csp) log.push({ level: 'error', text: 'CSP violation: ' + c });
    // Full page: grow the viewport to the content height (sticky/100vh chrome then spans the shot).
    const { height } = (await cmd('Page.getLayoutMetrics')).cssContentSize;
    const metrics = { width: v.width, deviceScaleFactor: v.mobile ? 2 : 1, mobile: v.mobile };
    await cmd('Emulation.setDeviceMetricsOverride', { ...metrics, height: Math.max(v.height, Math.min(Math.ceil(height), 12000)) });
    await sleep(400);
    const shot = await cmd('Page.captureScreenshot', { format: 'png' });
    await cmd('Emulation.setDeviceMetricsOverride', { ...metrics, height: v.height });
    fs.writeFileSync(path.join(out, file + '.png'), Buffer.from(shot.data, 'base64'));
    fs.writeFileSync(path.join(out, file + '.console.txt'), log.map((l) => `[${l.level}] ${l.text}`).join('\n') + (log.length ? '\n' : ''));
    const errors = log.filter((l) => l.level === 'error').length;
    if (errors || (v.mobile && hScroll)) failed = true;
    summary.shots.push({ file: file + '.png', title: info.title, errors, warnings: log.filter((l) => l.level === 'warning').length,
      hScroll, canvases: info.canvases, chartValues: info.chartValues, enLeaks });
    console.log(`${file}: ${errors ? errors + ' error(s)' : 'ok'}${hScroll ? ' h-scroll' : ''}${enLeaks.length ? ' en:' + enLeaks.length : ''}`);
  }
}
fs.writeFileSync(path.join(out, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
ws.close();
chrome.kill('SIGTERM');
await sleep(300);
process.exit(failed ? 1 : 0);
JS
