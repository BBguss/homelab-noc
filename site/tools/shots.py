"""Screenshots of the real UI on a throwaway demo hub -> public/img/*.webp. Usage: python3 tools/shots.py"""
import io, json, os, secrets, shutil, subprocess, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from PIL import Image
from playwright.sync_api import sync_playwright
SITE = Path(__file__).resolve().parent.parent; WORK = SITE / '.work' / 'demo'; OUT = SITE / 'public' / 'img'
NOC = SITE.parent / 'target/x86_64-unknown-linux-musl/release/noc'; URL = 'http://127.0.0.1:5297'
shutil.rmtree(WORK, ignore_errors=True); (WORK / 'data').mkdir(parents=True); OUT.mkdir(parents=True, exist_ok=True)
(WORK / 'agent.token').write_text(secrets.token_hex(24)); pw = secrets.token_hex(10)
hub = subprocess.Popen([NOC, 'hub', '--listen', '127.0.0.1:5297', '--data', WORK / 'data', '--agent-token-file', WORK / 'agent.token', '--login-key-file', WORK / 'none', '--allow', '127.0.0.0/8'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
feed = None

def run(job):
    lang, theme, name, w, h, scale, views = job; bad = []
    with sync_playwright() as p:
        b = p.chromium.launch(args=['--no-sandbox'])
        c = b.new_context(viewport=dict(width=w, height=h), device_scale_factor=scale, color_scheme=theme)
        c.add_init_script(f"localStorage.setItem('noc.lang.v2','1');localStorage.setItem('noc.lang','{lang}')")
        c.add_cookies(cookies); g = c.new_page()
        g.on('console', lambda m: m.type == 'error' and bad.append(m.text[:160])); g.on('pageerror', lambda e: bad.append(str(e)[:160]))
        for v in views:
            g.goto(f'{URL}/#{v}'); g.wait_for_timeout(1500)
            im = Image.open(io.BytesIO(g.screenshot())).convert('RGB')
            im.save(OUT / f"{name}-{v.split('/')[0]}-{lang}-{theme}.webp", quality=80, method=6)
        b.close()
    return bad
try:
    time.sleep(1)
    r = urllib.request.Request(URL + '/api/auth/setup', json.dumps(dict(code=(WORK / 'data/setup-code').read_text().strip(), password=pw)).encode(), {'Content-Type': 'application/json', 'Origin': URL})
    k, v = urllib.request.urlopen(r).headers['Set-Cookie'].split(';')[0].split('=', 1); cookies = [dict(name=k, value=v, url=URL)]
    feed = subprocess.Popen([sys.executable, SITE / 'tools/feed.py', URL, WORK / 'agent.token', '12'])
    time.sleep(100)  # "pi" stops at 12 s and counts as dead 75 s later
    jobs = [(l, t, *d) for l in ('en',) for t in ('light', 'dark') for d in (('desk', 1280, 800, 1.5, ['overview', 'host/pi', 'security']), ('phone', 390, 780, 2, ['overview']))]
    with ThreadPoolExecutor(4) as ex: print('console errors:', [x for r in ex.map(run, jobs) for x in r])
finally:
    for p in (feed, hub):
        if p: p.terminate(); p.wait()
    shutil.rmtree(WORK, ignore_errors=True)
