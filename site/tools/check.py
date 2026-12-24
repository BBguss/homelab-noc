"""OG images and page checks. python3 tools/check.py [--og] : builds, serves dist/ with the real CSP, screenshots to .work/."""
import functools, http.server, re, subprocess, sys, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from playwright.sync_api import sync_playwright
SITE = Path(__file__).resolve().parent.parent; WORK = SITE / '.work'; WORK.mkdir(exist_ok=True); OG = '--og' in sys.argv
subprocess.run(['node', 'build.mjs'] + (['--og'] if OG else []), cwd=SITE, check=True)
CSP = re.search(r'Content-Security-Policy: (.*)', (SITE / 'dist/_headers').read_text())[1]
class H(http.server.SimpleHTTPRequestHandler):
    def end_headers(self): self.send_header('Content-Security-Policy', CSP); super().end_headers()
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(H, directory=SITE / 'dist')); threading.Thread(target=srv.serve_forever, daemon=True).start()
U = f'http://127.0.0.1:{srv.server_port}'
AUDIT = """()=>{const bad=[];const de=document.documentElement;if(de.scrollWidth>innerWidth)bad.push('overflow '+de.scrollWidth);
if(document.querySelectorAll('h1').length!==1)bad.push('h1');
for(const a of document.querySelectorAll('a[href*="#"]')){const u=new URL(a.href);if(u.pathname===location.pathname&&u.hash&&!document.querySelector(u.hash))bad.push('anchor '+u.hash)}
const L=c=>{const f=c.map(v=>{v/=255;return v<=.03928?v/12.92:((v+.055)/1.055)**2.4});return .2126*f[0]+.7152*f[1]+.0722*f[2]};const P=s=>s.match(/[\\d.]+/g).map(Number);
const w=document.createTreeWalker(document.body,4);while(w.nextNode()){const n=w.currentNode,p=n.parentElement;if(!n.data.trim()||p.closest('svg,script'))continue;const cs=getComputedStyle(p);if(!p.offsetParent||cs.visibility=='hidden')continue;let q=p,bg=[255,255,255];while(q){const b=P(getComputedStyle(q).backgroundColor);if(b.length<4||b[3]==1){bg=b;break}q=q.parentElement}
const a=L(P(cs.color)),b=L(bg),r=(Math.max(a,b)+.05)/(Math.min(a,b)+.05);if(r<4.5)bad.push('contrast '+r.toFixed(2)+' '+n.data.trim().slice(0,30))}
for(const x of document.querySelectorAll('a,button,summary')){const r=x.getBoundingClientRect();if(r.width&&r.height<24)bad.push('target '+x.textContent.slice(0,20)+' '+r.height)}
return [...new Set(bad)]}"""
def run(j):
    w, h, theme, path, motion = j; out = []
    with sync_playwright() as p:
        b = p.chromium.launch(args=['--no-sandbox']); c = b.new_context(viewport=dict(width=w, height=h), color_scheme=theme, reduced_motion=motion); g = c.new_page()
        g.on('console', lambda m: m.type == 'error' and out.append(m.text[:200])); g.on('pageerror', lambda e: out.append(str(e))); g.on('requestfailed', lambda r: out.append('failed ' + r.url)); g.on('response', lambda r: r.status >= 400 and out.append(f'{r.status} {r.url}'))
        g.add_init_script("window.__cls=0;new PerformanceObserver(l=>{for(const e of l.getEntries())if(!e.hadRecentInput)window.__cls+=e.value}).observe({type:'layout-shift',buffered:true})")
        g.goto(U + path); g.wait_for_timeout(5200); out += g.evaluate(AUDIT); n = f"{w}-{theme}{path.replace('/', '_')}"
        g.screenshot(path=WORK / f'{n}top.png')
        g.evaluate("async()=>{for(let y=0;y<document.body.scrollHeight;y+=500){scrollTo({top:y,behavior:'instant'});await new Promise(r=>setTimeout(r,60))}scrollTo({top:0,behavior:'instant'})}"); g.wait_for_timeout(300)
        g.screenshot(path=WORK / f'{n}full.png', full_page=True); cls = g.evaluate('window.__cls')
        if cls > .05: out.append(f'CLS {cls:.3f}')
        b.close()
    return j, out
if OG:
    with sync_playwright() as p:
        b = p.chromium.launch(args=['--no-sandbox']); g = b.new_page(viewport=dict(width=1200, height=630), reduced_motion='reduce')
        for l in ('en',): g.goto(f'{U}/og-{l}.html'); g.wait_for_timeout(500); g.screenshot(path=SITE / f'public/img/og-{l}.png')
        b.close()
    subprocess.run(['node', 'build.mjs'], cwd=SITE, check=True)
jobs = [(360, 740, 'light', '/', 'no-preference'), (390, 844, 'dark', '/', 'no-preference'), (768, 1024, 'light', '/', 'no-preference'), (1024, 768, 'dark', '/', 'reduce'), (1440, 900, 'light', '/', 'no-preference'), (1440, 900, 'dark', '/', 'no-preference'), (390, 844, 'light', '/privacy/', 'reduce'), (1440, 900, 'light', '/404.html', 'reduce')]
with ThreadPoolExecutor(4) as ex: res = list(ex.map(run, jobs))
for j, o in res: print('OK ' if not o else 'BAD', *j[:4], *([''] + o), sep='  ' if not o else '\n   ')
sys.exit(any(o for _, o in res))
