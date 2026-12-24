import { scene } from './scene.mjs';
export const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const e = esc;
const mark = '<svg class="mark" viewBox="0 0 20 20" aria-hidden="true"><rect x="4.4" y="4.4" width="11.2" height="11.2" rx="2.2" transform="rotate(45 10 10)"/></svg>';
const cmd = (t, text, cls = '') => `<div class="cmd ${cls}"><pre tabindex="0"><code>${e(text)}</code></pre><button type="button" class="copy" data-copy data-done="${e(t.inst.copied)}" data-fail="${e(t.inst.copyFail)}" hidden>${e(t.inst.copy)}</button></div>`;
const mail = (t, c) => `mailto:${e(c.contactEmail)}?subject=${encodeURIComponent(t.mailSubject)}`;
const faqItems = (t, c) => (c.releaseUrl ? t.faq.items : [...t.faq.items, [t.faq.whenQ, t.faq.whenA]]);

const files = (t, c, d = t.inst.dl) => `<div class="files" id="download"><h3>${e(d.h)}</h3><p>${e(d.p)}</p>
  <table><thead><tr>${d.cols.map((x) => `<th scope="col">${e(x)}</th>`).join('')}</tr></thead><tbody>
  ${d.rows.map(([os, f, has]) => `<tr><th scope="row">${e(os)}</th><td><a href="${e(c.releaseUrl)}/download/${f}">${f}</a></td><td>${e(has)}</td></tr>`).join('\n  ')}
  </tbody></table>
  <p><a href="${e(c.releaseUrl)}">${e(d.all)}</a></p></div>`;

export function shell(t, c, { title, desc, path, body, ld = [], index = true, cls = '' }) {
  const abs = (p) => c.url + p, robots = c.published && index ? '' : '<meta name="robots" content="noindex">\n';
  const nav = t.nav.map(([h, l]) => `<li><a href="${path === t.path ? h : t.path + h}">${e(l)}</a></li>`).join('') + (c.repoUrl ? `<li><a href="${e(c.repoUrl)}">${e(t.source)}</a></li>` : '') + (c.signInUrl ? `<li><a href="${e(c.signInUrl)}">${e(t.signIn)}</a></li>` : '');
  const cta = (path === t.path ? '' : t.path) + '#install';
  return `<!doctype html>
<html lang="${t.lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(title)}</title>
<meta name="description" content="${e(desc)}">
${robots}<link rel="canonical" href="${abs(path)}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${e(c.name)}">
<meta property="og:locale" content="${t.locale}">
<meta property="og:title" content="${e(title)}">
<meta property="og:description" content="${e(desc)}">
<meta property="og:url" content="${abs(path)}">
<meta property="og:image" content="${abs(`/img/og-${t.lang}.png`)}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${e(t.h1)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#232b48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/fonts/atkinson-hyperlegible-next-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/style.css">
${ld.map((x) => `<script type="application/ld+json">${JSON.stringify(x).replace(/</g, '\\u003c')}</script>`).join('\n')}
</head>
<body class="${cls}">
<a class="skip" href="#content">${e(t.skip)}</a>
<header class="bar"><div class="wrap">
  <a class="brand" href="${t.path}">${mark}${e(c.name)}</a>
  <nav class="links" aria-label="${e(t.menu)}"><ul>${nav}</ul></nav>
  <a class="btn small" href="${cta}">${e(t.cta)}</a>
  <details class="menu"><summary>${e(t.menu)}</summary><ul>${nav}</ul></details>
</div></header>
<main id="content">
${body}
</main>
<footer class="foot"><div class="wrap">
  <div><a class="brand" href="${t.path}">${mark}${e(c.name)}</a><p>${e(t.foot.tag)}</p></div>
  <nav aria-label="${e(t.foot.product)}"><h2>${e(t.foot.product)}</h2><ul>${nav}<li><a href="${cta}">${e(t.cta)}</a></li></ul></nav>
  <nav aria-label="${e(t.foot.info)}"><h2>${e(t.foot.info)}</h2><ul><li><a href="${t.priv.path}">${e(t.foot.privacy)}</a></li>${c.contactEmail ? `<li><a href="${mail(t, c)}">${e(t.foot.contact)}: ${e(c.contactEmail)}</a></li>` : ''}<li><a href="/license.txt">${e(t.foot.license)}</a></li><li><a href="/fonts/OFL.txt">${e(t.foot.font)}</a></li></ul></nav>
</div></footer>
<script src="/main.js" type="module"></script>
</body>
</html>
`;
}

export function landing(t, c) {
  const beat = (b, i) => `<article class="beat${i === 1 ? ' on' : ''}" data-beat="${b.state}">
      <h2><span class="tag ${b.sev}">${e(b.tag)}</span> <time>${b.time}</time> ${e(b.msg)}</h2>
      <dl><div><dt>${e(t.tl.why)}</dt><dd>${e(b.why)}</dd></div><div><dt>${e(t.tl.fix)}</dt><dd>${e(b.fix)}</dd></div>${b.cmd ? `<div><dt>${e(t.tl.check)}</dt><dd><code>${e(b.cmd)}</code></dd></div>` : ''}</dl>
    </article>`;
  const img = (n, alt, w, h) => `<picture><source media="(prefers-color-scheme: dark)" srcset="/img/${n}-${t.lang}-dark.webp"><img src="/img/${n}-${t.lang}-light.webp" alt="${e(alt)}" width="${w}" height="${h}" loading="lazy" decoding="async"></picture>`;
  const ticks = Array.from({ length: 60 }, (_, i) => `<path class="${i < 45 ? 'on' : ''}" d="M120 14V${i % 5 ? 28 : 36}" transform="rotate(${i * 6} 120 120)"/>`).join('');
  const s = t.inst.steps;
  const body = `<section class="hero" data-state="nas" data-hero>
  <div class="wrap">
    <div class="pitch">
      <h1>${e(t.h1)}</h1>
      <p>${e(t.sub)}</p>
      <div class="acts"><a class="btn" href="#install">${e(t.cta)}</a><a class="quiet" href="#dashboard">${e(t.cta2)}</a></div>
      <p class="note">${e(c.releaseUrl ? t.alphaLive : t.alpha)}</p>
    </div>
    ${scene(e(t.sceneTitle), e(t.sceneDesc), 'lab')}
    <div class="night">
      <div class="track">
        <button type="button" class="play" data-play data-play-label="${e(t.tl.play)}" data-pause-label="${e(t.tl.pause)}" hidden>${e(t.tl.play)}</button>
        <div class="rail">
          <span class="span" aria-hidden="true"></span>
          <input type="range" min="0" max="35" value="11" step="1" aria-label="${e(t.tl.label)}" data-time disabled>
          <ol aria-hidden="true">${t.beats.map((b) => `<li class="${b.sev} at-${b.state}">${b.time}</li>`).join('')}</ol>
        </div>
      </div>
      <div class="beats" data-beats>${t.beats.map(beat).join('')}</div>
      <p class="note">${e(t.tl.note)}</p>
    </div>
  </div>
</section>

<section class="logs"><div class="wrap">
  <div class="head"><h2>${e(t.logs.h)}</h2><p>${e(t.logs.p)}</p></div>
  <table><thead><tr><th scope="col">${e(t.logs.raw)}</th><th scope="col">${e(t.logs.out)}</th></tr></thead><tbody>
  ${t.logs.rows.map(([a, b, d]) => `<tr><td><code>${e(a)}</code></td><td><strong>${e(b)}</strong><span>${e(d)}</span></td></tr>`).join('\n  ')}
  </tbody></table>
</div></section>

<section class="dash" id="dashboard"><div class="wrap">
  <div class="head"><h2>${e(t.dash.h)}</h2><p>${e(t.dash.p)}</p></div>
  <fieldset class="views"><legend>${e(t.dash.legend)}</legend>
    ${t.dash.shots.map(([k, l], i) => `<input type="radio" name="view" id="v-${k}"${i ? '' : ' checked'}><label for="v-${k}">${e(l)}</label>`).join('')}
    <div class="stage">
      ${t.dash.shots.map(([k, l, d]) => `<figure class="shot s-${k}">${img('desk-' + k, `${l}. ${d}`, 1920, 1200)}<figcaption>${e(d)}</figcaption></figure>`).join('\n      ')}
      <div class="phone">${img('phone-overview', t.dash.phone, 780, 1560)}</div>
    </div>
  </fieldset>
  <p class="note">${e(t.dash.note)}</p>
</div></section>

<section class="watch" id="watches"><div class="wrap">
  <div class="head"><h2>${e(t.watch.h)}</h2><p>${e(t.watch.p)}</p></div>
  <dl>${t.watch.groups.map(([a, b]) => `<div><dt>${e(a)}</dt><dd>${e(b)}</dd></div>`).join('')}</dl>
</div></section>

<section class="safe"><div class="wrap">
  <div><h2>${e(t.safe.h)}</h2>${t.safe.p.map((p) => `<p>${e(p)}</p>`).join('')}</div>
  <div class="guard">
    <div class="ring"><svg viewBox="0 0 240 240" aria-hidden="true">${ticks}</svg><p><strong>${e(t.safe.ring)}</strong>${e(t.safe.ringSub)}</p></div>
    <ul><li class="good">${e(t.safe.ok)}</li><li class="crit">${e(t.safe.bad)}</li></ul>
  </div>
  <dl>${t.safe.list.map(([a, b]) => `<div><dt>${e(a)}</dt><dd>${e(b)}</dd></div>`).join('')}</dl>
</div></section>

<section class="inst" id="install"><div class="wrap">
  <div class="head"><h2>${e(t.inst.h)}</h2>${c.releaseUrl ? `<p>${e(t.inst.p)}</p>` : `<p class="pre"><strong>${e(t.inst.preH)}</strong>${e(t.inst.pre)}</p>`}</div>
  <ol>
    <li><h3>${e(s[0][0])}</h3><div><p>${e(s[0][1])}</p>${cmd(t, c.releaseUrl ? `curl -fsSL ${c.releaseUrl}/download/install-hub.sh | sudo sh` : s[0][2])}</div></li>
    <li><h3>${e(s[1][0])}</h3><div><p>${e(s[1][1])}</p>${cmd(t, s[1][2])}</div></li>
    <li><h3>${e(s[2][0])}</h3><div><p>${e(s[2][1])}</p>
      <fieldset class="os"><legend>${e(t.inst.os)}</legend><input type="radio" name="os" id="os-nix" checked><label for="os-nix">${e(t.inst.nix)}</label><input type="radio" name="os" id="os-win"><label for="os-win">${e(t.inst.win)}</label>${cmd(t, t.inst.nixCmd, 'nix')}${cmd(t, t.inst.winCmd, 'win')}</fieldset></div></li>
  </ol>
  <p class="note">${e(t.inst.req)}</p>
  ${c.releaseUrl ? files(t, c) : ''}
</div></section>

<section class="cmp" id="compare"><div class="wrap">
  <div class="head"><h2>${e(t.cmp.h)}</h2><p>${e(t.cmp.p)}</p></div>
  <table><thead><tr><td></td>${t.cmp.cols.map((x) => `<th scope="col">${e(x)}</th>`).join('')}</tr></thead><tbody>
  ${t.cmp.rows.map(([h, ...cs]) => `<tr><th scope="row">${e(h)}</th>${cs.map((x, i) => `<td data-col="${e(t.cmp.cols[i])}">${e(x)}</td>`).join('')}</tr>`).join('\n  ')}
  </tbody></table>
</div></section>

<section class="faq" id="faq"><div class="wrap">
  <div><h2>${e(t.faq.h)}</h2>${c.contactEmail ? `<p class="ask">${e(t.faq.askH)}<br><a href="${mail(t, c)}">${e(t.faq.ask)}</a></p>` : ''}</div>
  <div>${faqItems(t, c).map(([q, a], i) => `<details${i ? '' : ' open'}><summary>${e(q)}</summary><p>${e(a)}</p></details>`).join('')}</div>
</div></section>

<section class="end" data-state="ok"><div class="wrap">
  <div><h2>${e(t.end.h)}</h2><p>${e(t.end.p)}</p><a class="btn" href="#install">${e(t.cta)}</a></div>
  ${scene(e(t.sceneTitle), '', 'lab2').replace('role="img" aria-labelledby="lab2-t lab2-d"', 'aria-hidden="true"').replace(/<title.*<\/desc>/, '')}
</div></section>`;
  const ld = [
    { '@context': 'https://schema.org', '@type': 'SoftwareApplication', name: c.name, description: t.desc, url: c.url + t.path, inLanguage: t.lang, applicationCategory: 'UtilitiesApplication', operatingSystem: 'Linux, macOS, Windows', softwareVersion: '2.0.0-alpha.0', license: 'https://opensource.org/license/mit', offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' }, ...(c.releaseUrl ? { downloadUrl: c.releaseUrl } : {}) },
    { '@context': 'https://schema.org', '@type': 'FAQPage', inLanguage: t.lang, mainEntity: faqItems(t, c).map(([q, a]) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })) },
  ];
  return shell(t, c, { title: t.title, desc: t.desc, path: t.path, body, ld, cls: 'home' });
}

export const privacy = (t, c) => shell(t, c, { title: t.priv.title, desc: t.priv.desc, path: t.priv.path, cls: 'plain', body: `<section class="text"><div class="wrap"><h1>${e(t.priv.h)}</h1>${t.priv.body.map(([h, p]) => `<h2>${e(h)}</h2><p>${e(p)}</p>`).join('')}</div></section>` });
export const notFound = (t, c) => shell(t, c, { title: t.nf.title, desc: t.nf.p, path: '/404.html', index: false, cls: 'plain', body: `<section class="text"><div class="wrap"><h1>${e(t.nf.h)}</h1><p>${e(t.nf.p)}</p><p><a class="btn" href="${t.path}">${e(t.nf.home)}</a></p></div></section>` });
export const og = (t, c) => `<!doctype html><html lang="${t.lang}"><meta charset="utf-8"><link rel="stylesheet" href="/style.css"><body class="og"><section class="hero" data-state="nas"><div><p class="brand">${mark}${e(c.name)}</p><h1>${e(t.h1)}</h1></div>${scene('', '', 'og')}</section></body></html>`;
