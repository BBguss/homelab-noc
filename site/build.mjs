// node build.mjs -> dist/ (plain static files, no dependencies)
import fs from 'node:fs'; import path from 'node:path';
import en from './src/copy.mjs';
import { landing, privacy, notFound, og } from './src/page.mjs';
process.chdir(import.meta.dirname);
const c = JSON.parse(fs.readFileSync('site.config.json', 'utf8')); c.url = c.url.replace(/\/$/, '');
if (c.published && /example/.test(c.url)) throw new Error('set the real "url" in site.config.json before "published": true');
for (const t of [en]) {
  if (t.title.length > 60) throw new Error(`${t.lang}: title is ${t.title.length} chars (max 60)`);
  for (const d of [t.desc, t.priv.desc]) if (d.length < 110 || d.length > 160) throw new Error(`${t.lang}: description is ${d.length} chars`);
}
const out = (f, s) => { const p = path.join('dist', f); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, s); };
fs.rmSync('dist', { recursive: true, force: true }); fs.cpSync('public', 'dist', { recursive: true });
for (const f of ['style.css', 'main.js']) fs.copyFileSync('src/' + f, 'dist/' + f);
fs.copyFileSync('../LICENSE', 'dist/license.txt');
out('index.html', landing(en, c));
out('privacy/index.html', privacy(en, c));
out('404.html', notFound(en, c));
if (process.argv.includes('--og')) { out('og-en.html', og(en, c)); }
const pages = [en.path, en.priv.path];
out('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${pages.map((p) => `<url><loc>${c.url}${p}</loc></url>`).join('\n')}\n</urlset>\n`);
out('robots.txt', c.published ? `User-agent: *\nAllow: /\n\nSitemap: ${c.url}/sitemap.xml\n` : 'User-agent: *\nDisallow: /\n');
out('llms.txt', `# ${c.name}\n\n> ${en.desc}\n\n${en.sub}\n\n## Pages\n\n- [Home](${c.url}${en.path})\n- [Privacy](${c.url}${en.priv.path})\n\n## Questions\n\n${en.faq.items.map(([q, a]) => `### ${q}\n\n${a}`).join('\n\n')}\n`);
out('_headers', `/*\n  Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n/fonts/*\n  Cache-Control: public, max-age=31536000, immutable\n`);
console.log('dist/ ready' + (c.published ? '' : ' (preview: noindex, robots.txt blocks crawlers)'));
