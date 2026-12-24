// Progressive enhancement only: without JavaScript the page shows the 02:14 outage and every command.
const $ = (s, r = document) => r.querySelector(s);
const hero = $('[data-hero]');
if (hero) {
  const range = $('[data-time]', hero), play = $('[data-play]', hero), beats = $('[data-beats]', hero);
  const STATES = [[26, 'ctr'], [17, 'back'], [9, 'nas'], [0, 'ok']];
  let timer = 0;
  const show = () => {
    const v = +range.value, s = STATES.find(([m]) => v >= m)[1];
    hero.dataset.state = s;
    let msg = '';
    for (const b of beats.children) { const on = b.dataset.beat === s; b.classList.toggle('on', on); if (on) msg = $('h2', b).textContent.trim(); }
    range.setAttribute('aria-valuetext', `02:${String(v + 5).padStart(2, '0')}. ${msg}`);
  };
  const stop = () => { clearInterval(timer); timer = 0; play.textContent = play.dataset.playLabel; };
  const run = (to, ms) => { stop(); play.textContent = play.dataset.pauseLabel; timer = setInterval(() => { if (+range.value >= to) return stop(); range.value = +range.value + 1; show(); }, ms); };
  range.disabled = false; play.hidden = false;
  range.addEventListener('input', () => { stop(); show(); });
  play.addEventListener('click', () => { if (timer) return stop(); if (+range.value >= 35) { range.value = 0; show(); } run(35, 600); });
  // One opening sequence: a calm night, then the NAS drops and the page rests on the explanation.
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches && scrollY < 200) { range.value = 3; setTimeout(() => run(11, 330), 700); }
  show();
}
for (const b of document.querySelectorAll('[data-copy]')) {
  const label = b.textContent; b.hidden = false;
  b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('code', b.parentElement).textContent); b.textContent = b.dataset.done; } catch { b.textContent = b.dataset.fail; }
    setTimeout(() => { b.textContent = label; }, 2000);
  });
}
const menu = $('.menu');
if (menu) {
  menu.addEventListener('click', (ev) => { if (ev.target.closest('a')) menu.open = false; });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && menu.open) { menu.open = false; $('summary', menu).focus(); } });
}
