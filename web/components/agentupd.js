// "Agent versions" on the Access page: the build each agent runs, whether it is current, and an
// update button (POST /api/agents/update) with the same password step as host actions.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { day } from '../lib/fmt.js';
import { getJson, postJson } from '../lib/api.js';
import { isFinal, stateLevel, msgText, runError } from '../lib/actions.js';
import { updateRows, statusLevel, reasonText, jobOf, manualCmd, STATUSES } from '../lib/agentupd.js';
import { isOnline } from '../lib/store.js';
import { hostTag, hostColor, cmdCopy } from './ui.js';

const build = (b, at) => (b ? h`<span class="mono">${b}</span>${at > 0 ? h` <span class="muted">· ${day(at)}</span>` : ''}` : h`<span class="muted">${t('agu.nobuild')}</span>`);

function progress(j) {
  if (!j) return '';
  const lv = stateLevel(j.state);
  const say = j.state === 'done' ? t('agu.done') : isFinal(j.state) ? (j.msg ? msgText(j.msg) : t('agu.failed')) : t('agu.busy.' + (j.state === 'pending' ? 'pending' : 'running'));
  return h`<p class="agu-job" role="status"><span class="sev ${lv}">${t('cfg.state.' + j.state)}</span> ${say}</p>${isFinal(j.state) && j.state !== 'done' && j.output ? h`<details class="pl-more" data-key="agu-out-${j.id}"><summary>${t('agu.output')}</summary><pre class="agu-out">${j.output}</pre></details>` : ''}`;
}

/** v = {agents (GET /api/agents), jobs, ids: {host: job id}}; '' on a hub without build facts. */
export function agentVersions(state, v, base) {
  const rows = updateRows(v);
  if (!rows.length) return '';
  const old = rows.filter((a) => a.status === 'old').length;
  const unk = rows.filter((a) => a.status !== 'old' && a.status !== 'current').length;
  return h`<section class="card pad" data-key="agu"><h2 class="sec">${t('agu.title')} <span class="r">${old ? t('agu.sum.old', { n: old }) : unk ? t('agu.sum.unknown', { n: unk }) : t('agu.sum.ok')}</span></h2>
    <p class="muted sec-sub">${t('agu.sub')}${state.build ? h` ${t('agu.hub')} ${build(state.build, state.built)}` : ''}</p>
    <div class="agu">${rows.map((a) => {
    const j = jobOf(v.jobs, a.host, v.ids && v.ids[a.host]);
    const busy = !!j && !isFinal(j.state);
    const st = STATUSES.includes(a.status) ? a.status : 'unknown';
    const x = Object.hasOwn(state.hosts, a.host) ? state.hosts[a.host] : null;
    return h`<div class="agu-row" data-key="agu-${a.host}"><div class="agu-h">${hostTag(a.host, hostColor(state, a.host))}<span class="sev ${statusLevel(st)}">${t('agu.st.' + st)}</span></div>
      <div class="agu-b">${build(a.build, a.built)}${st === 'current' ? '' : a.canUpdate ? '' : h`<p class="muted cfg-small">${t('agu.cannot')} ${reasonText(a, !x || !isOnline(state, x))}</p>`}${progress(j)}
        ${st === 'current' ? '' : h`<details class="pl-more" data-key="agu-man-${a.host}"><summary>${t('agu.manual')}</summary><p class="muted cfg-small">${t('agu.manual.sub', { host: a.host })}</p>${cmdCopy(a.manual || manualCmd(base, x && x.state && x.state.platform))}</details>`}</div>
      ${st !== 'current' && a.canUpdate ? h`<button type="button" class="btn${st === 'old' ? ' pri' : ''} sm" data-agu="${a.host}" data-key="agub-${a.host}"${busy ? h` disabled aria-busy="true"` : ''} aria-label="${t('agu.go.aria', { host: a.host })}">${t(busy ? 'agu.going' : 'agu.go')}</button>` : ''}</div>`;
  })}</div></section>`;
}

/** Confirm dialog body. */
export function updateForm(d) {
  return h`<form class="cfg-dlg-f"><h2 id="agu-dlg-t">${t('agu.dlg.title', { host: d.host })}</h2>
    <p class="cfg-sum">${build(d.from, d.fromBuilt)} → ${build(d.to, d.toBuilt)}</p>
    <p class="note info">${t('agu.dlg.what')}</p>
    ${d.unlocked ? '' : h`<label class="field"><span>${t(d.pinHere ? 'cfg.dlg.secret_pin' : 'cfg.dlg.secret')}</span><input type="password" name="secret" autocomplete="current-password" required></label>`}
    <p class="msg err" data-msg role="alert"></p>
    <div class="row-btns"><button type="button" class="btn" data-agu-cancel>${t('cfg.cancel')}</button><button type="submit" class="btn pri">${t('agu.go')}</button></div></form>`;
}

/** Wires the buttons under `root`. o = {agents(): view, state(): store state, reload(): refresh /api/agents}. */
export function mountAgentUpdates(root, o) {
  const v = { jobs: [], ids: {}, unlocked: false };
  let alive = true, timer = 0, pinHere = false, host = '';
  const pendingFinal = new Set();
  const redraw = () => document.dispatchEvent(new Event('noc:invalidate'));
  const dlg = document.createElement('dialog');
  dlg.className = 'cfg-dlg';
  dlg.setAttribute('aria-labelledby', 'agu-dlg-t');
  document.body.appendChild(dlg);
  getJson('/api/auth/state').then((r) => { pinHere = !!(r.data && r.data.pin_enabled && r.data.pin_allowed_here); });

  async function poll() {
    clearTimeout(timer);
    const r = await getJson('/api/actions');
    if (!alive) return;
    if (r.data) { v.jobs = r.data.jobs || []; v.unlocked = !!r.data.unlocked; }
    let busy = false;
    for (const id of Object.values(v.ids)) {
      const j = v.jobs.find((x) => x.id === id);
      if (j && isFinal(j.state)) { if (pendingFinal.delete(id)) { o.reload(); setTimeout(() => alive && o.reload(), 8000); } } else if (pendingFinal.has(id)) busy = true;
    }
    redraw();
    timer = setTimeout(poll, busy ? 1500 : 15000);
  }
  const row = (h2) => updateRows(o.agents()).find((a) => a.host === h2) || {};
  async function open(name) {
    host = name;
    const r = await getJson('/api/actions');
    if (!alive) return;
    if (r.data) v.unlocked = !!r.data.unlocked;
    const a = row(name), s = o.state();
    dlg.innerHTML = String(updateForm({ host: name, from: a.build, fromBuilt: a.built, to: a.updateTo || s.build, toBuilt: !a.updateTo || a.updateTo === s.build ? s.built : 0, unlocked: v.unlocked, pinHere }));
    if (!dlg.open) dlg.showModal();
    (dlg.querySelector('input[name=secret]') || dlg.querySelector('[type=submit]')).focus();
  }
  async function submit(f) {
    const say = (x) => { dlg.querySelector('[data-msg]').textContent = x; };
    const sec = f.elements.secret;
    const body = { host };
    if (sec) { if (pinHere && /^[0-9]{6}$/.test(sec.value)) body.pin = sec.value; else body.password = sec.value; }
    const go = f.querySelector('[type=submit]');
    go.disabled = true; say('');
    const r = await postJson('/api/agents/update', body);
    go.disabled = false;
    if (r.data) {
      const id = r.data.job && r.data.job.id ? r.data.job.id : r.data.job;
      v.ids[host] = id; pendingFinal.add(id);
      dlg.close();
      poll();
      return;
    }
    const e = runError(r.status, r.body);
    say(r.err === 'old' ? t('agu.err.old') : e.msg ? msgText(e.msg) : r.code && r.msg ? reasonText({ updateReason: { code: r.code, msg: r.msg, params: r.body.error.params } }) : t(e.key, e.params || {}));
    if (sec) { sec.value = ''; sec.focus(); }
  }
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('button[data-agu]');
    if (b && root.contains(b) && !b.disabled) open(b.getAttribute('data-agu'));
  };
  root.addEventListener('click', onClick);
  dlg.addEventListener('click', (e) => { if (e.target.closest('[data-agu-cancel]')) dlg.close(); });
  dlg.addEventListener('submit', (e) => { e.preventDefault(); submit(e.target); });
  poll();
  return { view: v, destroy() { alive = false; clearTimeout(timer); root.removeEventListener('click', onClick); if (dlg.open) dlg.close(); dlg.remove(); } };
}
