// "Configure" section (Network page and host page): firewall rules + default policy, internet
// sharing, port forwards and the recent changes of one host, driven by GET /api/actions.
// Every change goes through a confirm dialog that shows exactly what will run on the host.
// Markup builders are pure (testable); mountConfigure() wires fetch, polling and the dialog.
import { h } from '../lib/dom.js';
import { t, ago } from '../lib/i18n.js';
import { hhmm, dash } from '../lib/fmt.js';
import { cmdCopy, table } from './ui.js';
import {
  PRESETS, VERDICTS, POLICIES, PROTOS, GROUPS, actionSummary, msgText, stateLevel, isFinal, stepLines,
  currentRules, enabledGroups, enableCmd, disableCmd, hostMode, whatText, ruleAction, shareAction,
  forwardAction, runError, presetById,
} from '../lib/actions.js';

// Module view state: one Configure section is mounted at a time.
let view = null; // {hosts, jobs, unlocked} | {err}
export const getView = () => view;
export const setView = (v) => { view = v; };

export const hostView = (v, name) => ((v && v.hosts) || []).find((x) => x.name === name) || null;
export const hostJobs = (v, name) => ((v && v.jobs) || []).filter((j) => j.host === name)
  .sort((a, b) => b.createdMs - a.createdMs);

const opt = (v, label, sel) => h`<option value="${v}"${sel ? h` selected` : ''}>${label}</option>`;
const ifaceLabel = (i) => i.name + (i.v4 && i.v4.length ? ' · ' + i.v4[0] : '') + (i.up ? '' : ' · ' + t('cfg.down'));
const field = (label, ctl) => h`<label class="field"><span>${label}</span>${ctl}</label>`;
const dis = (off) => (off ? h` disabled` : '');

function groupOff(ctx, g) {
  return h`<p class="muted cfg-small">${t('cfg.group_off', { group: t('cfg.group.' + g) })}</p>${cmdCopy(enableCmd(ctx, GROUPS))}`;
}

function firewallCard(hv, name, off) {
  const c = hv.ctx;
  const head = (st) => h`<h3 class="cfg-h">${t('cfg.fw')} ${c.backend !== 'none' ? h`<span class="chip">${c.backend === 'nft' ? 'nftables' : 'ufw'}</span>` : ''}${st}</h3>`;
  if (!c.groups.includes('firewall')) return h`<div class="card pad addhost cfg-card" data-key="cfg-fw">${head('')}${groupOff(c, 'firewall')}</div>`;
  if (c.backend === 'none') return h`<div class="card pad addhost cfg-card" data-key="cfg-fw">${head('')}<p class="note warn">${t('act.msg.no_firewall')}</p></div>`;
  const on = !!c.fwActive;
  const pol = c.defaultIn || '';
  const rules = currentRules(c);
  const rows = rules.map((r, i) => ({
    act: h`<b>${t('act.verdict.' + r.verdict)}</b>`,
    what: h`<span class="mono">${whatText(r.proto, r.ports)}</span>`,
    from: r.from ? h`<span class="mono">${r.from}</span>` : t('act.anywhere'),
    note: r.comment || '',
    x: h`<button type="button" class="btn sm" data-cfg="rule_del" data-i="${String(i)}" data-key="rd-${String(i)}"${dis(off)} aria-label="${t('cfg.remove') + ': ' + whatText(r.proto, r.ports)}">${t('cfg.remove')}</button>`,
  }));
  const other = c.ufwOther || [];
  return h`<div class="card pad addhost cfg-card" data-key="cfg-fw">
    ${head(h` <span class="sev ${on ? 'good' : 'muted'}">${t(on ? 'cfg.fw.on' : 'cfg.fw.off')}</span>`)}
    <p class="muted cfg-small">${t(on ? 'cfg.fw.sub_on' : 'cfg.fw.sub_off')}</p>
    <div class="cfg-row"><span class="cfg-lbl">${t('cfg.fw.default')}</span>
      <span class="seg" role="group" aria-label="${t('cfg.fw.default')}">${POLICIES.map((p) => h`<button type="button" data-cfg="policy" data-v="${p}" data-key="pol-${p}" class="${p === pol ? 'on' : ''}" aria-pressed="${p === pol ? 'true' : 'false'}"${dis(off)}>${t('act.policy.' + p)}</button>`)}</span>
      <button type="button" class="btn sm" data-cfg="${on ? 'fw_disable' : 'fw_enable'}" data-key="fw-toggle"${dis(off)}>${t(on ? 'cfg.fw.turn_off' : 'cfg.fw.turn_on')}</button></div>
    ${rows.length ? table([
      { key: 'act', label: t('cfg.col.action') }, { key: 'what', label: t('cfg.col.port') }, { key: 'from', label: t('cfg.col.from') },
      { key: 'note', label: t('cfg.col.comment') }, { key: 'x', label: '' },
    ], rows) : h`<p class="muted cfg-small">${t('cfg.fw.no_rules')}</p>`}
    ${other.length ? h`<details class="cfg-other" data-key="fw-other-${name}"><summary>${t('cfg.fw.other', { n: other.length })}</summary><pre>${other.join('\n')}</pre></details>` : ''}
    <h4 class="cfg-sub">${t('cfg.fw.add')}</h4>
    <div data-keep="cfg-rule-${name}"><form data-cfg-form="rule" class="cfg-form" autocomplete="off">
      ${field(t('cfg.f.service'), h`<select name="preset">${PRESETS.map((p) => opt(p.id, p.id === 'custom' ? t('cfg.f.custom') : p.label + ' (' + p.ports + (p.proto === 'any' ? '' : '/' + p.proto) + ')', p.id === 'ssh'))}</select>`)}
      ${field(t('cfg.col.action'), h`<select name="verdict">${VERDICTS.map((v) => opt(v, t('act.verdict.' + v), v === 'allow'))}</select>`)}
      ${field(t('cfg.col.port'), h`<input type="text" name="ports" value="22" placeholder="${t('cfg.f.ports_ph')}" class="mono">`)}
      ${field(t('cfg.f.proto'), h`<select name="proto">${PROTOS.map((p) => opt(p, t('act.proto.' + p), p === 'tcp'))}</select>`)}
      ${field(t('cfg.col.from'), h`<input type="text" name="from" placeholder="${t('cfg.f.from_ph')}" class="mono">`)}
      ${field(t('cfg.col.comment'), h`<input type="text" name="comment" maxlength="40">`)}
      <div class="row-btns"><button type="submit" class="btn pri"${dis(off)}>${t('cfg.review')}</button><p class="msg" data-msg role="status"></p></div>
    </form></div>
  </div>`;
}

function shareCard(hv, name, off) {
  const c = hv.ctx;
  const m = c.managed || {};
  const s = m.share;
  const head = h`<h3 class="cfg-h">${t('cfg.share')} ${c.groups.includes('sharing') ? h`<span class="sev ${s ? 'good' : 'muted'}">${t(s ? 'cfg.share.on' : 'cfg.share.off')}</span>` : ''}</h3>`;
  if (!c.groups.includes('sharing')) return h`<div class="card pad addhost cfg-card" data-key="cfg-share">${head}${groupOff(c, 'sharing')}</div>`;
  const ifs = c.ifaces || [];
  const lanDefault = (ifs.find((i) => i.name !== c.uplink) || {}).name;
  return h`<div class="card pad addhost cfg-card" data-key="cfg-share">${head}
    <p class="muted cfg-small">${t('cfg.share.sub')}</p>
    ${s ? h`<p class="cfg-state">${t('cfg.share.state', { uplink: s.uplink, lan: s.lan, addr: m.lanAddr || m.lan_addr || dash })} · ${t(s.dhcp ? 'cfg.share.dhcp_on' : 'cfg.share.dhcp_off')}</p>
      <div class="row-btns"><button type="button" class="btn" data-cfg="share_off" data-key="share-off"${dis(off)}>${t('cfg.share.stop')}</button></div>`
    : h`<div data-keep="cfg-share-${name}"><form data-cfg-form="share" class="cfg-form" autocomplete="off">
      ${field(t('cfg.f.uplink'), h`<select name="uplink">${ifs.map((i) => opt(i.name, ifaceLabel(i), i.name === c.uplink))}</select>`)}
      ${field(t('cfg.f.lan'), h`<select name="lan">${ifs.map((i) => opt(i.name, ifaceLabel(i), i.name === lanDefault))}</select>`)}
      ${field(t('cfg.f.lan_addr'), h`<input type="text" name="addr" placeholder="192.168.50.1/24" class="mono">`)}
      <label class="nf-check cfg-check"><input type="checkbox" name="dhcp"${c.dnsmasq ? h` checked` : h` disabled`}> ${t('cfg.f.dhcp')}</label>
      ${c.dnsmasq ? '' : h`<p class="muted cfg-small cfg-wide">${t('act.msg.dhcp_skipped')}</p>`}
      <div class="row-btns"><button type="submit" class="btn pri"${dis(off)}>${t('cfg.review')}</button><p class="msg" data-msg role="status"></p></div>
    </form></div>`}
  </div>`;
}

function forwardCard(hv, name, off) {
  const c = hv.ctx;
  const head = h`<h3 class="cfg-h">${t('cfg.fwd')}</h3>`;
  if (!c.groups.includes('sharing')) return h`<div class="card pad addhost cfg-card" data-key="cfg-fwd">${head}${groupOff(c, 'sharing')}</div>`;
  const fw = (c.managed && c.managed.forwards) || [];
  const rows = fw.map((f, i) => ({
    what: h`<span class="mono">${whatText(f.proto, String(f.port))}</span>`,
    on: h`<span class="mono">${f.iface}</span>`,
    to: h`<span class="mono">${f.to}:${String(f.to_port || f.port)}</span>${f.comment ? h`<br><span class="muted cfg-small">${f.comment}</span>` : ''}`,
    x: h`<button type="button" class="btn sm" data-cfg="fwd_del" data-i="${String(i)}" data-key="fd-${String(i)}"${dis(off)}>${t('cfg.remove')}</button>`,
  }));
  return h`<div class="card pad addhost cfg-card" data-key="cfg-fwd">${head}
    <p class="muted cfg-small">${t('cfg.fwd.sub')}</p>
    ${rows.length ? table([
      { key: 'what', label: t('cfg.col.port') }, { key: 'on', label: t('cfg.col.on') }, { key: 'to', label: t('cfg.col.to') },
      { key: 'x', label: '' },
    ], rows) : h`<p class="muted cfg-small">${t('cfg.fwd.none')}</p>`}
    <div data-keep="cfg-fwd-${name}"><form data-cfg-form="forward" class="cfg-form" autocomplete="off">
      ${field(t('cfg.f.proto'), h`<select name="proto">${PROTOS.map((p) => opt(p, t('act.proto.' + p), p === 'tcp'))}</select>`)}
      ${field(t('cfg.f.port_in'), h`<input type="text" name="port" inputmode="numeric" placeholder="8080" class="mono">`)}
      ${field(t('cfg.col.on'), h`<select name="iface">${(c.ifaces || []).map((i) => opt(i.name, ifaceLabel(i), i.name === c.uplink))}</select>`)}
      ${field(t('cfg.f.to'), h`<input type="text" name="to" placeholder="192.168.50.20" class="mono">`)}
      ${field(t('cfg.f.to_port'), h`<input type="text" name="toPort" inputmode="numeric" placeholder="${t('cfg.f.same')}" class="mono">`)}
      ${field(t('cfg.col.comment'), h`<input type="text" name="comment" maxlength="40">`)}
      <div class="row-btns"><button type="submit" class="btn pri"${dis(off)}>${t('cfg.review')}</button><p class="msg" data-msg role="status"></p></div>
    </form></div>
  </div>`;
}

export function jobsList(state, v, name) {
  const jobs = hostJobs(v, name).slice(0, 8);
  if (!jobs.length) return '';
  return h`<div class="cfg-jobs"><h3 class="cfg-h">${t('cfg.jobs')}</h3>
    ${jobs.map((j) => h`<details class="cfg-job" data-key="job-${j.id}"><summary>
      <span class="sev ${stateLevel(j.state)}">${t('cfg.state.' + j.state)}</span>
      <span class="cfg-jt">${actionSummary(j.action)}</span>
      <span class="muted num cfg-jm">${hhmm(j.createdMs)} · ${j.by}</span></summary>
      <div class="cfg-jb">${j.msg ? h`<p class="note ${stateLevel(j.state) === 'crit' ? 'crit' : 'warn'}">${msgText(j.msg)}</p>` : ''}
      ${j.output ? h`<pre>${j.output}</pre>` : h`<p class="muted cfg-small">${t(isFinal(j.state) ? 'cfg.job.no_output' : 'cfg.job.waiting')}</p>`}
      ${j.state === 'done' && j.plan && j.plan.undo ? h`<div class="row-btns"><button type="button" class="btn" data-cfg="undo" data-job="${j.id}">${t('cfg.undo')}</button></div>` : ''}</div>
    </details>`)}</div>`;
}

// The whole section for host `name`. opts.picker: host names to choose from (Network page).
export function configureSection(state, v, name, opts = {}) {
  const picker = opts.picker && opts.picker.length > 1
    ? h`<label class="cfg-pick"><span class="vh">${t('cfg.pick')}</span><select data-cfg-host aria-label="${t('cfg.pick')}">${opts.picker.map((n) => opt(n, n, n === name))}</select></label>`
    : '';
  const head = h`<h2 class="sec">${t('cfg.title')} <span class="r">${picker}</span></h2>`;
  const wrap = (body) => h`<section class="card pad cfg" data-key="cfg">${head}${body}</section>`;
  if (!name) return wrap(h`<div class="empty">${t('cfg.no_host')}</div>`);
  if (!v) return wrap(h`<div class="empty">${t('cfg.loading')}</div>`);
  if (v.err) return wrap(h`<div class="empty">${t('cfg.load_err')}</div>`);
  const hv = hostView(v, name);
  const mode = hostMode(hv);
  if (mode === 'none') return wrap(h`<p class="muted">${t('cfg.none', { host: name })}</p>`);
  if (mode === 'unsupported') return wrap(h`<p class="muted">${t('act.msg.unsupported', { os: hv.ctx.os })}</p>`);
  if (mode === 'off') {
    return wrap(h`<p>${t('cfg.off', { host: name })}</p>
      <p class="muted cfg-small">${t('cfg.off.how')}</p>${cmdCopy(enableCmd(hv.ctx))}
      <p class="muted cfg-small">${t('cfg.off.groups')}</p>
      <p class="muted cfg-small">${t('cfg.off.undo')} <code class="mono">${disableCmd(hv.ctx)}</code></p>
      ${jobsList(state, v, name)}`);
  }
  const off = mode === 'stale';
  return wrap(h`${off ? h`<p class="note warn">${t('cfg.stale', { ago: ago(hv.seenMs, state.now) })}</p>` : ''}
    <p class="muted cfg-small">${t('cfg.groups', { groups: enabledGroups(hv.ctx).map((g) => t('cfg.group.' + g)).join(', ') })} · ${t('cfg.ssh', { ports: (hv.ctx.sshPorts || [22]).join(', ') })}</p>
    <div class="cfg-grid">${firewallCard(hv, name, off)}<div class="cfg-col">${shareCard(hv, name, off)}${forwardCard(hv, name, off)}</div></div>
    ${jobsList(state, v, name)}`);
}

// Confirm dialog body. d = {host, action, plan?, err?: {msg}|{key}, unlocked, pinHere}
export function dialogBody(d) {
  const sum = actionSummary(d.action);
  const close = h`<button type="submit" class="btn" value="cancel">${t(d.plan ? 'cfg.cancel' : 'cfg.close')}</button>`;
  if (!d.plan) {
    const text = d.err && d.err.msg ? msgText(d.err.msg) : t((d.err && d.err.key) || 'act.err.failed', (d.err && d.err.params) || {});
    return h`<form method="dialog" class="cfg-dlg-f"><h2>${t('cfg.dlg.refused', { host: d.host })}</h2><p class="cfg-sum">${sum}</p>
      <p class="note warn" role="alert">${text}</p><div class="row-btns">${close}</div></form>`;
  }
  const p = d.plan;
  const steps = stepLines(p.steps);
  return h`<form method="dialog" class="cfg-dlg-f"><h2>${t('cfg.dlg.title', { host: d.host })}</h2><p class="cfg-sum">${sum}</p>
    ${(p.notes || []).map((n) => h`<p class="note info">${msgText(n)}</p>`)}
    ${(p.rules || []).length ? h`<h3 class="cfg-sub">${t('cfg.dlg.rules')}</h3><pre>${p.rules.join('\n')}</pre>` : ''}
    <h3 class="cfg-sub">${t('cfg.dlg.steps')}</h3>
    <ol class="cfg-steps">${steps.map((s) => h`<li><code>${s.line}</code>${s.body ? h`<details><summary>${t('cfg.dlg.content')}</summary><pre>${s.body}</pre></details>` : ''}</li>`)}</ol>
    <p class="muted cfg-small">${t('cfg.dlg.safety')}</p>
    ${d.unlocked ? '' : field(t(d.pinHere ? 'cfg.dlg.secret_pin' : 'cfg.dlg.secret'), h`<input type="password" name="secret" autocomplete="current-password" required>`)}
    <p class="msg err" data-msg role="alert"></p>
    <div class="row-btns">${close}<button type="button" class="btn pri" data-cfg-apply>${t('cfg.apply')}</button></div></form>`;
}

const post = (url, body) => fetch(url, {
  method: 'POST', cache: 'no-store',
  headers: { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' },
  body: JSON.stringify(body),
});
const invalidate = () => document.dispatchEvent(new Event('noc:invalidate'));
const readJson = async (r) => { try { return await r.json(); } catch { return null; } };

// opts.host(): the host shown now; opts.onPick(name): the Network page's host picker changed.
export function mountConfigure(root, opts) {
  let alive = true;
  let timer = 0;
  let pinHere = false;
  let cur = null; // dialog: {host, action, plan, unlocked}
  const dlg = document.createElement('dialog');
  dlg.className = 'cfg-dlg';
  document.body.appendChild(dlg);

  const schedule = () => {
    clearTimeout(timer);
    if (!alive) return;
    const busy = ((view && view.jobs) || []).some((j) => !isFinal(j.state));
    timer = setTimeout(load, busy ? 1500 : 10000);
  };
  async function load() {
    try {
      const r = await fetch('/api/actions', { cache: 'no-store' });
      if (r.status === 401) { location.href = '/login'; return; }
      view = r.ok ? await r.json() : { err: r.status };
    } catch { view = view && !view.err ? view : { err: 'net' }; }
    if (!alive) return;
    invalidate();
    schedule();
  }
  fetch('/api/auth/state', { cache: 'no-store' }).then((r) => (r.ok ? r.json() : {}))
    .then((s) => { pinHere = !!(s.pin_enabled && s.pin_allowed_here); }).catch(() => {});

  function show(d) {
    cur = d;
    dlg.innerHTML = String(dialogBody({ ...d, pinHere }));
    if (!dlg.open) dlg.showModal();
    const first = dlg.querySelector('input[name=secret]') || dlg.querySelector('[data-cfg-apply]') || dlg.querySelector('button');
    if (first) first.focus();
  }
  async function preview(host, action) {
    try {
      const r = await post('/api/actions/preview', { host, action });
      const data = await readJson(r);
      if (r.status === 401) { location.href = '/login'; return; }
      if (r.ok) show({ host, action, plan: data, unlocked: !!(view && view.unlocked) });
      else show({ host, action, err: runError(r.status, data) });
    } catch {
      show({ host, action, err: { key: 'act.err.failed', params: { status: 'net' } } });
    }
  }
  async function apply(btn) {
    if (!cur || !cur.plan) return;
    const say = (text) => { const m = dlg.querySelector('[data-msg]'); if (m) m.textContent = text; };
    const body = { host: cur.host, action: cur.action, fingerprint: cur.plan.fingerprint };
    const sec = dlg.querySelector('input[name=secret]');
    if (sec) {
      const v = sec.value;
      if (!v) { sec.reportValidity(); sec.focus(); return; }
      if (pinHere && /^[0-9]{6}$/.test(v)) body.pin = v; else body.password = v;
    }
    btn.disabled = true;
    say('');
    try {
      const r = await post('/api/actions/run', body);
      const data = await readJson(r);
      if (r.ok) { dlg.close(); cur = null; await load(); return; }
      const e = runError(r.status, data);
      if (e.then === 'login') { location.href = '/login'; return; }
      if (e.then === 'repreview') { await preview(body.host, body.action); say(msgText(e.msg)); return; }
      say(e.msg ? msgText(e.msg) : t(e.key, e.params || {}));
      if (sec) { sec.value = ''; sec.focus(); }
    } catch {
      say(t('act.err.failed', { status: 'net' }));
    } finally {
      btn.disabled = false;
    }
  }

  const ctxOf = (host) => { const hv = hostView(view, host); return hv ? hv.ctx : null; };
  const onClick = (e) => {
    const b = e.target.closest && e.target.closest('button[data-cfg]');
    if (!b || !root.contains(b) || b.disabled) return;
    const host = opts.host();
    const c = ctxOf(host);
    const kind = b.getAttribute('data-cfg');
    const i = Number(b.getAttribute('data-i'));
    if (kind === 'policy') preview(host, { kind: 'fw_default', policy: b.getAttribute('data-v') });
    else if (kind === 'fw_enable' || kind === 'fw_disable' || kind === 'share_off') preview(host, { kind });
    else if (kind === 'rule_del' && c && currentRules(c)[i]) preview(host, { kind: 'fw_delete', rule: currentRules(c)[i] });
    else if (kind === 'fwd_del' && c && c.managed.forwards[i]) preview(host, { kind: 'forward_delete', fwd: c.managed.forwards[i] });
    else if (kind === 'undo') {
      const j = ((view && view.jobs) || []).find((x) => x.id === b.getAttribute('data-job'));
      if (j && j.plan && j.plan.undo) preview(j.host, j.plan.undo);
    }
  };
  const onChange = (e) => {
    const el = e.target;
    if (el.matches && el.matches('select[data-cfg-host]')) { opts.onPick && opts.onPick(el.value); return; }
    if (el.matches && el.matches('select[name=preset]')) {
      const p = presetById(el.value);
      const f = el.form;
      if (p && p.id !== 'custom') { f.elements.ports.value = p.ports; f.elements.proto.value = p.proto; }
      if (p && p.id === 'custom') { f.elements.ports.value = ''; f.elements.ports.focus(); }
    }
  };
  const onSubmit = (e) => {
    const f = e.target.closest && e.target.closest('form[data-cfg-form]');
    if (!f || !root.contains(f)) return;
    e.preventDefault();
    const v = (n) => (f.elements[n] ? f.elements[n].value : '');
    const host = opts.host();
    const kind = f.getAttribute('data-cfg-form');
    const r = kind === 'rule' ? ruleAction({ verdict: v('verdict'), proto: v('proto'), ports: v('ports'), from: v('from'), comment: v('comment') })
      : kind === 'share' ? shareAction({ uplink: v('uplink'), lan: v('lan'), addr: v('addr'), dhcp: f.elements.dhcp && f.elements.dhcp.checked }, ctxOf(host))
        : forwardAction({ proto: v('proto'), port: v('port'), iface: v('iface'), to: v('to'), toPort: v('toPort'), comment: v('comment') });
    const m = f.querySelector('[data-msg]');
    if (m) { m.className = 'msg' + (r.err ? ' err' : ''); m.textContent = r.err ? t(r.err) : ''; }
    if (r.action) preview(host, r.action);
  };
  const onDlgClick = (e) => {
    const b = e.target.closest && e.target.closest('[data-cfg-apply]');
    if (b) apply(b);
  };
  const onDlgKey = (e) => {
    if (e.key === 'Enter' && e.target.matches && e.target.matches('input[name=secret]')) {
      e.preventDefault();
      const b = dlg.querySelector('[data-cfg-apply]');
      if (b && !b.disabled) apply(b);
    }
  };
  root.addEventListener('click', onClick);
  root.addEventListener('change', onChange);
  root.addEventListener('submit', onSubmit);
  dlg.addEventListener('click', onDlgClick);
  dlg.addEventListener('keydown', onDlgKey);
  dlg.addEventListener('close', () => { cur = null; });
  load();
  return {
    destroy() {
      alive = false;
      clearTimeout(timer);
      root.removeEventListener('click', onClick);
      root.removeEventListener('change', onChange);
      root.removeEventListener('submit', onSubmit);
      if (dlg.open) dlg.close();
      dlg.remove();
      view = null;
    },
  };
}
