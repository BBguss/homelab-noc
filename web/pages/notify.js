// Notifications: channels (Telegram, Discord, ntfy, e-mail, webhook) with a Test button, global
// settings (warn delay, quiet hours, daily summary, language) and the recent-sends log.
// Secrets never come back from the hub: `set[field]` says whether one is stored, and a blank
// secret input on save keeps it. Forms live in data-keep nodes so live re-renders do not
// clobber what is being typed; their values are mirrored into drafts on input.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';
import { dash, hhmm, day } from '../lib/fmt.js';
import { table, empty } from '../components/ui.js';

export const title = () => t('page.notify');

export const TYPES = ['telegram', 'discord', 'ntfy', 'smtp', 'webhook'];
export const MIN_SEVS = ['notice', 'warn', 'crit'];

// Type-specific fields. kind: text | password (secret) | number | select | list (comma-separated).
export const FIELDS = {
  telegram: [
    { key: 'bot_token', kind: 'password', req: true, ph: '123456:ABC…' },
    { key: 'chat_id', kind: 'text', req: true, ph: '-1001234567890' },
  ],
  discord: [{ key: 'webhook_url', kind: 'password', req: true, ph: 'https://discord.com/api/webhooks/…' }],
  ntfy: [
    { key: 'server', kind: 'text', ph: 'https://ntfy.sh' },
    { key: 'topic', kind: 'text', req: true, ph: 'noc-alerts' },
    { key: 'token', kind: 'password' },
  ],
  smtp: [
    { key: 'host', kind: 'text', req: true, ph: 'smtp.example.com' },
    { key: 'port', kind: 'number', ph: '587' },
    { key: 'security', kind: 'select', options: ['starttls', 'tls', 'none'] },
    { key: 'username', kind: 'text' },
    { key: 'password', kind: 'password' },
    { key: 'from', kind: 'text', req: true, ph: 'NOC <noc@example.com>' },
    { key: 'to', kind: 'list', req: true, ph: 'ops@example.com, me@example.com' },
  ],
  webhook: [
    { key: 'url', kind: 'password', req: true, ph: 'https://example.com/hook' },
    { key: 'bearer', kind: 'password' },
  ],
};

// One line describing where a channel sends (no secrets are known here anyway).
export function target(c) {
  switch (c.type) {
    case 'telegram': return t('notify.target.chat', { id: c.chat_id || dash });
    case 'ntfy': return (c.topic || dash) + ' @ ' + String(c.server || 'https://ntfy.sh').replace(/^https?:\/\//, '');
    case 'smtp': return (c.to || []).join(', ') + ' via ' + (c.host || dash);
    default: return '';
  }
}

// Draft (form values, strings) → channel object for PUT. prev: the channel being edited.
export function channelFromDraft(type, d, prev) {
  const ch = {
    id: prev ? prev.id : '',
    type,
    name: String(d.name || '').trim(),
    enabled: d.enabled !== false,
    min_sev: MIN_SEVS.includes(d.min_sev) ? d.min_sev : 'warn',
  };
  for (const f of FIELDS[type] || []) {
    const v = d[f.key];
    if (f.kind === 'number') ch[f.key] = Number.parseInt(v, 10) || 0;
    else if (f.kind === 'list') ch[f.key] = String(v || '').split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean);
    else if (f.kind === 'select') ch[f.key] = f.options.includes(v) ? v : f.options[0];
    else ch[f.key] = String(v ?? '').trim();
  }
  return ch;
}

// Draft for editing an existing channel (or a new one of `type`).
export function draftFrom(type, c) {
  const d = { name: c ? c.name : '', enabled: c ? c.enabled !== false : true, min_sev: c ? c.min_sev : 'warn' };
  for (const f of FIELDS[type] || []) {
    const v = c ? c[f.key] : undefined;
    if (f.kind === 'password') d[f.key] = '';
    else if (f.kind === 'list') d[f.key] = (v || []).join(', ');
    else if (f.kind === 'select') d[f.key] = v || f.options[0];
    else d[f.key] = v === undefined || v === null || v === 0 ? '' : String(v);
  }
  return d;
}

// The settings view from GET → PUT body (secret flags dropped; blank secrets keep stored ones).
export function toPut(v, channels) {
  const strip = (c) => { const o = { ...c }; delete o.set; return o; };
  return {
    channels: (channels || v.channels || []).map(strip),
    warn_delay_min: v.warn_delay_min,
    quiet: { ...v.quiet },
    summary: { ...v.summary },
    lang: v.lang,
  };
}

// ---- view state (outside the store) ----
let view = null;       // GET /api/notify | {err}
let log = [];          // GET /api/notify/log
let form = null;       // {type, editId, draft, err, rev}
let gdraft = null;     // global settings draft
let grev = 0;          // bumps when the global form must be rebuilt from `view`
let gmsg = null;       // {ok|err}
let tests = {};        // id → {busy} | {ok} | {err}
let busy = false;
let seq = 0;           // form identity for data-keep

const typeLabel = (ty) => t('notify.type.' + ty);

function fieldInput(f, d, set, editing) {
  const name = t('notify.f.' + f.key);
  const v = d[f.key] ?? '';
  let ctl;
  if (f.kind === 'select') {
    ctl = h`<select data-f="${f.key}">${f.options.map((o) => h`<option value="${o}"${o === v ? h` selected` : ''}>${t('notify.opt.' + o)}</option>`)}</select>`;
  } else {
    const type = f.kind === 'password' ? 'password' : f.kind === 'number' ? 'number' : 'text';
    const ph = f.kind === 'password' && editing && set && set[f.key] ? t('notify.keep') : (f.ph || '');
    ctl = h`<input type="${type}" data-f="${f.key}" value="${v}" placeholder="${ph}" autocomplete="off"${f.kind === 'number' ? h` min="1" max="65535"` : ''}>`;
  }
  return h`<label class="field"><span>${name}${f.req ? '' : h` <span class="muted">(${t('notify.optional')})</span>`}</span>${ctl}</label>`;
}

function channelForm() {
  const { type, editId, draft: d } = form;
  const prev = editId && view && view.channels ? view.channels.find((c) => c.id === editId) : null;
  return h`<form class="card pad addhost" data-keep="nf-form-${String(form.rev)}" data-key="nf-form" data-form="channel">
    <h2 class="sec">${editId ? t('notify.edit', { type: typeLabel(type) }) : t('notify.add.type', { type: typeLabel(type) })}</h2>
    <p class="sub" style="margin-bottom:8px">${t('notify.help.' + type)}</p>
    <div class="nf-grid">
      <label class="field">${t('notify.f.name')}<input type="text" data-f="name" value="${d.name}" placeholder="${typeLabel(type)}" maxlength="60"></label>
      <label class="field">${t('notify.f.min_sev')}<select data-f="min_sev">${MIN_SEVS.map((s) => h`<option value="${s}"${s === d.min_sev ? h` selected` : ''}>${t('notify.atleast', { sev: t('sev.' + s) })}</option>`)}</select></label>
      ${(FIELDS[type] || []).map((f) => fieldInput(f, d, prev && prev.set, !!editId))}
    </div>
    <label class="nf-check"><input type="checkbox" data-f="enabled"${d.enabled !== false ? h` checked` : ''}> ${t('notify.enabled')}</label>
    <p class="nf-err" data-role="err"${form.err ? '' : h` hidden`}>${form.err || ''}</p>
    <div class="row-btns"><button type="submit" class="btn pri">${t('notify.save')}</button><button type="button" class="btn" data-act="cancel">${t('notify.cancel')}</button></div>
  </form>`;
}

function globalForm(v) {
  const g = gdraft || {};
  const chk = (k) => (g[k] ? h` checked` : '');
  return h`<form class="nf-grid" data-keep="nf-global-${String(grev)}" data-key="nf-global" data-form="global">
    <label class="field">${t('notify.g.delay')}<input type="number" min="0" max="1440" data-g="warn_delay_min" value="${String(g.warn_delay_min ?? v.warn_delay_min)}"></label>
    <label class="field">${t('notify.g.lang')}<select data-g="lang">${['en', 'id'].map((l) => h`<option value="${l}"${l === g.lang ? h` selected` : ''}>${t('notify.lang.' + l)}</option>`)}</select></label>
    <div class="field"><label class="nf-check"><input type="checkbox" data-g="quiet_enabled"${chk('quiet_enabled')}> ${t('notify.g.quiet')}</label>
      <span class="nf-row"><input type="time" data-g="quiet_start" value="${g.quiet_start}"> – <input type="time" data-g="quiet_end" value="${g.quiet_end}"></span>
      <span class="muted">${t('notify.g.quiet.note')}</span></div>
    <div class="field"><label class="nf-check"><input type="checkbox" data-g="summary_enabled"${chk('summary_enabled')}> ${t('notify.g.summary')}</label>
      <span class="nf-row"><input type="time" data-g="summary_at" value="${g.summary_at}"></span>
      <span class="muted">${t('notify.g.summary.note')}</span></div>
    <div class="row-btns"><button type="submit" class="btn pri">${t('notify.save')}</button>
      <span class="${gmsg && gmsg.err ? 'nf-err' : 'nf-ok'}" data-role="gmsg">${gmsg ? (gmsg.err || t('notify.saved')) : ''}</span></div>
  </form>`;
}

export const globalDraft = (v) => ({
  warn_delay_min: v.warn_delay_min,
  lang: v.lang || 'en',
  quiet_enabled: !!(v.quiet && v.quiet.enabled),
  quiet_start: (v.quiet && v.quiet.start) || '22:00',
  quiet_end: (v.quiet && v.quiet.end) || '07:00',
  summary_enabled: !!(v.summary && v.summary.enabled),
  summary_at: (v.summary && v.summary.at) || '08:00',
});

export function applyGlobal(v, g) {
  return {
    ...toPut(v),
    warn_delay_min: Math.max(0, Math.min(1440, Number.parseInt(g.warn_delay_min, 10) || 0)),
    lang: g.lang === 'id' ? 'id' : 'en',
    quiet: { enabled: !!g.quiet_enabled, start: g.quiet_start, end: g.quiet_end },
    summary: { enabled: !!g.summary_enabled, at: g.summary_at },
  };
}

function testCell(id) {
  const r = tests[id];
  const res = !r ? '' : r.busy ? h` <span class="muted">${t('notify.testing')}</span>`
    : r.ok ? h` <b class="good">${t('notify.test.ok')}</b>`
      : h` <span class="nf-err" title="${r.err}">${r.err}</span>`;
  return h`<button type="button" class="btn sm" data-act="test" data-id="${id}" data-key="ts-${id}"${r && r.busy ? h` disabled` : ''}>${t('notify.test')}</button>${res}`;
}

export function render(state) {
  if (!view) return h`<p class="sub">${t('page.notify.sub')}</p>${empty('notify.loading')}`;
  if (view.err) return h`<p class="sub">${t('page.notify.sub')}</p><section class="card pad">${empty(view.err === 404 ? 'notify.disabled' : 'notify.load_err')}</section>`;
  const chans = view.channels || [];
  const rows = chans.map((c) => ({
    c,
    type: h`<span class="nf-type">${typeLabel(c.type)}</span>`,
    name: h`<b>${c.name}</b><br><span class="muted" style="font-size:12px">${target(c)}</span>`,
    sev: h`<select data-act="minsev" data-id="${c.id}" data-key="ms-${c.id}" aria-label="${t('notify.f.min_sev')}">${MIN_SEVS.map((s) => h`<option value="${s}"${s === c.min_sev ? h` selected` : ''}>${t('notify.atleast', { sev: t('sev.' + s) })}</option>`)}</select>`,
    on: h`<label class="nf-check"><input type="checkbox" data-act="toggle" data-id="${c.id}" data-key="on-${c.id}"${c.enabled ? h` checked` : ''}${busy ? h` disabled` : ''}> ${t(c.enabled ? 'notify.on' : 'notify.off')}</label>`,
    test: testCell(c.id),
    act: h`<button type="button" class="btn sm" data-act="edit" data-id="${c.id}" data-key="ed-${c.id}">${t('notify.editbtn')}</button> <button type="button" class="btn sm" data-act="delete" data-id="${c.id}" data-key="dl-${c.id}">${t('notify.delete')}</button>`,
  }));
  const logRows = log.map((e) => ({
    time: h`<span class="num" title="${day(e.ts)}">${hhmm(e.ts)}</span>`,
    chan: h`${e.channel_name || e.channel} <span class="muted">${e.channel_type ? typeLabel(e.channel_type) : ''}</span>`,
    kind: t('notify.kind.' + e.kind),
    what: e.title || e.alert || '',
    res: e.ok ? h`<b class="good">${t('notify.res.ok')}</b>` : h`<span class="nf-err">${e.error || t('notify.res.err')}</span>`,
  }));

  return h`<p class="sub">${t('page.notify.sub')}</p>
  <section class="card pad"><h2 class="sec">${t('notify.channels')} <span class="r">${t('notify.count', { n: chans.length })}</span></h2>
    ${rows.length ? table([
      { key: 'type', label: t('notify.col.type') }, { key: 'name', label: t('col.name') }, { key: 'sev', label: t('notify.f.min_sev') },
      { key: 'on', label: t('notify.col.enabled') }, { key: 'test', label: '' }, { key: 'act', label: '' },
    ], rows, (r) => ({ 'data-key': 'ch-' + r.c.id })) : empty('notify.none')}
    ${form ? channelForm() : h`<div class="row-btns nf-add" data-key="nf-add"><span class="muted">${t('notify.add')}</span>${TYPES.map((ty) => h`<button type="button" class="btn sm" data-act="add" data-type="${ty}" data-key="add-${ty}">${typeLabel(ty)}</button>`)}</div>`}
  </section>
  <section class="card pad"><h2 class="sec">${t('notify.settings')}</h2>
    <p class="sub" style="margin-bottom:10px">${t('notify.settings.sub')}</p>
    ${globalForm(view)}
  </section>
  <section class="card pad"><h2 class="sec">${t('notify.log')} <span class="r">${t('notify.log.n', { n: log.length })}</span></h2>
    ${logRows.length ? table([
      { key: 'time', label: t('col.time'), cls: 't' }, { key: 'chan', label: t('notify.col.channel') }, { key: 'kind', label: t('notify.col.kind') },
      { key: 'what', label: t('col.title') }, { key: 'res', label: t('notify.col.result') },
    ], logRows) : empty('notify.log.none')}
  </section>`;
}

// ---- IO ----
const invalidate = () => document.dispatchEvent(new Event('noc:invalidate'));
const send = (method, url, body) => fetch(url, {
  method, cache: 'no-store',
  headers: { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' },
  body: body === undefined ? '' : JSON.stringify(body),
});

async function getJson(url) {
  const r = await fetch(url, { cache: 'no-store' });
  if (r.status === 401) { location.href = '/login'; return null; }
  return r.ok ? r.json() : { err: r.status };
}

async function load() {
  try {
    const v = await getJson('/api/notify');
    if (v) {
      const first = !view || view.err;
      view = v;
      if (!v.err && first) { gdraft = globalDraft(v); grev++; }
    }
  } catch { view = { err: 'net' }; }
  await loadLog();
}

async function loadLog() {
  try {
    const l = await getJson('/api/notify/log?limit=100');
    if (Array.isArray(l)) log = l;
  } catch { /* keep the last list */ }
  invalidate();
}

// PUT settings; returns null on success or the error text.
async function put(body) {
  busy = true;
  try {
    const r = await send('PUT', '/api/notify', body);
    if (r.status === 401) { location.href = '/login'; return 'unauthorized'; }
    if (!r.ok) return (await r.text()).trim() || String(r.status);
    view = await r.json();
    return null;
  } catch { return t('notify.net_err'); } finally { busy = false; }
}

export function mount(root) {
  const chans = () => (view && view.channels) || [];
  const byId = (id) => chans().find((c) => c.id === id);
  const showErr = (sel, msg) => {
    const el = root.querySelector(sel);
    if (el) { el.textContent = msg || ''; el.hidden = !msg; }
  };

  const onClick = async (e) => {
    const b = e.target.closest && e.target.closest('button[data-act]');
    if (!b || !root.contains(b)) return;
    const act = b.getAttribute('data-act');
    const id = b.getAttribute('data-id');
    if (act === 'add') {
      const type = b.getAttribute('data-type');
      form = { type, editId: null, draft: draftFrom(type, null), err: '', rev: ++seq };
      invalidate();
    } else if (act === 'edit') {
      const c = byId(id);
      if (!c) return;
      form = { type: c.type, editId: id, draft: draftFrom(c.type, c), err: '', rev: ++seq };
      invalidate();
    } else if (act === 'cancel') {
      form = null; invalidate();
    } else if (act === 'delete') {
      const c = byId(id);
      if (!c || busy || !confirm(t('notify.delete.confirm', { name: c.name }))) return;
      const err = await put(toPut(view, chans().filter((x) => x.id !== id)));
      if (err) alert(err);
      if (form && form.editId === id) form = null;
      invalidate();
    } else if (act === 'test') {
      tests[id] = { busy: true }; invalidate();
      try {
        const r = await send('POST', '/api/notify/test', { id });
        const v = r.ok ? await r.json() : { ok: false, error: String(r.status) };
        tests[id] = v.ok ? { ok: true } : { err: v.error || t('notify.res.err') };
      } catch { tests[id] = { err: t('notify.net_err') }; }
      await loadLog();
    }
  };

  const onChange = async (e) => {
    const el = e.target;
    const act = el.getAttribute && el.getAttribute('data-act');
    if ((act === 'toggle' || act === 'minsev') && !busy) {
      const id = el.getAttribute('data-id');
      const next = chans().map((c) => (c.id !== id ? c : act === 'toggle' ? { ...c, enabled: el.checked } : { ...c, min_sev: el.value }));
      const err = await put(toPut(view, next));
      if (err) alert(err);
      invalidate();
      return;
    }
    onInput(e);
  };

  // Mirror form inputs into the drafts (forms are data-keep, so the DOM is the live copy).
  const onInput = (e) => {
    const el = e.target;
    if (!el.getAttribute) return;
    const f = el.getAttribute('data-f');
    const g = el.getAttribute('data-g');
    const val = el.type === 'checkbox' ? el.checked : el.value;
    if (f && form) form.draft[f] = val;
    if (g && gdraft) gdraft[g] = val;
  };

  const onSubmit = async (e) => {
    const f = e.target;
    if (!f.getAttribute || !root.contains(f)) return;
    e.preventDefault();
    if (busy) return;
    if (f.getAttribute('data-form') === 'channel' && form) {
      const prev = form.editId ? byId(form.editId) : null;
      const ch = channelFromDraft(form.type, form.draft, prev);
      const list = prev ? chans().map((c) => (c.id === prev.id ? ch : c)) : [...chans(), ch];
      const err = await put(toPut(view, list));
      if (err) { form.err = err; showErr('[data-role="err"]', err); return; }
      form = null;
      invalidate();
    } else if (f.getAttribute('data-form') === 'global' && gdraft) {
      const err = await put(applyGlobal(view, gdraft));
      gmsg = err ? { err } : { ok: true };
      const m = root.querySelector('[data-role="gmsg"]');
      if (m) { m.textContent = err || t('notify.saved'); m.className = err ? 'nf-err' : 'nf-ok'; }
      if (!err) { gdraft = globalDraft(view); }
      invalidate();
    }
  };

  root.addEventListener('click', onClick);
  root.addEventListener('change', onChange);
  root.addEventListener('input', onInput);
  root.addEventListener('submit', onSubmit);
  load();
  const timer = setInterval(loadLog, 30_000);
  return {
    destroy() {
      root.removeEventListener('click', onClick);
      root.removeEventListener('change', onChange);
      root.removeEventListener('input', onInput);
      root.removeEventListener('submit', onSubmit);
      clearInterval(timer);
      view = null; log = []; form = null; gdraft = null; gmsg = null; tests = {}; busy = false;
    },
  };
}

// Test hook: set the view state render() reads.
export function _setState(s) {
  ({ view = null, log = [], form = null, tests = {} } = s);
  gdraft = view && !view.err ? globalDraft(view) : null;
}
