import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setDict, setLang } from '../lib/i18n.js';
import {
  fmtChange, fmtNow, trendRows, trendTable, upsLines, smartTrendSection, resetSmartTrendCache,
} from '../components/smarttrend.js';
import { hardwareSection } from '../components/hw.js';

const en = JSON.parse(fs.readFileSync(new URL('../i18n/en.json', import.meta.url), 'utf8'));
const idd = JSON.parse(fs.readFileSync(new URL('../i18n/id.json', import.meta.url), 'utf8'));
setDict('en', en);
setDict('id', idd);
setLang('en');
const s = (x) => String(x);

const pt = (o) => ({ realloc: 0, pending: 0, uncorrect: 0, mediaErrors: 0, wear: -1, hoursOn: 1000, ...o });
const HIST = {
  host: 'nas',
  disks: [{
    dev: 'sda',
    now: pt({ realloc: 5, hoursOn: 9000 }),
    d7: { days: 7, realloc: 2, pending: 0, uncorrect: 0, mediaErrors: 0, wear: 0, hoursOn: 168 },
    d30: { days: 30, realloc: 5, pending: 0, uncorrect: 0, mediaErrors: 0, wear: 0, hoursOn: 720 },
    points: [],
  }, {
    dev: 'nvme0',
    now: pt({ wear: 12 }),
    d7: null,
    d30: null,
    points: [],
  }],
};

test('i18n parity for pwr. and smt. keys', () => {
  const keys = (d) => Object.keys(d).filter((k) => k.startsWith('pwr.') || k.startsWith('smt.')).sort();
  assert.deepEqual(keys(en), keys(idd));
  assert.ok(keys(en).length >= 15);
});

test('formatters', () => {
  assert.equal(fmtChange(3, 'realloc'), '+3');
  assert.equal(fmtChange(0, 'realloc'), '0');
  assert.equal(fmtChange(-1, 'pending'), '-1');
  assert.equal(fmtChange(1.26, 'wear'), '+1.3');
  assert.equal(fmtChange(null, 'realloc'), '—');
  assert.equal(fmtNow({ wear: 12.4 }, 'wear'), '12%');
  assert.equal(fmtNow({ wear: -1 }, 'wear'), '—');
  assert.equal(fmtNow({ realloc: 5 }, 'realloc'), '5');
});

test('trendRows: wear only when reported, growth flagged, missing deltas dashed', () => {
  const a = trendRows(HIST.disks[0]);
  assert.deepEqual(a.map((r) => r.key), ['realloc', 'pending', 'uncorrect', 'mediaErrors', 'hoursOn']);
  assert.equal(a[0].d7, '+2');
  assert.equal(a[0].level, 'warn');
  assert.equal(a[1].level, '');
  const b = trendRows(HIST.disks[1]);
  assert.ok(b.some((r) => r.key === 'wear' && r.now === '12%'));
  assert.equal(b[0].d7, '—');
});

test('trendTable renders and escapes', () => {
  const out = s(trendTable(HIST));
  assert.ok(out.includes('Reallocated sectors') && out.includes('Change 7 d') && out.includes('+2'), out);
  assert.equal(s(trendTable({ disks: [] })), '');
  assert.equal(s(trendTable(null)), '');
  const evil = s(trendTable({ disks: [{ dev: '<img src=x>', now: pt({}), d7: null, d30: null }] }));
  assert.ok(!evil.includes('<img'), evil);
});

test('upsLines', () => {
  assert.equal(s(upsLines({ inv: {} })), '');
  const out = s(upsLines({ inv: { ups: [{ name: 'apc', status: 'OB DISCHRG', battery: 72, runtime: 240, load: 41, inputV: 0, model: 'SMT1500' }] } }));
  assert.ok(out.includes('On battery') && out.includes('4 min left') && out.includes('72%') && out.includes('sev warn'), out);
  const lb = s(upsLines({ inv: { ups: [{ name: 'u', status: 'OB LB', battery: 5, runtime: -1, load: -1, inputV: -1 }] } }));
  assert.ok(lb.includes('Battery low') && lb.includes('sev crit'), lb);
  assert.ok(!lb.includes('min left'));
});

test('smartTrendSection fetches once, caches, and renders when data lands', async () => {
  resetSmartTrendCache();
  let calls = 0;
  let url = '';
  const fetcher = async (u) => { calls++; url = u; return { ok: true, json: async () => HIST }; };
  const host = { name: 'nas', inv: {} };
  assert.equal(s(smartTrendSection(host, fetcher)), '');
  await new Promise((r) => setTimeout(r, 10));
  const out = s(smartTrendSection(host, fetcher));
  assert.ok(out.includes('SMART trend') && out.includes('sda'), out);
  assert.equal(calls, 1);
  assert.equal(url, '/api/history/smart?host=nas');
});

test('smartTrendSection survives a failing fetch', async () => {
  resetSmartTrendCache();
  const fetcher = async () => { throw new Error('down'); };
  assert.equal(s(smartTrendSection({ name: 'x', inv: {} }, fetcher)), '');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(s(smartTrendSection({ name: 'x', inv: {} }, fetcher)), '');
  const bad = async () => ({ ok: false });
  resetSmartTrendCache();
  smartTrendSection({ name: 'y', inv: {} }, bad);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(s(smartTrendSection({ name: 'y', inv: {} }, bad)), '');
});

test('hardwareSection includes the trend block after the hardware content', async () => {
  resetSmartTrendCache();
  const host = { name: 'nas', inv: { hardware: { disks: [], notes: ['n1'] }, ups: [{ name: 'apc', status: 'OL', battery: 100 }] } };
  const out = s(hardwareSection(host));
  assert.ok(out.indexOf('n1') < out.indexOf('Power (UPS)'), out);
  assert.ok(out.endsWith('</section>'));
});
