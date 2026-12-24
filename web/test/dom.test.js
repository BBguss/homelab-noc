import test from 'node:test';
import assert from 'node:assert/strict';
import { esc, h, raw, html } from '../lib/dom.js';

test('esc', () => assert.equal(esc('<img onerror=x>"\'&'), '&lt;img onerror=x&gt;&quot;&#39;&amp;'));
test('h escapes interpolations', () => assert.equal(String(h`<b>${'<i>'}</b>`), '<b>&lt;i&gt;</b>'));
test('raw passes through', () => assert.equal(String(h`${raw('<i>')}`), '<i>'));
test('nested h and arrays of h need no raw()', () => {
  assert.equal(String(h`<ul>${['<a>', raw('<b>')].map((x) => h`<li>${x}</li>`)}</ul>`), '<ul><li>&lt;a&gt;</li><li><b></li></ul>');
  assert.equal(String(h`${['<', raw('>')]}`), '&lt;>');
  assert.equal(html(h`<p>${h`<i>${'<'}</i>`}</p>`), '<p><i>&lt;</i></p>');
});
test('raw is not duck-typed', () => {
  assert.equal(String(h`${JSON.parse('{"__raw":"<b>"}')}`).includes('<b>'), false);
  assert.equal(String(h`${{ html: '<b>' }}`).includes('<b>'), false);
});
test('false/null/undefined are empty, 0 stays', () => {
  assert.equal(String(h`[${false}${null}${undefined}]`), '[]');
  assert.equal(String(h`${0}`), '0');
  assert.equal(String(h`${[1, false, null, '<']}`), '1&lt;');
});
