// A note: a title and plain text (escaped, line breaks kept). No markup, no links.
import { h } from '../lib/dom.js';
import { t } from '../lib/i18n.js';

export const NOTE_MAX = 2000;

export default {
  type: 'note',
  title: 'widget.note.title',
  desc: 'widget.note.desc',
  sizes: [3, 4, 6, 8, 12],
  size: 4,
  settings: [
    { key: 'title', type: 'text', label: 'wset.title', default: '', max: 80 },
    { key: 'text', type: 'text', label: 'wset.text', default: '', max: NOTE_MAX, multiline: true },
  ],
  render(state, s) {
    return h`<section class="card pad wnote">${s.title ? h`<h2 class="sec">${s.title}</h2>` : ''}${s.text ? h`<div class="wnote-t">${s.text}</div>` : h`<div class="muted">${t('widget.note.empty')}</div>`}</section>`;
  },
};
