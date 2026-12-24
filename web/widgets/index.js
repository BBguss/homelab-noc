// Widget registry for the Overview. A widget is one module with a default export:
//   type      stable id stored in layouts ([A-Za-z0-9_.-], never rename one)
//   title     i18n key of its name (picker, edit toolbar); desc: i18n key of a one-line description
//   sizes     allowed column spans on the 12-column grid, ascending; size: the default
//   heights?  allowed height steps (1..4), ascending; height: the default
//   settings? schema: [{key, type: host|hosts|select|number|text|bool, label (i18n key), default,
//             options [{v, label}] (select), min/max (number), max (text length), multiline,
//             allowAll (host: offer "all hosts")}]
//   init?(state, layout) -> settings for a newly added widget
//   render(state, settings, ctx) -> h`` markup (usually one .card); ctx = {id, w, h, editing}
// Live charts: render a chartSlot() placeholder (widgets/charts.js); the page mounts uPlot in it.
// Adding a widget = one file here + one line in WIDGET_LIST.
import status from './status.js';
import alerts from './alerts.js';
import checks from './checks.js';
import hostsW from './hosts.js';
import charts from './charts.js';
import host from './host.js';
import metric from './metric.js';
import log from './log.js';
import services from './services.js';
import containers from './containers.js';
import security from './security.js';
import reach from './reach.js';
import disks from './disks.js';
import note from './note.js';
import hwdisks from './hwdisks.js';
import temps from './temps.js';
import today from './today.js';

const ID = /^[A-Za-z0-9_.-]{1,40}$/;
const asc = (a) => Array.isArray(a) && a.length > 0 && a.every((v, i) => Number.isInteger(v) && (i === 0 || v > a[i - 1]));

export const WIDGETS = new Map();

export function register(def) {
  if (!def || !ID.test(def.type || '')) throw new Error('widget: bad type');
  if (WIDGETS.has(def.type)) throw new Error('widget: duplicate type ' + def.type);
  if (!asc(def.sizes) || def.sizes[0] < 1 || def.sizes[def.sizes.length - 1] > 12 || !def.sizes.includes(def.size)) throw new Error('widget ' + def.type + ': bad sizes');
  if (def.heights && (!asc(def.heights) || def.heights[0] < 1 || def.heights[def.heights.length - 1] > 4 || !def.heights.includes(def.height))) throw new Error('widget ' + def.type + ': bad heights');
  if (typeof def.render !== 'function') throw new Error('widget ' + def.type + ': no render');
  WIDGETS.set(def.type, def);
  return def;
}

export const WIDGET_LIST = [status, alerts, checks, hostsW, charts, host, metric, log, services, containers, security, reach, disks, hwdisks, temps, today, note];
for (const w of WIDGET_LIST) register(w);
