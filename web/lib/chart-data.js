// Align per-host columnar history onto one x axis (unix seconds). Gaps are null.
const GPU_COLS = (hist) => (hist && hist.gutil) || [];

function seriesFor(h, metric) {
  const hist = h.hist || {};
  const col = (k) => hist[k] || [];
  switch (metric) {
    case 'cpu': return [{ key: 'cpu', dashed: false, col: col('cpu') }];
    case 'mem': return [{ key: 'mem', dashed: false, col: col('mem') }];
    case 'net': return [
      { key: 'rx', dashed: false, col: col('rx') },
      { key: 'tx', dashed: true, col: col('tx') },
    ];
    case 'load': return [{ key: 'load', dashed: false, col: col('load1') }];
    case 'gpu': return GPU_COLS(hist).map((c, i) => ({ key: 'gpu' + i, dashed: i > 0, col: c || [], gpu: true }));
    case 'gtemp': return (hist.gtemp || []).map((c, i) => ({ key: 'gt' + i, dashed: i > 0, col: c || [], gpu: true }));
    // CPU package and hottest disk; 0 = no reading. A host without any reading gets no line.
    case 'temp': return [
      { key: 'ctemp', dashed: false, col: col('ctemp'), pos: true },
      { key: 'dtemp', dashed: true, col: col('dtemp'), pos: true },
    ].filter((s) => s.col.some((v) => typeof v === 'number' && v > 0));
    default: return [];
  }
}

export function align(hosts, metric, { rangeS, nowMs }) {
  const lo = nowMs - rangeS * 1000;
  const set = new Set();
  for (const h of hosts) for (const t of (h.hist && h.hist.ts) || []) if (t >= lo && t <= nowMs) set.add(t);
  const xs = [...set].sort((a, b) => a - b);
  const idx = new Map(xs.map((t, i) => [t, i]));
  const series = [];
  for (const h of hosts) {
    const ts = (h.hist && h.hist.ts) || [];
    for (const s of seriesFor(h, metric)) {
      const values = new Array(xs.length).fill(null);
      for (let i = 0; i < ts.length; i++) {
        const j = idx.get(ts[i]);
        if (j === undefined) continue;
        let v = s.col[i];
        if (typeof v !== 'number' || Number.isNaN(v) || (s.gpu && v < 0) || (s.pos && v <= 0)) v = null;
        values[j] = v;
      }
      series.push({ host: h.name, key: s.key, dashed: s.dashed, values });
    }
  }
  return { x: xs.map((t) => t / 1000), series };
}

export function last(series) {
  const v = series && (series.values || series);
  if (!v) return null;
  for (let i = v.length - 1; i >= 0; i--) if (v[i] !== null && v[i] !== undefined) return v[i];
  return null;
}
