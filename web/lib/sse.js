const KINDS = ['host', 'event', 'alerts'];
const MIN = 1000, MAX = 30000;

export function connect({ url, onEvent, onState, ES = globalThis.EventSource, setTimeout = globalThis.setTimeout }) {
  let es = null, closed = false, delay = MIN;
  const open = () => {
    if (closed) return;
    es = new ES(url);
    es.addEventListener('open', () => { delay = MIN; onState && onState('live'); });
    es.addEventListener('error', () => {
      try { es.close(); } catch { /* already closed */ }
      if (closed) return;
      onState && onState('reconnecting');
      const d = delay;
      delay = Math.min(delay * 2, MAX);
      setTimeout(open, d);
    });
    for (const k of KINDS) {
      es.addEventListener(k, (m) => {
        let data;
        try { data = JSON.parse(m.data); } catch { return; }
        onEvent && onEvent(k, data);
      });
    }
  };
  open();
  return { close() { closed = true; if (es) try { es.close(); } catch { /* ignore */ } } };
}

// Link-state watcher: calls onResync() when the stream comes back (reconnecting → live). Events
// sent while it was down are lost, so the caller re-fetches the snapshot then.
export function resyncOn(onResync) {
  let prev = null;
  return (st) => {
    const back = prev === 'reconnecting' && st === 'live';
    prev = st;
    if (back) onResync();
  };
}
