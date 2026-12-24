export const PAGES = ['overview', 'hosts', 'host', 'events', 'alerts', 'report', 'incident', 'services', 'security', 'network', 'hardware', 'storage', 'backups', 'coverage', 'access', 'notify'];

export function parseHash(hash) {
  let s = String(hash || '');
  if (s.startsWith('#')) s = s.slice(1);
  const qi = s.indexOf('?');
  const path = qi >= 0 ? s.slice(0, qi) : s;
  const query = qi >= 0 ? s.slice(qi + 1) : '';
  const dec = (x) => { try { return decodeURIComponent(x); } catch { return x; } };
  const [pg, ...rest] = path.split('/');
  const page = dec(pg);
  if (!PAGES.includes(page)) return { page: 'overview', params: {} };
  const params = {};
  if (page === 'host') {
    const name = dec(rest.join('/'));
    if (!name) return { page: 'hosts', params: {} };
    params.name = name;
  }
  for (const [k, v] of new URLSearchParams(query)) params[k] = v;
  return { page, params };
}

export function href(page, params = {}) {
  let out = '#' + page;
  const rest = { ...params };
  if (page === 'host' && rest.name !== undefined) {
    out += '/' + encodeURIComponent(rest.name);
    delete rest.name;
  }
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(rest)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
  }
  const qs = q.toString();
  return qs ? out + '?' + qs : out;
}
