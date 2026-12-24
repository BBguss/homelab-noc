// Fetch helpers for the newer JSON endpoints. Results never throw:
//   {data} | {err: 'old' (the hub has no such endpoint) | 'missing' | 'net' | 'http', status, code, msg}
// A new endpoint reports errors as {"error": {"code", "message"}}; a hub that does not have it
// answers a plain-text 404.

const bodyOf = async (r) => { try { return JSON.parse(await r.text()); } catch { return null; } };

async function result(r) {
  if (r.status === 401 && typeof location !== 'undefined') location.href = '/login';
  const data = await bodyOf(r);
  if (r.ok) return data === null ? { err: 'http', status: r.status, code: '', msg: '' } : { data };
  const e = data && data.error;
  const code = typeof e === 'string' ? e : (e && e.code) || '';
  const msg = (e && typeof e === 'object' && e.message) || (data && data.msg && data.msg.msg) || '';
  const err = r.status === 404 || r.status === 405 ? (e ? 'missing' : 'old') : 'http';
  return { err, status: r.status, code, msg, body: data };
}

export async function getJson(url, fetchFn = globalThis.fetch) {
  try { return await result(await fetchFn(url, { cache: 'no-store', credentials: 'same-origin' })); } catch { return { err: 'net', status: 0, code: '', msg: '' }; }
}

export async function postJson(url, body, fetchFn = globalThis.fetch) {
  try {
    return await result(await fetchFn(url, {
      method: 'POST', cache: 'no-store', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-NOC-CSRF': '1' },
      body: JSON.stringify(body),
    }));
  } catch { return { err: 'net', status: 0, code: '', msg: '' }; }
}
