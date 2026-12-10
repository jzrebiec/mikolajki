// Mikołajki storage. Holds only ciphertext made in the organizer's browser:
//   d:<id>  one draw: {h, exp, items: {lookup: blob}}, deleted by KV after 30 days
//   c:<id>  one organizer's settings: {h, v, t, data}, deleted 400 days after last use
// h is the SHA-256 of the secret only the organizer's browser holds; it guards renew, overwrite and delete.

const DRAW_TTL = 30 * 86400;
const CONF_TTL = 400 * 86400;
const MAX_ITEMS = 50, MAX_BLOB = 8000, MAX_CONF = 300000;
const ALPHA = 'abcdefghijklmnopqrstuvwxyz234567';

const rid = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), x => ALPHA[x & 31]).join('');
const hex = async s => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))), x => x.toString(16).padStart(2, '0')).join('');
const isId = s => /^[a-z2-7]{8}$/.test(s);
const isSecret = s => typeof s === 'string' && s.length >= 20 && s.length <= 100;

function allowed(origin, env) {
  if (!origin) return false;
  if (origin === 'https://jzrebiec.github.io') return true;
  return env.DEV === '1' && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin');
    const ok = allowed(origin, env);
    const cors = ok ? {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE',
      'Access-Control-Allow-Headers': 'content-type, x-key',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin',
    } : {};
    const out = (body, status = 200) => new Response(body == null ? null : JSON.stringify(body), {
      status, headers: {...cors, 'content-type': 'application/json', 'cache-control': 'no-store'},
    });
    if (req.method === 'OPTIONS') return new Response(null, {status: ok ? 204 : 403, headers: cors});
    if (!ok) return out({e: 'origin'}, 403);

    const p = new URL(req.url).pathname.split('/').filter(Boolean);
    const body = async () => { try { return await req.json(); } catch { return null; } };
    const owner = async rec => rec && rec.h === await hex(req.headers.get('x-key') || '');
    const now = Math.floor(Date.now() / 1000);

    // ---- draws
    if (p[0] === 'd') {
      if (req.method === 'POST' && p.length === 1) {
        const b = await body();
        if (!b || !isSecret(b.key) || !b.items || typeof b.items !== 'object') return out({e: 'bad'}, 400);
        const ent = Object.entries(b.items);
        if (!ent.length || ent.length > MAX_ITEMS) return out({e: 'size'}, 413);
        for (const [k, v] of ent) if (!/^[0-9a-f]{32}$/.test(k) || typeof v !== 'string' || v.length > MAX_BLOB) return out({e: 'size'}, 413);
        let id; do id = rid(8); while (await env.KV.get('d:' + id));
        const rec = {h: await hex(b.key), exp: now + DRAW_TTL, items: b.items};
        await env.KV.put('d:' + id, JSON.stringify(rec), {expirationTtl: DRAW_TTL});
        return out({id, exp: rec.exp});
      }
      const id = p[1];
      if (!isId(id || '')) return out({e: 'bad'}, 400);
      const rec = await env.KV.get('d:' + id, 'json');
      if (req.method === 'GET' && p.length === 3) {
        const b = rec && rec.items[p[2]];
        return b ? out({b, exp: rec.exp}) : out({e: 'gone'}, 404);
      }
      if (req.method === 'POST' && p[2] === 'renew') {
        if (!rec) return out({e: 'gone'}, 404);
        if (!await owner(rec)) return out({e: 'key'}, 403);
        rec.exp = now + DRAW_TTL;
        await env.KV.put('d:' + id, JSON.stringify(rec), {expirationTtl: DRAW_TTL});
        return out({exp: rec.exp});
      }
      if (req.method === 'DELETE' && p.length === 2) {
        if (!rec) return out(null, 204);
        if (!await owner(rec)) return out({e: 'key'}, 403);
        await env.KV.delete('d:' + id);
        return out(null, 204);
      }
      return out({e: 'route'}, 404);
    }

    // ---- organizer settings
    if (p[0] === 'c') {
      if (req.method === 'POST' && p.length === 1) {
        const b = await body();
        if (!b || !isSecret(b.key) || typeof b.data !== 'string') return out({e: 'bad'}, 400);
        if (b.data.length > MAX_CONF) return out({e: 'size'}, 413);
        let id; do id = rid(8); while (await env.KV.get('c:' + id));
        await env.KV.put('c:' + id, JSON.stringify({h: await hex(b.key), v: 1, t: now, data: b.data}), {expirationTtl: CONF_TTL});
        return out({id, v: 1});
      }
      const id = p[1];
      if (!isId(id || '') || p.length !== 2) return out({e: 'bad'}, 400);
      const rec = await env.KV.get('c:' + id, 'json');
      if (!rec) return req.method === 'DELETE' ? out(null, 204) : out({e: 'gone'}, 404);
      if (!await owner(rec)) return out({e: 'key'}, 403);
      if (req.method === 'GET') {
        if (now - rec.t > 7 * 86400) { rec.t = now; await env.KV.put('c:' + id, JSON.stringify(rec), {expirationTtl: CONF_TTL}); }
        return out({v: rec.v, data: rec.data});
      }
      if (req.method === 'PUT') {
        const b = await body();
        if (!b || typeof b.data !== 'string' || !Number.isInteger(b.base)) return out({e: 'bad'}, 400);
        if (b.data.length > MAX_CONF) return out({e: 'size'}, 413);
        if (b.base !== rec.v && !b.force) return out({e: 'conflict', v: rec.v, data: rec.data}, 409);
        const v = rec.v + 1;
        await env.KV.put('c:' + id, JSON.stringify({h: rec.h, v, t: now, data: b.data}), {expirationTtl: CONF_TTL});
        return out({v});
      }
      if (req.method === 'DELETE') { await env.KV.delete('c:' + id); return out(null, 204); }
      return out({e: 'route'}, 404);
    }
    return out({e: 'route'}, 404);
  },
};
