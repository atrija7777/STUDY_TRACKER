const c = require('crypto');
const URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOK = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const R = async a => {
  const r = await fetch(URL, { method: 'POST', headers: { Authorization: 'Bearer ' + TOK }, body: JSON.stringify(a) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
};
const J = s => { try { return JSON.parse(s); } catch (e) { return null; } };
const hash = (p, s) => c.scryptSync(p, s, 32).toString('hex');
const E = (res, code, e) => res.status(code).json({ e });
const DATE = /^\d{4}-\d\d-\d\d$/;

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    let ping = 'skipped';
    try { if (URL && TOK) ping = await R(['PING']); } catch (e) { ping = 'error: ' + String(e.message || e).slice(0, 150); }
    return res.status(200).json({ api: 'running', hasUrl: !!URL, hasToken: !!TOK, ping });
  }
  if (!URL || !TOK) return E(res, 500, 'Database not connected yet');
  try {
    const b = typeof req.body === 'string' ? J(req.body) || {} : req.body || {};
    const a = b.a;
    const open = async u => {
      const t = c.randomBytes(24).toString('hex');
      await R(['SET', 's:' + t, u, 'EX', 2592000]);
      return t;
    };
    if (a === 'signup') {
      const u = String(b.u || '').toLowerCase(), n = String(b.n || '').trim().slice(0, 60);
      const ph = String(b.ph || '').slice(0, 20), p = String(b.p || '');
      if (!/^[a-z0-9_.]{3,30}$/.test(u) || !n || p.length < 4) return E(res, 400, 'Please check your details.');
      if (await R(['GET', 'u:' + u])) return E(res, 409, 'That username is taken. Try another.');
      const salt = c.randomBytes(16).toString('hex');
      await R(['SET', 'u:' + u, JSON.stringify({ n, ph, salt, h: hash(p, salt) })]);
      await R(['SADD', 'users', u]);
      await R(['SET', 'pub:' + u, JSON.stringify({ u, n, f: [], hr: {} })]);
      return res.json({ u, n, t: await open(u), d: null });
    }
    if (a === 'login') {
      const u = String(b.u || '').toLowerCase(), r = J(await R(['GET', 'u:' + u]));
      if (!r || !c.timingSafeEqual(Buffer.from(hash(String(b.p || ''), r.salt)), Buffer.from(r.h)))
        return E(res, 401, 'Wrong username or password.');
      return res.json({ u, n: r.n, t: await open(u), d: J(await R(['GET', 'd:' + u])) });
    }
    const u = await R(['GET', 's:' + b.t]);
    if (!u) return E(res, 401, 'Please sign in again.');
    if (a === 'load') return res.json({ d: J(await R(['GET', 'd:' + u])) });
    if (a === 'save') {
      const r = J(await R(['GET', 'u:' + u])), d = JSON.stringify(b.d || {}), p = b.p || {};
      if (d.length > 300000) return E(res, 413, 'Too much data');
      const hr = {};
      for (const k in (p.hr || {})) { const m = +p.hr[k]; if (DATE.test(k) && m > 0 && m <= 1440) hr[k] = Math.round(m); }
      const f = (Array.isArray(p.f) ? p.f : []).filter(x => DATE.test(x)).slice(0, 800);
      await R(['SET', 'd:' + u, d]);
      await R(['SET', 'pub:' + u, JSON.stringify({ u, n: r.n, f, hr })]);
      return res.json({ ok: 1 });
    }
    if (a === 'board') {
      const us = await R(['SMEMBERS', 'users']);
      const v = us.length ? await R(['MGET', ...us.map(x => 'pub:' + x)]) : [];
      return res.json({ b: v.map(J).filter(Boolean) });
    }
    return E(res, 400, 'Unknown action');
  } catch (e) {
    return E(res, 500, 'Server error: ' + String(e && e.message || e).slice(0, 150));
  }
};

  
