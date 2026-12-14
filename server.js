const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const { APP_PASSWORD, SESSION_SECRET, DATABASE_URL } = process.env;
const PORT = process.env.PORT || 3000;
if (!APP_PASSWORD || !SESSION_SECRET || !DATABASE_URL) {
  console.error('Set APP_PASSWORD, SESSION_SECRET and DATABASE_URL before starting.');
  process.exit(1);
}

const local = /localhost|127\.0\.0\.1/.test(DATABASE_URL);
const pool = new Pool({ connectionString: DATABASE_URL, ssl: local || /railway\.internal/.test(DATABASE_URL) ? false : { rejectUnauthorized: false } });
const COLS = new Set(['boards', 'posts']);
const ID = /^[a-z0-9_-]{1,64}$/i;

/* sessions: signed cookie holding an expiry time */
const COOKIE = 'sb_session';
const MAX_AGE = 90 * 24 * 60 * 60 * 1000;
const sign = v => crypto.createHmac('sha256', SESSION_SECRET).update(v).digest('base64url');
const makeToken = () => { const exp = String(Date.now() + MAX_AGE); return exp + '.' + sign(exp); };
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
function authed(req) {
  const raw = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(COOKIE + '='));
  if (!raw) return false;
  const [exp, sig] = decodeURIComponent(raw.slice(COOKIE.length + 1)).split('.');
  return !!exp && !!sig && safeEq(sig, sign(exp)) && Number(exp) > Date.now();
}
const secure = req => req.secure || req.headers['x-forwarded-proto'] === 'https';
const setCookie = (req, res, value, maxAge) => res.setHeader('Set-Cookie',
  `${COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(maxAge / 1000)}${secure(req) ? '; Secure' : ''}`);

/* slow down password guessing */
const attempts = new Map();
const tooMany = ip => { const a = attempts.get(ip); return a && a.n >= 5 && Date.now() - a.t < 15 * 60 * 1000; };
const failed = ip => { const a = attempts.get(ip) || { n: 0, t: Date.now() }; if (Date.now() - a.t > 15 * 60 * 1000) { a.n = 0; a.t = Date.now(); } a.n++; attempts.set(ip, a); };

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => { res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'same-origin'); res.setHeader('X-Frame-Options', 'DENY'); next(); });
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'login.html')));
app.post('/login', (req, res) => {
  const ip = req.ip;
  if (tooMany(ip)) return res.redirect(303, '/login?e=wait');
  if (!safeEq(req.body.password || '', APP_PASSWORD)) { failed(ip); return res.redirect(303, '/login?e=wrong'); }
  attempts.delete(ip);
  setCookie(req, res, makeToken(), MAX_AGE);
  res.redirect(303, '/');
});
app.post('/logout', (req, res) => { setCookie(req, res, '', 0); res.redirect(303, '/login'); });
app.get('/health', (req, res) => res.send('ok'));

/* everything below needs a session */
app.use((req, res, next) => {
  if (authed(req)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Sign in again' });
  res.redirect(303, '/login');
});

app.get('/api/all', async (req, res, next) => {
  try {
    const { rows } = await pool.query('select col, id, data from docs');
    const out = { boards: [], posts: [] };
    for (const r of rows) out[r.col].push({ ...r.data, id: r.id });
    res.json(out);
  } catch (e) { next(e); }
});
app.put('/api/:col/:id', async (req, res, next) => {
  const { col, id } = req.params;
  if (!COLS.has(col) || !ID.test(id) || typeof req.body !== 'object' || Array.isArray(req.body)) return res.status(400).json({ error: 'Bad request' });
  const { id: _drop, ...data } = req.body;
  try {
    await pool.query(`insert into docs (col, id, data, updated_at) values ($1, $2, $3, now())
      on conflict (col, id) do update set data = excluded.data, updated_at = now()`, [col, id, data]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.delete('/api/:col/:id', async (req, res, next) => {
  const { col, id } = req.params;
  if (!COLS.has(col) || !ID.test(id)) return res.status(400).json({ error: 'Bad request' });
  try { await pool.query('delete from docs where col = $1 and id = $2', [col, id]); res.json({ ok: true }); }
  catch (e) { next(e); }
});

app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Server error' }); });

(async () => {
  await pool.query(`create table if not exists docs (
    col text not null, id text not null, data jsonb not null,
    updated_at timestamptz not null default now(), primary key (col, id))`);
  app.listen(PORT, () => console.log(`Second brain listening on ${PORT}`));
})().catch(e => { console.error('Could not start:', e.message); process.exit(1); });
