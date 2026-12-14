const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const { APP_PASSWORD, SESSION_SECRET, DATABASE_URL } = process.env;
const PORT = process.env.PORT || 3000;
const missing = ['DATABASE_URL', 'APP_PASSWORD', 'SESSION_SECRET'].filter(k => !process.env[k]);
if (missing.length) console.error(`Set ${missing.join(', ')} in Railway → Variables, then redeploy.`);

const local = /localhost|127\.0\.0\.1/.test(DATABASE_URL || '');
const pool = DATABASE_URL ? new Pool({ connectionString: DATABASE_URL, ssl: local || /railway\.internal/.test(DATABASE_URL) ? false : { rejectUnauthorized: false } }) : null;
let dbReady = false;
let dbError = '';

/* shown instead of the app until it is configured */
const setupPage = () => `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Setup needed · Second brain</title><style>
:root{color-scheme:light dark;--bg:light-dark(#f2f2f0,#080808);--fg:light-dark(#151515,#ededed);--fg2:light-dark(#5f5f5c,#9b9b9b);--line:light-dark(#dcdcd8,#262626)}
body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:16px;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,sans-serif}
main{max-width:420px;display:grid;gap:12px}h1{margin:0;font-size:22px;font-weight:500;letter-spacing:-.02em}p{margin:0;color:var(--fg2)}
ul{margin:0;padding:0;list-style:none;border-top:1px solid var(--line)}li{padding:8px 0;border-bottom:1px solid var(--line);font-family:ui-monospace,monospace;font-size:13px}
</style></head><body><main><h1>Second brain needs setup</h1>${missing.length
  ? `<p>Add these in Railway → your service → Variables, then deploy:</p><ul>${missing.map(k => `<li>${k}</li>`).join('')}</ul><p>DATABASE_URL should be <code>\${{Postgres.DATABASE_URL}}</code> after you add a PostgreSQL database to the project.</p>`
  : `<p>Can’t reach the database yet. Retrying every 10 seconds. Check that the PostgreSQL service is running and DATABASE_URL points to it.</p>`}
</main></body></html>`;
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

app.use((req, res, next) => (req.path !== '/health' && (missing.length || !dbReady)) ? res.status(503).type('html').send(setupPage()) : next());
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
app.get('/health', (req, res) => res.send(missing.length ? 'setup needed' : dbReady ? 'ok' : 'waiting for database'));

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

async function connect() {
  if (!pool) return;
  try {
    await pool.query(`create table if not exists docs (
      col text not null, id text not null, data jsonb not null,
      updated_at timestamptz not null default now(), primary key (col, id))`);
    dbReady = true; dbError = '';
    console.log('Database ready.');
  } catch (e) {
    if (e.message !== dbError) console.error("Can't reach the database:", e.message);
    dbError = e.message;
    setTimeout(connect, 10000);
  }
}
if (pool) pool.on('error', e => console.error('Database error:', e.message));
app.listen(PORT, () => { console.log(`Second brain listening on ${PORT}`); connect(); });
