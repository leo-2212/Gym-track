// GymTrack server: static front-end + JSON API (accounts, server-side log storage).
// Zero dependencies. Usage: node server.mjs <public-dir>
// Data lives in $DATA_DIR (default ./data) as one JSON store, written atomically.
import { createServer } from 'node:http';
import { scryptSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { createReadStream, readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { extname, join, normalize, resolve, sep, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const root = resolve(process.argv[2] || join(HERE, 'public'));
const port = Number(process.env.PORT || 3000);
const DATA_DIR = resolve(process.env.DATA_DIR || join(HERE, 'data'));
const STORE_FILE = join(DATA_DIR, 'gymlog-store.json');
const MAX_BODY = 2 * 1024 * 1024;      // 2 MB JSON body cap
const SESSION_DAYS = 90;
const MAX_WORKOUTS = 2000;
const MAX_ENTRIES = 100;               // entries per workout day

let store = { users: {}, sessions: {}, data: {} };
let persistTimer = null;

function loadStore() {
  try {
    const d = JSON.parse(readFileSync(STORE_FILE, 'utf8'));
    if (d && typeof d === 'object') store = { users: d.users || {}, sessions: d.sessions || {}, data: d.data || {} };
  } catch (e) { /* first run or unreadable store: start fresh */ }
  const cut = Date.now() - SESSION_DAYS * 86400000;
  for (const t of Object.keys(store.sessions)) {
    if (!store.sessions[t] || store.sessions[t].created < cut) delete store.sessions[t];
  }
}
function persist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(flush, 60);
}
function flush() {
  clearTimeout(persistTimer);
  persistTimer = null;
  try {
    const tmp = STORE_FILE + '.tmp';
    writeFileSync(tmp, JSON.stringify(store));
    renameSync(tmp, STORE_FILE);
  } catch (e) { console.error('persist failed:', e.message); }
}
loadStore();
mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

const MIME = {
  '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8', '.webmanifest': 'application/manifest+json',
  '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
  '.webp': 'image/webp', '.avif': 'image/avif', '.ico': 'image/x-icon',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.otf': 'font/otf',
  '.wasm': 'application/wasm', '.mp4': 'video/mp4', '.webm': 'video/webm',
  '.mp3': 'audio/mpeg', '.wav': 'audio/wav', '.pdf': 'application/pdf',
};

async function fileAt(p) {
  try { const i = await stat(p); return i.isFile() ? { path: p, size: i.size } : undefined; }
  catch { return undefined; }
}
async function resolveFile(urlPath) {
  const rel = normalize(decodeURIComponent(urlPath)).replace(/^([/\\])+/, '');
  const base = join(root, rel);
  if (base !== root && !base.startsWith(root + sep)) return undefined;
  return (await fileAt(base)) ?? (await fileAt(`${base}.html`)) ?? (await fileAt(join(base, 'index.html')));
}
function sendJson(res, status, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(b),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(b);
}
function sendStatic(req, res, file) {
  const type = MIME[extname(file.path).toLowerCase()] || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': type,
    'Content-Length': file.size,
    'Cache-Control': type.startsWith('text/html') ? 'no-cache' : 'public, max-age=3600',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  });
  if (req.method === 'HEAD') return res.end();
  createReadStream(file.path).pipe(res);
}

/* ---------- auth helpers ---------- */
function hashPass(pass, salt) { return scryptSync(String(pass), String(salt), 64).toString('hex'); }
function bearerToken(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  return m ? m[1] : null;
}
function authUser(req) {
  const t = bearerToken(req);
  if (!t) return null;
  const s = store.sessions[t];
  return s ? s.user : null;
}
function newToken(user) {
  const t = randomBytes(24).toString('hex');
  store.sessions[t] = { user: user, created: Date.now() };
  return t;
}
// naive per-IP login throttle: 8 failures per minute
const fails = new Map();
function failList(ip) {
  const now = Date.now();
  const arr = (fails.get(ip) || []).filter(function (t) { return now - t < 60000; });
  fails.set(ip, arr);
  return arr;
}
function tooManyFails(ip) { return failList(ip).length >= 8; }
function noteFail(ip) { failList(ip).push(Date.now()); }

function readBody(req) {
  return new Promise(function (res, rej) {
    let size = 0;
    const chunks = [];
    req.on('data', function (c) {
      size += c.length;
      if (size > MAX_BODY) { rej(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', function () { res(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', rej);
  });
}
async function parseJson(req, res) {
  try {
    const raw = await readBody(req);
    return raw ? JSON.parse(raw) : {};
  } catch (e) {
    sendJson(res, 400, { error: 'Invalid JSON body' });
    return null;
  }
}
function sanitizeDB(b) {
  if (!b || typeof b !== 'object' || !Array.isArray(b.workouts)) return null;
  const workouts = b.workouts.slice(0, MAX_WORKOUTS).map(function (w) {
    if (!w || typeof w !== 'object' || typeof w.date !== 'string' || !Array.isArray(w.entries)) return null;
    return {
      date: w.date.slice(0, 10),
      entries: w.entries.slice(0, MAX_ENTRIES).map(function (e) {
        if (!e || typeof e !== 'object') return null;
        const out = {
          id: String(e.id || '').slice(0, 40),
          exercise: String(e.exercise || '').slice(0, 80),
          muscle: String(e.muscle || '').slice(0, 20),
          type: e.type === 'cardio' ? 'cardio' : 'strength',
          sets: Math.max(0, Math.min(99, Number(e.sets) || 0)),
          reps: Math.max(0, Math.min(999, Number(e.reps) || 0)),
          weight: Number(e.weight) > 0 ? Number(e.weight) : null,
          difficulty: ['easy', 'ok', 'hard'].includes(e.difficulty) ? e.difficulty : 'ok',
        };
        if (e.duration != null) out.duration = Number(e.duration) || 0;
        if (e.distance != null) out.distance = Number(e.distance) || 0;
        return out;
      }).filter(Boolean),
    };
  }).filter(Boolean);
  const s = b.settings && typeof b.settings === 'object' ? b.settings : {};
  const settings = {
    unit: s.unit === 'lb' ? 'lb' : 'kg',
    api: {
      url: String((s.api && s.api.url) || '').slice(0, 300),
      key: String((s.api && s.api.key) || '').slice(0, 300),
      model: String((s.api && s.api.model) || '').slice(0, 120),
    },
  };
  const plan = (b.plan && Array.isArray(b.plan.days)) ? b.plan : null;
  return { workouts: workouts, settings: settings, plan: plan };
}

/* ---------- API ---------- */
const KNOWN_API = { '/api/signup': 1, '/api/login': 1, '/api/logout': 1, '/api/me': 1, '/api/data': 1, '/api/health': 1 };
async function handleApi(req, res, pathname) {
  if (!KNOWN_API[pathname]) return sendJson(res, 404, { error: 'Unknown API path' });
  const ip = req.socket.remoteAddress || '?';
  if (req.method === 'POST' && pathname === '/api/signup') {
    const b = await parseJson(req, res); if (!b) return;
    const user = String(b.user || '').trim().toLowerCase();
    const pass = String(b.pass || '');
    if (!/^[a-z0-9_-]{2,30}$/.test(user)) return sendJson(res, 400, { error: 'Username must be 2–30 letters, numbers, - or _' });
    if (pass.length < 6 || pass.length > 200) return sendJson(res, 400, { error: 'Password must be at least 6 characters' });
    if (store.users[user]) return sendJson(res, 409, { error: 'That username is taken' });
    const salt = randomBytes(16).toString('hex');
    store.users[user] = { salt: salt, hash: hashPass(pass, salt), created: Date.now() };
    const token = newToken(user);
    persist();
    return sendJson(res, 200, { token: token, user: user });
  }
  if (req.method === 'POST' && pathname === '/api/login') {
    if (tooManyFails(ip)) return sendJson(res, 429, { error: 'Too many attempts — wait a minute' });
    const b = await parseJson(req, res); if (!b) return;
    const user = String(b.user || '').trim().toLowerCase();
    const pass = String(b.pass || '');
    const u = store.users[user];
    let ok = false;
    try { ok = !!u && timingSafeEqual(Buffer.from(u.hash, 'hex'), Buffer.from(hashPass(pass, u.salt), 'hex')); }
    catch (e) { ok = false; }
    if (!ok) { noteFail(ip); return sendJson(res, 401, { error: 'Wrong username or password' }); }
    fails.delete(ip);
    const token = newToken(user);
    persist();
    return sendJson(res, 200, { token: token, user: user });
  }
  if (req.method === 'POST' && pathname === '/api/logout') {
    const t = bearerToken(req);
    if (t && store.sessions[t]) { delete store.sessions[t]; persist(); }
    return sendJson(res, 200, { ok: true });
  }
  if (req.method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, { ok: true, service: 'gym-track', time: new Date().toISOString() });
  }
  const user = authUser(req);
  if (!user) return sendJson(res, 401, { error: 'Sign in first' });
  if (req.method === 'GET' && pathname === '/api/me') return sendJson(res, 200, { user: user });
  if (req.method === 'GET' && pathname === '/api/data') return sendJson(res, 200, { data: store.data[user] || null });
  if (req.method === 'PUT' && pathname === '/api/data') {
    const b = await parseJson(req, res); if (!b) return;
    const cleaned = sanitizeDB(b);
    if (!cleaned) return sendJson(res, 400, { error: 'Data shape not recognized' });
    store.data[user] = cleaned;
    persist();
    return sendJson(res, 200, { ok: true });
  }
  return sendJson(res, 404, { error: 'Unknown API path' }); // unreachable (KNOWN_API guard), kept for safety
}

/* ---------- server ---------- */
const server = createServer(async function (req, res) {
  let pathname = '/';
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
    decodeURIComponent(pathname);
  } catch (e) { return sendJson(res, 400, { error: 'Bad request' }); }
  try {
    if (pathname.startsWith('/api/')) return await handleApi(req, res, pathname);
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { Allow: 'GET, HEAD' }).end();
      return;
    }
    const file = await resolveFile(pathname);
    if (file) return sendStatic(req, res, file);
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }).end('Not Found');
  } catch (e) {
    console.error('request error:', e.message);
    if (!res.headersSent) sendJson(res, 500, { error: 'Server error' });
    else res.end();
  }
});
server.listen(port, '0.0.0.0', function () {
  console.log(`gymtrack server: serving ${root} · data in ${DATA_DIR} · on 0.0.0.0:${port}`);
});
process.on('SIGTERM', function () { flush(); process.exit(0); });
process.on('SIGINT', function () { flush(); process.exit(0); });
