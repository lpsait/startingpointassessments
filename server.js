'use strict';
/* Starting Point Assessments: standalone server.
   No npm packages needed. Needs Node 22.5 or newer. */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const SESSION_HOURS = +process.env.SESSION_HOURS || 10;
/* Works with a public/ folder, or with index.html and admin.html next to this file. */
const FLAT = !fs.existsSync(path.join(__dirname, 'public'));
const PUBLIC = FLAT ? __dirname : path.join(__dirname, 'public');
fs.mkdirSync(path.join(DATA_DIR, 'backups'), { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, 'assessments.sqlite'));
db.exec(`
PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, is_owner INTEGER DEFAULT 0, salt TEXT, hash TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS docs(coll TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, version INTEGER NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(coll,id));
CREATE TABLE IF NOT EXISTS audit(at INTEGER, who TEXT, what TEXT);
`);
const q = {
  userByEmail: db.prepare('SELECT * FROM users WHERE email=?'),
  userById: db.prepare('SELECT * FROM users WHERE id=?'),
  userCount: db.prepare('SELECT COUNT(*) n FROM users'),
  addUser: db.prepare('INSERT INTO users(id,email,name,is_owner,salt,hash,created) VALUES(?,?,?,?,?,?,?)'),
  setPw: db.prepare('UPDATE users SET salt=?,hash=? WHERE id=?'),
  allUsers: db.prepare('SELECT id,email,name,is_owner,created FROM users ORDER BY email'),
  delUser: db.prepare('DELETE FROM users WHERE id=? AND is_owner=0'),
  addSess: db.prepare('INSERT INTO sessions VALUES(?,?,?)'),
  getSess: db.prepare('SELECT * FROM sessions WHERE token=?'),
  delSess: db.prepare('DELETE FROM sessions WHERE token=?'),
  delUserSess: db.prepare('DELETE FROM sessions WHERE user_id=?'),
  purgeSess: db.prepare('DELETE FROM sessions WHERE expires<?'),
  getDoc: db.prepare('SELECT data,version FROM docs WHERE coll=? AND id=?'),
  listDocs: db.prepare('SELECT id,data FROM docs WHERE coll=?'),
  putDoc: db.prepare('INSERT INTO docs(coll,id,data,version,updated) VALUES(?,?,?,1,?) ON CONFLICT(coll,id) DO UPDATE SET data=excluded.data,version=version+1,updated=excluded.updated'),
  delDoc: db.prepare('DELETE FROM docs WHERE coll=? AND id=?'),
  audit: db.prepare('INSERT INTO audit VALUES(?,?,?)'),
};
const audit = (who, what) => { try { q.audit.run(Date.now(), who, what); } catch (e) {} };

/* ---------- setup key (stops a stranger claiming the owner account) ---------- */
const keyFile = path.join(DATA_DIR, 'setup-key.txt');
let SETUP_KEY = process.env.SETUP_KEY || '';
if (!SETUP_KEY && q.userCount.get().n === 0) {
  SETUP_KEY = fs.existsSync(keyFile) ? fs.readFileSync(keyFile, 'utf8').trim() : crypto.randomBytes(6).toString('hex');
  fs.writeFileSync(keyFile, SETUP_KEY);
  console.log('\n  First-time setup key: ' + SETUP_KEY + '\n  (also saved in ' + keyFile + ')\n');
}

/* ---------- passwords and sessions ---------- */
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 }).toString('base64');
const newSalt = () => crypto.randomBytes(16).toString('base64');
const okPw = (u, pw) => { if (!u || !u.hash) return false; const a = Buffer.from(hashPw(String(pw), u.salt)), b = Buffer.from(u.hash); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const validPw = pw => typeof pw === 'string' && pw.length >= 10 && pw.length <= 200;
const validEmail = e => typeof e === 'string' && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) && e.length < 200;
const cookieOf = req => { const m = /(?:^|;\s*)sp=([a-f0-9]{64})/.exec(req.headers.cookie || ''); return m && m[1]; };
function startSession(res, req, userId) {
  const tok = crypto.randomBytes(32).toString('hex');
  q.addSess.run(sha(tok), userId, Date.now() + SESSION_HOURS * 3600e3);
  const secure = (req.headers['x-forwarded-proto'] === 'https' || process.env.COOKIE_SECURE === '1') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sp=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_HOURS * 3600}${secure}`);
}
/* The people the Head of Department has listed as tutors in the app (access/tutors). */
function tutorList() { const r = q.getDoc.get('access', 'tutors'); if (!r) return []; try { return JSON.parse(r.data).list || []; } catch (e) { return []; } }
const isListed = email => tutorList().some(x => String(x.email || '').toLowerCase() === email);
/* Levels: 3 owner (Head of Department), 2 staff (listed tutor), 0 signed in but not listed. */
function userFrom(req) {
  const t = cookieOf(req); if (!t) return null;
  const s = q.getSess.get(sha(t)); if (!s || s.expires < Date.now()) return null;
  const u = q.userById.get(s.user_id); if (!u) return null;
  const level = u.is_owner ? 3 : (isListed(u.email) ? 2 : 0);
  return { id: u.id, email: u.email, name: u.name || '', owner: !!u.is_owner, level };
}

/* ---------- document rules (same as the Claude version) ---------- */
const RULES = { open: [0, 2], gate: [0, 3], groups: [2, 2], keys: [2, 2], marks: [2, 2], responses: [2, 2], access: [2, 3], hod: [3, 3], defs: [2, 2] };
const canRead = (u, c) => !!RULES[c] && u.level >= RULES[c][0];
const canWrite = (u, c) => !!RULES[c] && u.level >= RULES[c][1];

/* ---------- live updates ---------- */
const clients = new Set();
function announce(coll) { for (const c of clients) c.write('data: ' + coll + '\n\n'); }
setInterval(() => { for (const c of clients) c.write(': ping\n\n'); }, 25000).unref();

/* ---------- merge helper ---------- */
function merge(a, b) {
  for (const k of Object.keys(b)) {
    const v = b[k];
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (v.__delete__ === true) { delete a[k]; continue; }
      a[k] = merge(a[k] && typeof a[k] === 'object' && !Array.isArray(a[k]) ? a[k] : {}, v);
    } else a[k] = v;
  }
  return a;
}

/* ---------- http helpers ---------- */
const send = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(b); };
function body(req) {
  return new Promise((ok, no) => {
    let n = 0; const ch = [];
    req.on('data', d => { n += d.length; if (n > 2e6) { no(Object.assign(new Error('too big'), { code: 413 })); req.destroy(); } else ch.push(d); });
    req.on('end', () => { try { ok(ch.length ? JSON.parse(Buffer.concat(ch).toString('utf8')) : {}); } catch (e) { no(Object.assign(new Error('bad json'), { code: 400 })); } });
  });
}
const fails = new Map();
function throttled(key) { const f = fails.get(key); return f && f.n >= 5 && f.until > Date.now(); }
function fail(key) { const f = fails.get(key) || { n: 0, until: 0 }; f.n++; if (f.n >= 5) f.until = Date.now() + 15 * 60e3; fails.set(key, f); }
const ipOf = req => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const idOk = s => typeof s === 'string' && /^[A-Za-z0-9_\-]{1,80}$/.test(s);

/* ---------- static files ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const cache = new Map();
function staticFile(req, res, name) {
  let ent = cache.get(name);
  if (!ent) {
    if (FLAT && name !== 'index.html' && name !== 'admin.html') return false;
    const f = path.join(PUBLIC, name);
    if (!f.startsWith(PUBLIC) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) return false;
    const raw = fs.readFileSync(f);
    ent = { raw, gz: zlib.gzipSync(raw, { level: 6 }), type: TYPES[path.extname(f)] || 'application/octet-stream' };
    cache.set(name, ent);
  }
  const gz = /gzip/.test(req.headers['accept-encoding'] || '');
  res.writeHead(200, { 'Content-Type': ent.type, 'Cache-Control': 'no-cache', ...(gz ? { 'Content-Encoding': 'gzip' } : {}) });
  res.end(gz ? ent.gz : ent.raw);
  return true;
}

function backup() {
  try {
    const f = path.join(DATA_DIR, 'backups', 'assessments-' + new Date().toISOString().slice(0, 10) + '.sqlite');
    if (!fs.existsSync(f)) db.exec(`VACUUM INTO '${f.replace(/'/g, "''")}'`);
    const all = fs.readdirSync(path.join(DATA_DIR, 'backups')).filter(x => x.endsWith('.sqlite')).sort();
    all.slice(0, Math.max(0, all.length - 30)).forEach(x => fs.unlinkSync(path.join(DATA_DIR, 'backups', x)));
    return f;
  } catch (e) { console.error('backup failed', e.message); }
}
backup(); setInterval(backup, 6 * 3600e3).unref();
setInterval(() => q.purgeSess.run(Date.now()), 3600e3).unref();

/* ---------- routes ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.headers['x-forwarded-proto'] === 'https') res.setHeader('Strict-Transport-Security', 'max-age=31536000');

    if (!p.startsWith('/api/')) {
      if (p === '/healthz') { res.writeHead(200); return res.end('ok'); }
      if (p === '/' || p === '/index.html') return staticFile(req, res, 'index.html');
      if (p === '/admin') return staticFile(req, res, 'admin.html');
      if (staticFile(req, res, p.slice(1))) return;
      res.writeHead(404); return res.end('Not found');
    }
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.headers['x-requested-with'] !== 'sp') return send(res, 403, { error: 'Blocked' });
    const parts = p.split('/').slice(2).map(decodeURIComponent);
    const user = userFrom(req);

    if (parts[0] === 'session' && req.method === 'GET')
      return send(res, 200, { user: user && { id: user.id, email: user.email, name: user.name, owner: user.owner, edit: user.level >= 2 }, setup: q.userCount.get().n === 0 });

    if (parts[0] === 'setup' && req.method === 'POST') {
      const b = await body(req);
      if (q.userCount.get().n !== 0) return send(res, 409, { error: 'Already set up.' });
      if (String(b.key || '').trim() !== SETUP_KEY) return send(res, 403, { error: 'That setup key is not right.' });
      if (!validEmail(b.email) || !validPw(b.password)) return send(res, 400, { error: 'Enter a valid email and a password of at least 10 characters.' });
      const id = 'u_' + crypto.randomBytes(8).toString('hex'), salt = newSalt();
      q.addUser.run(id, b.email.trim().toLowerCase(), String(b.name || '').slice(0, 100), 1, salt, hashPw(b.password, salt), Date.now());
      audit(b.email, 'owner created'); startSession(res, req, id);
      return send(res, 200, { ok: true });
    }
    if (parts[0] === 'login' && req.method === 'POST') {
      const b = await body(req), email = String(b.email || '').trim().toLowerCase(), key = ipOf(req) + '|' + email;
      if (throttled(key)) return send(res, 429, { error: 'Too many tries. Wait 15 minutes and try again.' });
      const u = q.userByEmail.get(email);
      if (!okPw(u, b.password)) { fail(key); return send(res, 401, { error: 'Email or password not right.' }); }
      fails.delete(key); startSession(res, req, u.id); audit(email, 'login');
      return send(res, 200, { ok: true });
    }
    if (parts[0] === 'register' && req.method === 'POST') {
      const b = await body(req), email = String(b.email || '').trim().toLowerCase(), key = ipOf(req) + '|reg';
      if (throttled(key)) return send(res, 429, { error: 'Too many tries. Wait 15 minutes.' });
      if (!validEmail(email) || !validPw(b.password)) return send(res, 400, { error: 'Enter your work email and a password of at least 10 characters.' });
      if (!isListed(email)) { fail(key); return send(res, 403, { error: 'That email has not been added by your Head of Department yet.' }); }
      if (q.userByEmail.get(email)) return send(res, 409, { error: 'That email already has an account. Use Sign in.' });
      const id = 'u_' + crypto.randomBytes(8).toString('hex'), salt = newSalt();
      q.addUser.run(id, email, String(b.name || '').slice(0, 100), 0, salt, hashPw(b.password, salt), Date.now());
      audit(email, 'registered'); startSession(res, req, id);
      return send(res, 200, { ok: true });
    }
    if (parts[0] === 'logout' && req.method === 'POST') {
      const t = cookieOf(req); if (t) q.delSess.run(sha(t));
      res.setHeader('Set-Cookie', 'sp=; HttpOnly; Path=/; Max-Age=0'); return send(res, 200, { ok: true });
    }
    if (!user) return send(res, 401, { error: 'Sign in first.' });

    if (parts[0] === 'password' && req.method === 'POST') {
      const b = await body(req), u = q.userById.get(user.id);
      if (!okPw(u, b.old)) return send(res, 403, { error: 'Your current password is not right.' });
      if (!validPw(b.password)) return send(res, 400, { error: 'New password must be at least 10 characters.' });
      const salt = newSalt(); q.setPw.run(salt, hashPw(b.password, salt), u.id); audit(u.email, 'password changed');
      return send(res, 200, { ok: true });
    }

    if (parts[0] === 'events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
      res.write(': hello\n\n'); clients.add(res); req.on('close', () => clients.delete(res)); return;
    }

    if (parts[0] === 'coll' && req.method === 'GET') {
      const c = parts[1]; if (!canRead(user, c)) return send(res, 403, { error: 'Not allowed.' });
      return send(res, 200, { docs: q.listDocs.all(c).map(r => ({ id: r.id, data: JSON.parse(r.data) })) });
    }
    if (parts[0] === 'doc') {
      const [, c, id] = parts; if (!idOk(c) || !idOk(id)) return send(res, 400, { error: 'Bad path.' });
      if (req.method === 'GET') {
        if (!canRead(user, c)) return send(res, 403, { error: 'Not allowed.' });
        const r = q.getDoc.get(c, id); return send(res, 200, r ? { exists: true, data: JSON.parse(r.data), version: r.version } : { exists: false });
      }
      if (!canWrite(user, c)) return send(res, 403, { error: 'Not allowed.' });
      if (req.method === 'PUT' || req.method === 'PATCH') {
        const b = await body(req); if (!b.data || typeof b.data !== 'object' || Array.isArray(b.data)) return send(res, 400, { error: 'Bad data.' });
        let out = b.data;
        if (req.method === 'PATCH') {
          const r = q.getDoc.get(c, id); if (!r) return send(res, 404, { code: 'invalid_argument', error: 'Missing.' });
          out = merge(JSON.parse(r.data), b.data);
        }
        const s = JSON.stringify(out); if (s.length > 900000) return send(res, 413, { error: 'Too large.' });
        q.putDoc.run(c, id, s, Date.now());
        if (c !== 'marks' && c !== 'responses') audit(user.email, req.method + ' ' + c + '/' + id);
        announce(c); return send(res, 200, { ok: true });
      }
      if (req.method === 'DELETE') { q.delDoc.run(c, id); audit(user.email, 'DELETE ' + c + '/' + id); announce(c); return send(res, 200, { ok: true }); }
    }

    /* Owner tools */
    if (parts[0] === 'admin') {
      if (!user.owner) return send(res, 403, { error: 'Head of Department only.' });
      if (parts[1] === 'users' && req.method === 'GET') return send(res, 200, { users: q.allUsers.all().map(u => ({ ...u, listed: u.is_owner ? true : isListed(u.email) })) });
      if (parts[1] === 'reset' && req.method === 'POST') {
        const b = await body(req), u = q.userByEmail.get(String(b.email || '').toLowerCase());
        if (!u) return send(res, 404, { error: 'No account with that email.' });
        if (!validPw(b.password)) return send(res, 400, { error: 'Password must be at least 10 characters.' });
        const salt = newSalt(); q.setPw.run(salt, hashPw(b.password, salt), u.id); q.delUserSess.run(u.id);
        audit(user.email, 'reset password for ' + u.email); return send(res, 200, { ok: true });
      }
      if (parts[1] === 'remove' && req.method === 'POST') {
        const b = await body(req), u = q.userByEmail.get(String(b.email || '').toLowerCase());
        if (!u || u.is_owner) return send(res, 400, { error: 'Cannot remove that account.' });
        q.delUserSess.run(u.id); q.delUser.run(u.id); audit(user.email, 'removed ' + u.email); return send(res, 200, { ok: true });
      }
      if (parts[1] === 'reset-dashboard' && req.method === 'POST') { q.delDoc.run('hod', 'config'); audit(user.email, 'reset dashboard password'); announce('hod'); return send(res, 200, { ok: true }); }
      if (parts[1] === 'backup' && req.method === 'GET') {
        const f = backup(); if (!f) return send(res, 500, { error: 'Backup failed.' });
        const tmp = path.join(DATA_DIR, 'backups', 'download-' + Date.now() + '.sqlite'); db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
        const buf = fs.readFileSync(tmp); fs.unlinkSync(tmp);
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="assessments-backup-' + new Date().toISOString().slice(0, 10) + '.sqlite"' });
        audit(user.email, 'downloaded backup'); return res.end(buf);
      }
      if (parts[1] === 'export' && req.method === 'GET') {
        const out = {}; for (const c of Object.keys(RULES)) out[c] = Object.fromEntries(q.listDocs.all(c).map(r => [r.id, JSON.parse(r.data)]));
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="assessments-export-' + new Date().toISOString().slice(0, 10) + '.json"' });
        audit(user.email, 'downloaded export'); return res.end(JSON.stringify(out));
      }
      if (parts[1] === 'import' && req.method === 'POST') {
        const b = await body(req); let n = 0;
        db.exec('BEGIN'); try { for (const c of Object.keys(RULES)) for (const [id, d] of Object.entries(b[c] || {})) if (idOk(id)) { q.putDoc.run(c, id, JSON.stringify(d), Date.now()); n++; } db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; }
        audit(user.email, 'imported ' + n + ' documents'); for (const c of Object.keys(RULES)) announce(c); return send(res, 200, { ok: true, imported: n });
      }
    }
    return send(res, 404, { error: 'Not found.' });
  } catch (e) {
    if (!res.headersSent) send(res, e.code === 413 || e.code === 400 ? e.code : 500, { error: e.code === 413 ? 'Too large.' : e.code === 400 ? 'Bad request.' : 'Server error.' });
    if (!e.code || typeof e.code === 'string') console.error(e);
  }
});
server.listen(PORT, () => console.log('Starting Point Assessments running on port ' + PORT));
module.exports = { server, db };
