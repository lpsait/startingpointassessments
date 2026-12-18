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
/* Programme Directors (access/pds): each has a list of curriculum areas. They are staff too, and can monitor the areas listed for them. */
function pdList() { const r = q.getDoc.get('access', 'pds'); if (!r) return []; try { return JSON.parse(r.data).list || []; } catch (e) { return []; } }
const pdAreasOf = email => { const x = pdList().find(p => String(p.email || '').toLowerCase() === email); return x ? (Array.isArray(x.areas) ? x.areas.map(String) : []) : null; };
/* Senior Leaders (access/sls): read-only view of the whole department, with learner names hidden. Not staff: no tutor tools. */
function slList() { const r = q.getDoc.get('access', 'sls'); if (!r) return []; try { return JSON.parse(r.data).list || []; } catch (e) { return []; } }
/* A tutor's departments, ticked by the Head of Department (access/tutors entry .areas). null when none have been set. */
const tutorAreasOf = email => { const x = tutorList().find(t => String(t.email || '').toLowerCase() === email); return x && Array.isArray(x.areas) && x.areas.length ? x.areas.map(String) : null; };
const isLeader = email => slList().some(x => String(x.email || '').toLowerCase() === email);
const LEADER_READ = new Set(['groups', 'defs', 'marks']);
function leaderDocs(c, docs) {
  if (c === 'groups') return docs.map(d => { const o = { ...d.data }; delete o.tutorEmail; return { id: d.id, data: o }; });
  if (c === 'marks') return docs; // Senior Leaders see learner names (Head of Department's decision)
  return docs;
}
const isListed = email => tutorList().some(x => String(x.email || '').toLowerCase() === email) || pdList().some(x => String(x.email || '').toLowerCase() === email);
/* Levels: 3 owner (Head of Department), 2 staff (listed tutor), 0 signed in but not listed. */
function userFrom(req) {
  const t = cookieOf(req); if (!t) return null;
  const s = q.getSess.get(sha(t)); if (!s || s.expires < Date.now()) return null;
  const u = q.userById.get(s.user_id); if (!u) return null;
  const level = u.is_owner ? 3 : (isListed(u.email) ? 2 : 0);
  return { id: u.id, email: u.email, name: u.name || '', owner: !!u.is_owner, level, pd: u.is_owner ? null : pdAreasOf(u.email), areas: u.is_owner ? null : tutorAreasOf(u.email), sl: !u.is_owner && level < 2 && isLeader(u.email) };
}

/* ---------- document rules (same as the Claude version) ---------- */
const RULES = { open: [0, 2], gate: [0, 3], groups: [2, 2], keys: [2, 2], marks: [2, 2], responses: [2, 2], access: [2, 3], hod: [3, 3], defs: [2, 2], sits: [2, 2] };
const canRead = (u, c) => !!RULES[c] && u.level >= RULES[c][0];
const canWrite = (u, c) => !!RULES[c] && u.level >= RULES[c][1];

/* ---------- who may see and change a group's learners ----------
   Marks, responses and sittings belong to a group. The Head of Department sees every group. A tutor sees only groups
   assigned to them. A Programme Director also sees every group in their listed areas (read only). */
const SCOPED = { marks: 'groupId', responses: 'groupId', sits: 'id' };
const lc = v => String(v || '').toLowerCase();
function groupDoc(gid) { const r = q.getDoc.get('groups', String(gid)); if (!r) return null; try { return JSON.parse(r.data); } catch (e) { return null; } }
const ownGroup = (u, g) => !!g && (u.owner || (!!g.tutorEmail && lc(g.tutorEmail) === u.email));
const seeGroup = (u, g) => ownGroup(u, g) || (!!g && !!u.pd && u.pd.includes(String(g.area)));
function scopeGid(c, id, data) { return SCOPED[c] === 'id' ? id : (data && data.groupId); }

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
function body(req, limit) {
  return new Promise((ok, no) => {
    let n = 0; const ch = [];
    req.on('data', d => { n += d.length; if (n > (limit || 2e6)) { no(Object.assign(new Error('too big'), { code: 413 })); req.destroy(); } else ch.push(d); });
    req.on('end', () => { try { ok(ch.length ? JSON.parse(Buffer.concat(ch).toString('utf8')) : {}); } catch (e) { no(Object.assign(new Error('bad json'), { code: 400 })); } });
  });
}
const fails = new Map();
function throttled(key, max = 5) { const f = fails.get(key); return !!f && f.n >= max && f.until > Date.now(); }
function fail(key, max = 5) { const now = Date.now(); let f = fails.get(key); if (!f || (f.until && f.until <= now) || (!f.until && now - f.t0 >= 15 * 60e3)) f = { n: 0, until: 0, t0: now }; f.n++; if (f.n >= max) f.until = now + 15 * 60e3; fails.set(key, f); if (fails.size > 5000) for (const [k, v] of fails) if ((v.until || v.t0 + 15 * 60e3) <= now) fails.delete(k); }
const HOPS = Math.max(1, +process.env.TRUST_PROXY_HOPS || 1);
const ipOf = req => { const x = String(req.headers['x-forwarded-for'] || '').split(',').map(v => v.trim()).filter(Boolean); return x.length ? x[Math.max(0, x.length - HOPS)] : (req.socket.remoteAddress || ''); };
const idOk = s => typeof s === 'string' && /^[A-Za-z0-9_\-]{1,80}$/.test(s);

/* ---------- static files ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const cache = new Map();
function staticFile(req, res, name) {
  let ent = cache.get(name);
  if (!ent) {
    if (FLAT && name !== 'index.html' && name !== 'admin.html' && name !== 'sit.html') return false;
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


/* =====================================================================
   Scheme of work -> 20 draft questions (needs ANTHROPIC_API_KEY)
   ===================================================================== */
const AI_KEY = process.env.ANTHROPIC_API_KEY || '';
const AI_MODEL = process.env.AI_MODEL || 'claude-sonnet-5-5';
const AI_TIMEOUT = +process.env.AI_TIMEOUT_MS || 150000;
const AI_URL = (process.env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com') + '/v1/messages';
const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

/* Minimal zip reader (docx, xlsx and pptx are zip files). No packages needed. */
function unzipSome(buf, want) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--;
  if (e < 0) throw new Error('not a zip');
  const n = buf.readUInt16LE(e + 10); let p = buf.readUInt32LE(e + 16), total = 0; const out = {};
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), nl = buf.readUInt16LE(p + 28), el = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), lho = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nl);
    if (want(name)) {
      const ds = lho + 30 + buf.readUInt16LE(lho + 26) + buf.readUInt16LE(lho + 28), data = buf.subarray(ds, ds + csize);
      const raw = method === 0 ? data : zlib.inflateRawSync(data, { maxOutputLength: 30e6 });
      total += raw.length; if (total > 60e6) throw new Error('too big');
      out[name] = raw.toString('utf8');
    }
    p += 46 + nl + el + cl;
  }
  return out;
}
const unxml = t => t.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (m, d) => String.fromCodePoint(+d)).replace(/&#x([0-9a-f]+);/gi, (m, d) => String.fromCodePoint(parseInt(d, 16))).replace(/&amp;/g, '&');
function docxText(buf) {
  const f = unzipSome(buf, n => /^word\/(document|header\d*|footer\d*)\.xml$/.test(n)), x = f['word/document.xml'];
  if (!x) throw new Error('no text');
  return unxml(x.replace(/<w:tab\/>/g, '\t').replace(/<\/w:tc>/g, ' | ').replace(/<\/w:p>/g, '\n').replace(/<[^>]+>/g, ''));
}
function pptxText(buf) {
  const f = unzipSome(buf, n => /^ppt\/(slides\/slide\d+|notesSlides\/notesSlide\d+)\.xml$/.test(n));
  const names = Object.keys(f).sort((a, b) => (parseInt(a.replace(/\D+/g, '')) || 0) - (parseInt(b.replace(/\D+/g, '')) || 0));
  return names.map(n => unxml(f[n].replace(/<\/a:p>/g, '\n').replace(/<[^>]+>/g, ''))).join('\n\n');
}
function xlsxText(buf) {
  const f = unzipSome(buf, n => n === 'xl/sharedStrings.xml' || /^xl\/worksheets\/sheet\d+\.xml$/.test(n) || n === 'xl/workbook.xml');
  const ss = []; (f['xl/sharedStrings.xml'] || '').replace(/<si[ >][\s\S]*?<\/si>/g, m => { ss.push(unxml((m.match(/<t[^>]*>([\s\S]*?)<\/t>/g) || []).map(t => t.replace(/<[^>]+>/g, '')).join(''))); return m; });
  const sheets = Object.keys(f).filter(n => n.startsWith('xl/worksheets/')).sort((a, b) => (parseInt(a.replace(/\D+/g, '')) || 0) - (parseInt(b.replace(/\D+/g, '')) || 0));
  return sheets.map((n, si) => 'Sheet ' + (si + 1) + '\n' + (f[n].match(/<row[ >][\s\S]*?<\/row>/g) || []).map(r => (r.match(/<c [\s\S]*?(<\/c>|\/>)/g) || []).map(c => {
    const t = /t="(\w+)"/.exec(c), v = /<v>([\s\S]*?)<\/v>/.exec(c);
    if (t && t[1] === 's' && v) return ss[+v[1]] || '';
    if (t && t[1] === 'inlineStr') return unxml((c.match(/<t[^>]*>([\s\S]*?)<\/t>/) || [, ''])[1]);
    return v ? unxml(v[1]) : '';
  }).join('\t')).filter(r => r.replace(/\t/g, '').trim()).join('\n')).join('\n\n');
}
function readScheme(file) {
  const name = String(file.name || '').toLowerCase(), buf = Buffer.from(String(file.data || ''), 'base64');
  if (!buf.length) throw Object.assign(new Error('That file looks empty.'), { plain: true });
  if (name.endsWith('.pdf')) return { pdf: buf };
  try {
    if (name.endsWith('.docx')) return { text: docxText(buf) };
    if (name.endsWith('.pptx')) return { text: pptxText(buf) };
    if (name.endsWith('.xlsx')) return { text: xlsxText(buf) };
    if (name.endsWith('.txt') || name.endsWith('.md') || name.endsWith('.csv')) return { text: buf.toString('utf8') };
  } catch (e) { throw Object.assign(new Error('Could not read that file. Save it as a .docx, .xlsx or .pdf and try again, or paste the text in.'), { plain: true }); }
  throw Object.assign(new Error('That file type is not supported. Use .docx, .xlsx, .pptx, .pdf or .txt, or paste the text in.'), { plain: true });
}
const GEN_TOOL = {
  name: 'save_assessment',
  description: 'Save the practice assessment: four themes drawn from the scheme of work, five multiple choice questions each.',
  input_schema: {
    type: 'object', required: ['title', 'themes', 'covers'],
    properties: {
      title: { type: 'string', description: 'Short assessment title, e.g. "Engine systems: Autumn 1 practice assessment". Include the term name if one was given.' },
      covers: { type: 'string', description: 'Which part of the scheme you used, e.g. "Weeks 1 to 7: units 1 and 2". Under 150 characters.' },
      notes: { type: 'string', description: 'Only if needed: anything the tutor should check, e.g. the scheme has no dates or week numbers so you could not tell which content falls in the period. Otherwise leave empty. Under 250 characters.' },
      themes: {
        type: 'array', minItems: 4, maxItems: 4,
        items: {
          type: 'object', required: ['aim', 'questions'],
          properties: {
            aim: { type: 'string', description: 'The learning aim or theme this part covers, in the scheme\'s own words where possible, under 60 characters' },
            questions: {
              type: 'array', minItems: 5, maxItems: 5,
              items: {
                type: 'object', required: ['stem', 'options', 'correct', 'link'],
                properties: {
                  stem: { type: 'string' },
                  options: { type: 'array', minItems: 4, maxItems: 4, items: { type: 'string' } },
                  correct: { type: 'integer', minimum: 0, maximum: 3, description: 'Index (0 to 3) of the one correct option' },
                  link: { type: 'string', description: 'Which topic, week, unit or learning outcome in the scheme this question checks, under 100 characters' }
                }
              }
            }
          }
        }
      }
    }
  }
};
const GEN_SYSTEM = `You write practice assessments for a UK further education college (vocational courses: construction, engineering, automotive). A tutor has given you a scheme of work or scheme of learning for a term. Write exactly 20 multiple choice questions that check learners' understanding of that term's learning aims.

Rules:
- Group the term's learning aims into exactly four themes of five questions each. If the scheme lists more than four aims, combine related ones. If fewer, split sensibly. Use the scheme's own wording for theme names where you can.
- Cover the whole assessment period. Spread questions across the themes and across the scheme's units or weeks, so no important aim is missed.
- If the tutor gives an assessment period (dates and/or scheme weeks), write questions ONLY from content the scheme timetables inside that period, matching by date or by week number. Do not use content from earlier or later periods. If you cannot tell which content falls in the period (the scheme has no dates or week numbers), use the whole scheme or the focus the tutor gave, and say so in "notes".
- Test understanding and application, not trivia. Use short workshop or site scenarios where they fit. Include some questions on safe working and some on simple calculations if the scheme contains them.
- Pitch the wording to the course level the tutor gives. Use plain UK English. Short sentences. No jargon the learners have not met in the scheme.
- Each question has exactly four options and exactly one correct answer. Make wrong options believable (common misconceptions), similar in length and style to the right one. Never use "all of the above", "none of the above" or "both".
- Each question must make sense on its own, without the scheme in front of the learner. Do not refer to "the scheme", "the module" or "the document".
- Only use facts that are in the scheme or are standard accepted knowledge for the subject. Do not invent standards, figures, regulation numbers or part numbers. If you are unsure of a fact, choose a different question.
- Do not include any learner or staff names.
- In "link", say which topic, week or learning outcome from the scheme each question checks, so the tutor can trace it.
Call save_assessment once with the result.`;
async function askClaude(content, o = {}) {
  const tool = o.tool || GEN_TOOL, system = o.system || GEN_SYSTEM, accept = o.accept || (i => i && i.themes), maxTok = o.maxTok || 12000, again = o.again || 'Now call save_assessment with the four themes and twenty questions.', total = o.timeout || AI_TIMEOUT;
  /* This model does not accept a forced tool choice, so ask for the tool and retry once if it answers in plain text. */
  let messages = [{ role: 'user', content }];
  const deadline = Date.now() + total;
  for (let attempt = 0; attempt < 2; attempt++) {
    const left = deadline - Date.now(); if (left < 5000) break;
    const r = await fetch(AI_URL, {
      method: 'POST', signal: AbortSignal.timeout(left),
      headers: { 'content-type': 'application/json', 'x-api-key': AI_KEY, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({ model: AI_MODEL, max_tokens: maxTok, system, tools: [tool], tool_choice: { type: 'auto' }, messages })
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { console.error('AI error', r.status, JSON.stringify(j).slice(0, 400)); throw Object.assign(new Error(r.status === 401 ? 'The AI key is not accepted. Ask the Head of Department to check it.' : r.status === 429 ? 'The AI service is busy or the spending limit has been reached. Try again in a minute.' : 'The AI service could not make the questions just now. Try again.'), { plain: true }); }
    const t = (j.content || []).find(c => c.type === 'tool_use' && c.name === tool.name);
    if (t && typeof t.input === 'string') { try { t.input = JSON.parse(t.input); } catch (e) {} }
    if (t && accept(t.input)) return t.input;
    console.error('AI gave no tool call', j.stop_reason);
    messages = messages.concat([{ role: 'assistant', content: j.content && j.content.length ? j.content : [{ type: 'text', text: '...' }] }, { role: 'user', content: again }]);
  }
  throw Object.assign(new Error(Date.now() >= deadline - 5000 ? 'The AI took too long. Try again, or use a shorter scheme of work.' : 'The AI did not return questions. Try again.'), { plain: true });
}
const VERIFY_TOOL = { name: 'answer_all', description: 'Record the answer you believe is correct for every question, in order.',
  input_schema: { type: 'object', required: ['answers'], properties: { answers: { type: 'array', minItems: 20, maxItems: 20, items: { type: 'string', enum: ['a', 'b', 'c', 'd'] }, description: 'One letter per question, in the order given.' } } } };
const VERIFY_SYSTEM = `You are a subject expert checking a practice assessment. Using the scheme of work supplied and your own subject knowledge, choose the single best answer to every question. You are not told which answers the author intended. Be careful and literal: pick what is actually correct. Call answer_all once with one letter per question in order.`;
/* A second, independent AI pass: answer every question blind and flag any where it disagrees with the key. Never blocks generation. */
async function checkKeys(content, def) {
  const qs = def.parts.flatMap(p => p.qs), L = 'abcd';
  const list = qs.map((x, i) => (i + 1) + '. ' + x.t + '\n' + x.opts.map((o, j) => '   (' + L[j] + ') ' + o).join('\n')).join('\n\n');
  const r = await askClaude(content.concat([{ type: 'text', text: 'Here are the ' + qs.length + ' questions to answer:\n\n' + list }]), { tool: VERIFY_TOOL, system: VERIFY_SYSTEM, accept: i => i && Array.isArray(i.answers) && i.answers.length === qs.length, maxTok: 1500, again: 'Now call answer_all with one letter per question.', timeout: 60000 });
  let flagged = 0; qs.forEach((x, i) => { if (String(r.answers[i]).toLowerCase() !== x.kl) { x.flag = true; flagged++; } });
  return flagged;
}
function cleanGen(inp, meta) {
  const th = inp && inp.themes; if (!Array.isArray(th) || th.length !== 4) throw Object.assign(new Error('The AI returned the wrong number of themes. Try again.'), { plain: true });
  const str = (x, n) => String(x == null ? '' : x).replace(/\s+/g, ' ').trim().slice(0, n);
  const parts = th.map((t, pi) => {
    if (!t || !Array.isArray(t.questions) || t.questions.length !== 5) throw Object.assign(new Error('The AI returned the wrong number of questions. Try again.'), { plain: true });
    return {
      c: LETTERS[pi], l: str(t.aim, 60) || ('Theme ' + (pi + 1)),
      qs: t.questions.map(x => {
        const o = (x.options || []).map(v => str(v, 200));
        if (o.length !== 4 || o.some(v => !v) || !Number.isInteger(x.correct) || x.correct < 0 || x.correct > 3 || !str(x.stem, 500)) throw Object.assign(new Error('One question came back incomplete. Try again.'), { plain: true });
        const right = o[x.correct], idx = o.map((v, i) => i);
        for (let i = idx.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [idx[i], idx[j]] = [idx[j], idx[i]]; }   /* shuffle so the right answer is not always in the same place */
        const opts = idx.map(i => o[i]);
        return { t: str(x.stem, 500), ty: 'mc', opts, kl: 'abcd'[opts.indexOf(right)], link: str(x.link, 120) };
      })
    };
  });
  return { name: str(meta.name || inp.title, 120) || 'Practice assessment', desc: str(meta.level, 120), parts, status: 'draft', gen: { file: meta.file, at: Date.now(), model: AI_MODEL, by: meta.by, period: meta.period || '', covers: str(inp.covers, 150), notes: str(inp.notes, 250) } };
}

const isoDay = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s + 'T00:00:00Z'));
const longDay = s => new Date(s + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
function periodText(b) { /* turns the term and week 1 date into plain words for the AI, or '' */
  const t = b.term; if (!t || !isoDay(t.start) || !isoDay(t.end) || t.end < t.start) return { text: '', label: '' };
  const label = String(t.name || 'Term').slice(0, 60) + ' (' + longDay(t.start) + ' to ' + longDay(t.end) + ')';
  let text = 'Assessment period: ' + label + '.';
  if (isoDay(b.week1)) {
    const day = 864e5, w = d => Math.floor((Date.parse(d + 'T00:00:00Z') - Date.parse(b.week1 + 'T00:00:00Z')) / (7 * day)) + 1;
    const a = Math.max(1, w(t.start)), z = Math.max(a, w(t.end));
    text += ' The scheme\'s Week 1 begins on ' + longDay(b.week1) + ', so this period covers scheme weeks ' + a + ' to ' + z + '.';
  }
  return { text, label };
}
const genUse = new Map();
function genAllowed(email) { const h = genUse.get(email) || []; const now = Date.now(), recent = h.filter(t => now - t < 3600e3); genUse.set(email, recent); return recent.length < 15; }

/* =====================================================================
   Online sitting: class code, no learner accounts, marks itself
   ===================================================================== */
const CODE_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const sitDoc = gid => { const r = q.getDoc.get('sits', gid); return r ? JSON.parse(r.data) : null; };
const getJ = (c, id) => { const r = q.getDoc.get(c, id); return r ? JSON.parse(r.data) : null; };
const SIT_HOURS = 12;
function findSit(code) {
  code = String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); if (code.length < 6) return null;
  for (const r of q.listDocs.all('sits')) { let d; try { d = JSON.parse(r.data); } catch (e) { continue; } if (d.open && d.code === code && Date.now() - d.at < SIT_HOURS * 3600e3) return { gid: r.id, s: d }; }
  return null;
}
const sitBlock = def => { /* why this assessment cannot be sat online, or null */
  if (!def || !Array.isArray(def.parts) || !def.parts.length) return 'This assessment has no questions.';
  if (def.status === 'draft') return 'The questions have not been approved yet. Open the assessment, check the questions and tick the approval box, then save.';
  for (let pi = 0; pi < def.parts.length; pi++) { const p = def.parts[pi]; if (!Array.isArray(p.qs) || !p.qs.length) return 'Part ' + (p.c || LETTERS[pi]) + ' has no questions.';
    for (let i = 0; i < p.qs.length; i++) { const x = p.qs[i], lab = (p.c || LETTERS[pi]) + (i + 1);
      if (x.ty !== 'mc' && x.ty !== 'num') return 'Online sitting only works when every question is multiple choice or a number answer. Question ' + lab + ' is written or practical.';
      if (!String(x.t || '').trim()) return 'Question ' + lab + ' has no question text.';
      if (x.ty === 'mc') {
        const o = Array.isArray(x.opts) ? x.opts.map(v => String(v == null ? '' : v).trim()) : [];
        if (o.length < 2 || o.length > 6 || o.some(v => !v)) return 'Question ' + lab + ' needs 2 to 6 answer options, none of them blank.';
        if (new Set(o.map(v => v.toLowerCase())).size !== o.length) return 'Question ' + lab + ' has two answer options with the same wording. Change one so only one is right.';
        if (!/^[a-f]$/.test(x.kl || '') || 'abcdef'.indexOf(x.kl) >= o.length) return 'Question ' + lab + ' has no correct answer chosen.';
      } else if (typeof x.n !== 'number' || !isFinite(x.n)) return 'Question ' + lab + ' has no correct number set.';
    } }
  return null;
};
const paperFor = def => def.parts.map((p, pi) => ({ c: p.c || LETTERS[pi], l: p.l || '', note: p.note || '', items: p.qs.map(x => x.ty === 'mc' ? { t: x.t, ty: 'mc', opts: (x.opts || []).map((o, j) => '(' + LETTERS[j].toLowerCase() + ') ' + o) } : { t: x.t, ty: 'num' }) }));
const parseNumber = s => { const m = String(s || '').replace(/,/g, '').match(/-?\d*\.?\d+/); return m ? parseFloat(m[0]) : null; };
function scoreItem(x, ans) {
  if (x.ty === 'mc') return ans && ans === x.kl ? 1 : 0;
  const n = parseNumber(ans), tol = (x.tol == null ? 0.5 : x.tol) / 100;
  return n != null && Math.abs(n - x.n) <= Math.max(1e-9, Math.abs(x.n) * tol) ? 1 : 0;
}
const nameKey = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9 ]/g, ' ').split(/\s+/).filter(Boolean).sort().join(' ');
const sitFails = new Map(), SIT_MAX = 60, WIN = 15 * 60e3; /* wrong codes allowed per network in any 15 minutes */
const sitLocked = ip => { const f = sitFails.get(ip); return !!f && f.n >= SIT_MAX && Date.now() - f.t0 < WIN; };
const sitFail = ip => { const now = Date.now(); let f = sitFails.get(ip); if (!f || now - f.t0 >= WIN) f = { n: 0, t0: now }; f.n++; sitFails.set(ip, f); if (sitFails.size > 5000) for (const [k, v] of sitFails) if (now - v.t0 >= WIN) sitFails.delete(k); };
const completeFor = (m, def) => !!m && def.parts.every((p, pi) => { const a = m[p.c || LETTERS[pi]]; return Array.isArray(a) && a.length === p.qs.length && a.every(v => v === 0 || v === 1); });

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
      if (p === '/sit') { if (staticFile(req, res, 'sit.html')) return; res.writeHead(404); return res.end('Not found'); }
      if (staticFile(req, res, p.slice(1))) return;
      res.writeHead(404); return res.end('Not found');
    }
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.headers['x-requested-with'] !== 'sp') return send(res, 403, { error: 'Blocked' });
    const parts = p.split('/').slice(2).map(decodeURIComponent);
    const user = userFrom(req);

    if (parts[0] === 'session' && req.method === 'GET')
      return send(res, 200, { user: user && { id: user.id, email: user.email, name: user.name, owner: user.owner, edit: user.level >= 2, pd: user.pd, areas: user.areas, sl: user.sl }, setup: q.userCount.get().n === 0, ai: !!AI_KEY });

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
      if (throttled(key, 15)) return send(res, 429, { error: 'Too many tries. Wait 15 minutes.' });
      if (!validEmail(email) || !validPw(b.password)) return send(res, 400, { error: 'Enter your work email and a password of at least 10 characters.' });
      if (!isListed(email) && !isLeader(email)) { fail(key, 15); return send(res, 403, { error: 'That email has not been added by your Head of Department yet.' }); }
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

    /* ----- public: learners sitting an assessment with a class code (no account) ----- */
    if (parts[0] === 'sit' && req.method === 'POST') {
      const ip = ipOf(req); if (sitLocked(ip)) return send(res, 429, { error: 'Too many wrong codes from this network. Wait 15 minutes, or ask your tutor.' });
      const b = await body(req), hit = findSit(b.code);
      if (!hit) { sitFail(ip); return send(res, 404, { error: 'That code is not open. Check it with your tutor.' }); }
      const g = getJ('groups', hit.gid), def = hit.s.snap || (g && g.def && getJ('defs', g.def));
      if (!g || sitBlock(def)) return send(res, 409, { error: 'This assessment is not ready. Tell your tutor.' });
      if (parts[1] === 'open') return send(res, 200, { ok: true, title: def.name, group: g.name, sitting: hit.s.ph, parts: paperFor(def) });
      if (parts[1] === 'submit') {
        const name = String(b.name || '').replace(/\s+/g, ' ').trim().slice(0, 80);
        if (name.length < 2) return send(res, 400, { error: 'Please enter your full name.' });
        const ph = hit.s.ph === 'end' ? 'end' : 'start', area = g.area || '';
        const marksAll = q.listDocs.all('marks').map(r => ({ id: r.id, d: JSON.parse(r.data) })).filter(r => r.d.groupId === hit.gid);
        const k = nameKey(name), roster = marksAll.filter(r => !r.id.startsWith('w_'));
        let mine = roster.find(r => nameKey(r.d.name) === k) || marksAll.find(r => nameKey(r.d.name) === k);
        if (!mine && roster.length) return send(res, 404, { error: 'We could not find that name on your class list. Check the spelling, or ask your tutor.' });
        if (mine && completeFor(mine.d[ph], def)) return send(res, 409, { error: 'Answers for this name are already in. If you need to sit it again, ask your tutor.' });
        const ans = {}, rec = { at: Date.now(), auto: true }, got = [];
        def.parts.forEach((p, pi) => {
          const c = p.c || LETTERS[pi], a = Array.isArray((b.answers || {})[c]) ? b.answers[c] : [];
          ans[c] = p.qs.map((x, i) => { const v = String(a[i] == null ? '' : a[i]).slice(0, 40).trim(); return x.ty === 'mc' ? (/^[a-f]$/.test(v) ? v : '') : v; });
          rec[c] = p.qs.map((x, i) => scoreItem(x, ans[c][i])); got.push({ l: p.l || ('Part ' + c), got: rec[c].reduce((m, v) => m + v, 0), n: p.qs.length });
        });
        const id = mine ? mine.id : 'w_' + crypto.randomBytes(8).toString('hex'), nm = mine ? mine.d.name : name;
        const rr = getJ('responses', id) || {}, rd = merge(rr, { name: nm, groupId: hit.gid, area, [ph]: { at: Date.now(), answers: ans, online: true } });
        const mm = merge(mine ? mine.d : {}, { name: nm, groupId: hit.gid, area, [ph]: rec });
        db.exec('BEGIN'); try { q.putDoc.run('responses', id, JSON.stringify(rd), Date.now()); q.putDoc.run('marks', id, JSON.stringify(mm), Date.now()); db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; }
        announce('responses'); announce('marks');
        return send(res, 200, { ok: true, name: nm, score: got.reduce((m, x) => m + x.got, 0), total: got.reduce((m, x) => m + x.n, 0), parts: got });
      }
      return send(res, 404, { error: 'Not found.' });
    }
    if (!user) return send(res, 401, { error: 'Sign in first.' });

    if (parts[0] === 'password' && req.method === 'POST') {
      const b = await body(req), u = q.userById.get(user.id);
      if (!okPw(u, b.old)) return send(res, 403, { error: 'Your current password is not right.' });
      if (!validPw(b.password)) return send(res, 400, { error: 'New password must be at least 10 characters.' });
      const salt = newSalt(); q.setPw.run(salt, hashPw(b.password, salt), u.id); audit(u.email, 'password changed');
      return send(res, 200, { ok: true });
    }


    /* ----- staff: open and close a sitting; generate questions from a scheme of work ----- */
    if (parts[0] === 'sitting' && req.method === 'POST') {
      if (user.level < 2) return send(res, 403, { error: 'Not allowed.' });
      const b = await body(req), g = getJ('groups', String(b.gid || ''));
      if (!g || !(user.owner || g.tutorEmail === user.email)) return send(res, 403, { error: 'That is not your group.' });
      if (parts[1] === 'close') { const s = sitDoc(b.gid); if (s) { s.open = false; q.putDoc.run('sits', b.gid, JSON.stringify(s), Date.now()); announce('sits'); } return send(res, 200, { ok: true }); }
      if (parts[1] === 'open') {
        const def = g.def && getJ('defs', g.def); if (!def) return send(res, 409, { error: 'This group uses the built-in Starting Point Assessment, which is on paper. Online sitting works with assessments you build or generate.' });
        const why = sitBlock(def); if (why) return send(res, 409, { error: why });
        const ph = b.ph === 'end' ? 'end' : 'start'; let code, tries = 0;
        do { code = Array.from({ length: 6 }, () => CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join(''); } while (findSit(code) && ++tries < 20);
        q.putDoc.run('sits', b.gid, JSON.stringify({ open: true, code, ph, at: Date.now(), by: user.email, def: g.def, snap: def }), Date.now()); /* the paper and key are frozen here: later edits cannot change what learners see or how it is marked */
        audit(user.email, 'opened sitting ' + b.gid); announce('sits'); return send(res, 200, { ok: true, code });
      }
    }
    if (parts[0] === 'gen' && req.method === 'POST') {
      if (user.level < 2) return send(res, 403, { error: 'Not allowed.' });
      if (!AI_KEY) return send(res, 503, { error: 'The question generator is not switched on yet. The Head of Department needs to add the AI key in Render.' });
      if (!genAllowed(user.email)) return send(res, 429, { error: 'That is plenty for one hour. Try again later.' });
      const b = await body(req, 14e6);
      let file = '(pasted text)', content;
      const per = periodText(b), brief = 'Course and level: ' + String(b.level || 'not given').slice(0, 200) + '\n' + (per.text ? per.text + '\n' : '') + 'Extra focus from the tutor: ' + String(b.focus || 'none').slice(0, 200);
      try {
        if (b.file && b.file.data) {
          file = String(b.file.name || 'file').slice(0, 100); const r = readScheme(b.file);
          content = r.pdf ? [{ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: r.pdf.toString('base64') } }, { type: 'text', text: brief + '\n\nThe scheme of work is the attached PDF.' }]
            : [{ type: 'text', text: brief + '\n\nScheme of work:\n\n' + r.text.slice(0, 80000) }];
          if (r.text !== undefined && r.text.replace(/\s/g, '').length < 150) throw Object.assign(new Error('There is almost no text in that file. Try a different copy, or paste the text in.'), { plain: true });
        } else {
          const t = String(b.text || ''); if (t.replace(/\s/g, '').length < 150) throw Object.assign(new Error('Add your scheme of work: choose a file, or paste at least a few lines of it.'), { plain: true });
          content = [{ type: 'text', text: brief + '\n\nScheme of work:\n\n' + t.slice(0, 80000) }];
        }
        const draft = cleanGen(await askClaude(content), { name: String(b.name || '').trim(), level: String(b.level || '').trim(), file, by: user.email, period: per.label });
        try { draft.gen.flagged = await checkKeys(content, draft); draft.gen.checked = true; } catch (e) { console.error('key check skipped:', e.message); draft.gen.checked = false; }
        const h = genUse.get(user.email) || []; h.push(Date.now()); genUse.set(user.email, h);
        audit(user.email, 'generated questions from ' + file);
        return send(res, 200, { ok: true, def: draft });
      } catch (e) {
        if (e.plain) return send(res, 400, { error: e.message });
        console.error('gen failed', e.name, e.message); return send(res, 504, { error: /Timeout|Abort/i.test(e.name || '') || /timed? ?out|aborted/i.test(e.message || '') ? 'The AI took too long. Try again, or use a shorter scheme of work.' : 'Something went wrong making the questions. Try again.' });
      }
    }

    if (parts[0] === 'events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
      res.write(': hello\n\n'); clients.add(res); req.on('close', () => clients.delete(res)); return;
    }

    if (parts[0] === 'coll' && req.method === 'GET') {
      const c = parts[1], lead = !!user.sl && LEADER_READ.has(c); if (!canRead(user, c) && !lead) return send(res, 403, { error: 'Not allowed.' });
      let docs = q.listDocs.all(c).map(r => ({ id: r.id, data: JSON.parse(r.data) }));
      if (lead) docs = leaderDocs(c, docs);
      else if (SCOPED[c] && !user.owner) { const gm = new Map(); const g = gid => { gid = String(gid); if (!gm.has(gid)) gm.set(gid, groupDoc(gid)); return gm.get(gid); }; docs = docs.filter(d => seeGroup(user, g(scopeGid(c, d.id, d.data)))); }
      return send(res, 200, { docs });
    }
    if (parts[0] === 'doc') {
      const [, c, id] = parts; if (!idOk(c) || !idOk(id)) return send(res, 400, { error: 'Bad path.' });
      if (req.method === 'GET') {
        const lead = !!user.sl && LEADER_READ.has(c); if (!canRead(user, c) && !lead) return send(res, 403, { error: 'Not allowed.' });
        const r = q.getDoc.get(c, id); if (!r) return send(res, 200, { exists: false });
        const dat = JSON.parse(r.data);
        if (lead) { if (c === 'groups') delete dat.tutorEmail; return send(res, 200, { exists: true, data: dat, version: r.version }); }
        if (SCOPED[c] && !user.owner && !seeGroup(user, groupDoc(scopeGid(c, id, dat)))) return send(res, 200, { exists: false });
        return send(res, 200, { exists: true, data: dat, version: r.version });
      }
      if (!canWrite(user, c)) return send(res, 403, { error: 'Not allowed.' });
      const denied = () => send(res, 403, { error: 'That group belongs to another tutor.' });
      if (req.method === 'PUT' || req.method === 'PATCH') {
        const b = await body(req); if (!b.data || typeof b.data !== 'object' || Array.isArray(b.data)) return send(res, 400, { error: 'Bad data.' });
        let out = b.data;
        const prev = q.getDoc.get(c, id), prevData = prev ? (() => { try { return JSON.parse(prev.data); } catch (e) { return null; } })() : null;
        if (req.method === 'PATCH') {
          if (!prev) return send(res, 404, { code: 'invalid_argument', error: 'Missing.' });
          out = merge(prevData, b.data);
        }
        if (!user.owner) {
          if (c === 'groups') { /* a tutor may change only their own groups, and cannot hand one to somebody else */
            if (prevData && !ownGroup(user, prevData)) return denied();
            if (lc(out.tutorEmail) !== user.email) return denied();
          } else if (SCOPED[c]) {
            const gid = scopeGid(c, id, prevData || out);
            if (!ownGroup(user, groupDoc(gid)) || (c !== 'sits' && lc(out.groupId) !== lc(gid))) return denied();
          }
        }
        const s = JSON.stringify(out); if (s.length > 900000) return send(res, 413, { error: 'Too large.' });
        q.putDoc.run(c, id, s, Date.now());
        if (c !== 'marks' && c !== 'responses') audit(user.email, req.method + ' ' + c + '/' + id);
        announce(c); return send(res, 200, { ok: true });
      }
      if (req.method === 'DELETE') {
        if (!user.owner) { const r0 = q.getDoc.get(c, id), d0 = r0 ? (() => { try { return JSON.parse(r0.data); } catch (e) { return null; } })() : null;
          if (c === 'groups' && d0 && !ownGroup(user, d0)) return denied();
          if (SCOPED[c] && d0 && !ownGroup(user, groupDoc(scopeGid(c, id, d0)))) return denied(); }
        q.delDoc.run(c, id); audit(user.email, 'DELETE ' + c + '/' + id); announce(c); return send(res, 200, { ok: true }); }
    }

    /* Owner tools */
    if (parts[0] === 'admin') {
      if (!user.owner) return send(res, 403, { error: 'Head of Department only.' });
      if (parts[1] === 'users' && req.method === 'GET') return send(res, 200, { users: q.allUsers.all().map(u => ({ ...u, listed: u.is_owner ? true : (isListed(u.email) || isLeader(u.email)), role: u.is_owner ? 'owner' : (tutorList().some(x => String(x.email || '').toLowerCase() === String(u.email).toLowerCase()) ? 'tutor' : (pdAreasOf(String(u.email).toLowerCase()) ? 'pd' : (isLeader(String(u.email).toLowerCase()) ? 'sl' : ''))) })) });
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
