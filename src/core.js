'use strict';
// Core: config, database, crypto helpers, auth, router, rate limiting.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// ---------- config ----------
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
fs.mkdirSync(DATA_DIR, { recursive: true });

// Secrets: use env values, otherwise generate once and persist (fine for a single server).
function persistedSecret(envName, file) {
  if (process.env[envName]) return process.env[envName];
  const p = path.join(DATA_DIR, file);
  if (fs.existsSync(p)) return fs.readFileSync(p, 'utf8').trim();
  const s = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(p, s, { mode: 0o600 });
  return s;
}
const config = {
  port: Number(process.env.PORT || 3000),
  jwtSecret: persistedSecret('JWT_SECRET', '.jwt_secret'),
  vaultKey: crypto.scryptSync(persistedSecret('VAULT_SECRET', '.vault_secret'), 'ultratech-vault', 32),
  corsOrigin: process.env.CORS_ORIGIN || '',
  disableRegister: process.env.DISABLE_REGISTER === '1',
  accessTtl: 15 * 60,
  refreshTtl: 30 * 24 * 3600,
  maxBody: 1024 * 1024,
  appUrl: (process.env.APP_URL || '').replace(/\/$/, ''),
  requireVerified: process.env.REQUIRE_VERIFIED === '1',
  trustProxy: process.env.TRUST_PROXY !== '0',
  resendKey: process.env.RESEND_API_KEY || '',
  mailFrom: process.env.MAIL_FROM || 'Ultra Tech <onboarding@resend.dev>',
};

// ---------- errors ----------
class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}
const bad = (m, e) => new HttpError(400, m, e);

// ---------- database ----------
// Turso (cloud, survives restarts) when TURSO_DATABASE_URL is set; otherwise a local SQLite file.
const tursoUrl = process.env.TURSO_DATABASE_URL;
let db;
if (tursoUrl) {
  const Database = require('libsql'); // same prepare/get/all/run/exec style as node:sqlite
  db = new Database(tursoUrl, { authToken: process.env.TURSO_AUTH_TOKEN });
  console.log('[db] using Turso');
} else {
  const { DatabaseSync } = require('node:sqlite');
  db = new DatabaseSync(process.env.DB_PATH || path.join(DATA_DIR, 'ultratech.db'));
  db.exec('PRAGMA journal_mode = WAL;');
  console.log('[db] using local file');
}
db.exec(`
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, ua TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, last_used TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'todo', priority INTEGER NOT NULL DEFAULT 2, due TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS snippets(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL, lang TEXT NOT NULL DEFAULT 'text', code TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS secrets(
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL, name TEXT NOT NULL, iv TEXT NOT NULL, tag TEXT NOT NULL, data TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id, name));
CREATE TABLE IF NOT EXISTS bins(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token TEXT NOT NULL UNIQUE, name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS bin_requests(
  id INTEGER PRIMARY KEY, bin_id INTEGER NOT NULL REFERENCES bins(id) ON DELETE CASCADE,
  method TEXT, path TEXT, headers TEXT, body TEXT, ip TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS webhooks(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  url TEXT NOT NULL, events TEXT NOT NULL DEFAULT '*', secret TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
  last_status INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL, detail TEXT, ip TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS email_tokens(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project_id);
CREATE INDEX IF NOT EXISTS idx_snip_user ON snippets(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit(user_id, id);
CREATE INDEX IF NOT EXISTS idx_binreq ON bin_requests(bin_id, id);
`);

for (const col of ['email_verified INTEGER NOT NULL DEFAULT 0', 'totp_secret TEXT', 'totp_enabled INTEGER NOT NULL DEFAULT 0']) {
  try { db.exec(`ALTER TABLE users ADD COLUMN ${col}`); } catch { /* already there */ }
}

// Deleting a user or project relies on ON DELETE CASCADE, so report whether it is on.
const fk = db.prepare('PRAGMA foreign_keys').get();
console.log('[db] foreign_keys =', fk ? fk.foreign_keys : 'unknown');

// ---------- crypto helpers ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${h.toString('hex')}`;
}
function verifyPassword(pw, stored) {
  const [alg, saltHex, hashHex] = String(stored).split('$');
  if (alg !== 'scrypt') return false;
  const h = crypto.scryptSync(pw, Buffer.from(saltHex, 'hex'), 64, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(hashHex, 'hex');
  return want.length === h.length && crypto.timingSafeEqual(h, want);
}
const DUMMY_HASH = hashPassword('dummy-password-for-timing');

function signJwt(payload, ttl) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify({ ...payload, iat: now, exp: now + ttl }));
  const s = crypto.createHmac('sha256', config.jwtSecret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${s}`;
}
function verifyJwt(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  const want = crypto.createHmac('sha256', config.jwtSecret).update(`${parts[0]}.${parts[1]}`).digest();
  const got = Buffer.from(parts[2], 'base64url');
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return null;
  try {
    const p = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    return p.exp > Math.floor(Date.now() / 1000) ? p : null;
  } catch { return null; }
}

function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', config.vaultKey, iv);
  const data = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return { iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), data: data.toString('hex') };
}
function decrypt({ iv, tag, data }) {
  const d = crypto.createDecipheriv('aes-256-gcm', config.vaultKey, Buffer.from(iv, 'hex'));
  d.setAuthTag(Buffer.from(tag, 'hex'));
  return Buffer.concat([d.update(Buffer.from(data, 'hex')), d.final()]).toString('utf8');
}

// ---------- TOTP (RFC 6238, SHA-1, 6 digits, 30s) ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32(buf) {
  let bits = '', out = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return out;
}
function unbase32(str) {
  let bits = ''; for (const ch of str) bits += B32.indexOf(ch).toString(2).padStart(5, '0');
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}
function totpAt(secretB32, step) {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', unbase32(secretB32)).update(msg).digest();
  const o = h[19] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, '0');
}
function verifyTotp(secretB32, code) {
  const step = Math.floor(Date.now() / 30000); const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  return [-1, 0, 1].some((d) => crypto.timingSafeEqual(Buffer.from(totpAt(secretB32, step + d)), Buffer.from(c)));
}
const newTotpSecret = () => base32(crypto.randomBytes(20));

// ---------- mail (Resend over HTTPS, or a dev outbox) ----------
const outbox = [];
async function sendMail(to, subject, text) {
  if (config.resendKey) {
    try {
      const r = await fetch('https://api.resend.com/emails', { method: 'POST', signal: AbortSignal.timeout(8000),
        headers: { authorization: `Bearer ${config.resendKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ from: config.mailFrom, to: [to], subject, text }) });
      if (!r.ok) console.error('[mail] provider returned', r.status);
    } catch (e) { console.error('[mail] failed', e.message); }
    return;
  }
  outbox.push({ to, subject, text, at: Date.now() }); if (outbox.length > 20) outbox.shift();
  console.log(`[mail:dev] to=${to} subject="${subject}"\n${text}`);
}
function makeEmailToken(userId, kind, ttlSec) {
  const raw = crypto.randomBytes(32).toString('base64url');
  db.prepare('DELETE FROM email_tokens WHERE user_id=? AND kind=?').run(userId, kind);
  db.prepare('INSERT INTO email_tokens(user_id,kind,token_hash,expires_at) VALUES(?,?,?,?)').run(userId, kind, sha256(raw), Math.floor(Date.now() / 1000) + ttlSec);
  return raw;
}
function takeEmailToken(raw, kind) {
  const row = db.prepare('SELECT * FROM email_tokens WHERE token_hash=? AND kind=?').get(sha256(String(raw)), kind);
  if (!row) return null;
  db.prepare('DELETE FROM email_tokens WHERE id=?').run(row.id);
  return row.expires_at >= Math.floor(Date.now() / 1000) ? row.user_id : null;
}

// ---------- audit + events ----------
function audit(userId, action, detail, ip) {
  db.prepare('INSERT INTO audit(user_id,action,detail,ip) VALUES(?,?,?,?)')
    .run(userId ?? null, action, detail ? String(detail).slice(0, 500) : null, ip ?? null);
}

function isSafeWebhookUrl(raw) {
  let u; try { u = new URL(raw); } catch { return false; }
  if (!['http:', 'https:'].includes(u.protocol)) return false;
  const h = u.hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal') || h === '[::1]' || h === '::1') return false;
  const m = h.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (m) {
    const a = +m[1], b = +m[2];
    if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31)) return false;
  }
  return true;
}
// Fire-and-forget signed webhook delivery.
function emit(userId, event, payload) {
  const hooks = db.prepare('SELECT * FROM webhooks WHERE user_id=? AND active=1').all(userId)
    .filter((w) => w.events === '*' || w.events.split(',').includes(event));
  for (const w of hooks) {
    const body = JSON.stringify({ event, at: new Date().toISOString(), data: payload });
    const sig = crypto.createHmac('sha256', w.secret).update(body).digest('hex');
    fetch(w.url, {
      method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(5000), body,
      headers: { 'content-type': 'application/json', 'x-ultratech-event': event, 'x-ultratech-signature': `sha256=${sig}` },
    }).then((r) => db.prepare('UPDATE webhooks SET last_status=? WHERE id=?').run(r.status, w.id))
      .catch(() => db.prepare('UPDATE webhooks SET last_status=0 WHERE id=?').run(w.id));
  }
}

// ---------- rate limiting (in memory, per bucket+key) ----------
const hits = new Map();
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= max) { hits.set(key, arr); return Math.ceil((windowMs - (now - arr[0])) / 1000); }
  arr.push(now); hits.set(key, arr); return 0;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some((t) => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

// ---------- auth ----------
function authenticate(req) {
  const auth = req.headers['authorization'] || '';
  if (auth.startsWith('Bearer ')) {
    const p = verifyJwt(auth.slice(7));
    if (p && p.typ === 'access') return db.prepare('SELECT id,username,email,created_at,email_verified,totp_enabled FROM users WHERE id=?').get(p.sub) || null;
    return null;
  }
  const key = req.headers['x-api-key'];
  if (key) {
    const row = db.prepare('SELECT k.id kid,u.id,u.username,u.email,u.created_at,u.email_verified,u.totp_enabled FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=?').get(sha256(String(key)));
    if (row) { db.prepare("UPDATE api_keys SET last_used=CURRENT_TIMESTAMP WHERE id=?").run(row.kid); const { kid, ...u } = row; return u; }
  }
  return null;
}
function issueSession(user, ua) {
  const refresh = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions(user_id,token_hash,expires_at,ua) VALUES(?,?,?,?)')
    .run(user.id, sha256(refresh), Math.floor(Date.now() / 1000) + config.refreshTtl, String(ua || '').slice(0, 200));
  return {
    accessToken: signJwt({ sub: user.id, typ: 'access' }, config.accessTtl),
    refreshToken: refresh, expiresIn: config.accessTtl,
  };
}

// ---------- router ----------
const routes = [];
function route(method, pattern, opts, handler) {
  if (typeof opts === 'function') { handler = opts; opts = {}; }
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:([a-zA-Z]+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '/?$');
  routes.push({ method, pattern, re, keys, auth: opts.auth !== false, limit: opts.limit, handler });
}

// ---------- validation ----------
const str = (v, name, { min = 1, max = 200, optional = false } = {}) => {
  if (v === undefined || v === null || v === '') { if (optional) return undefined; throw bad(`${name} is required`); }
  if (typeof v !== 'string') throw bad(`${name} must be a string`);
  const t = v.trim();
  if (t.length < min || t.length > max) throw bad(`${name} must be ${min}-${max} characters`);
  return t;
};
const id = (v) => { const n = Number(v); if (!Number.isInteger(n) || n < 1) throw new HttpError(404, 'Not found'); return n; };

module.exports = { outbox, sendMail, makeEmailToken, takeEmailToken, newTotpSecret, verifyTotp, base32, totpAt, config, db, HttpError, bad, sha256, hashPassword, verifyPassword, DUMMY_HASH, signJwt, verifyJwt,
  encrypt, decrypt, audit, emit, isSafeWebhookUrl, rateLimit, authenticate, issueSession, route, routes, str, id, DATA_DIR };
