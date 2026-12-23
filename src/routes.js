'use strict';
const crypto = require('node:crypto');
const c = require('./core');
const { db, route, str, id, bad, HttpError, audit, emit } = c;

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const USER_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const STATUSES = ['todo', 'doing', 'done'];
const own = (table, rid, uid) => {
  const row = db.prepare(`SELECT * FROM ${table} WHERE id=? AND user_id=?`).get(id(rid), uid);
  if (!row) throw new HttpError(404, 'Not found');
  return row;
};
const ok = (data, status = 200) => ({ status, data });
const publicUser = (u) => ({ id: u.id, username: u.username, email: u.email, createdAt: u.created_at, emailVerified: !!u.email_verified, totpEnabled: !!u.totp_enabled });
const linkBase = (req) => c.config.appUrl || req.baseUrl;
const sendVerify = (user, req) => c.sendMail(user.email, 'Verify your Ultra Tech email', `Hi ${user.username},\n\nConfirm your email: ${linkBase(req)}/?verify=${c.makeEmailToken(user.id, 'verify', 86400)}\n\nThis link expires in 24 hours. If you did not sign up, ignore this email.`);

// ===== system =====
route('GET', '/api/health', { auth: false }, () => ({ status: 'ok', uptime: Math.round(process.uptime()), time: new Date().toISOString() }));

// ===== auth =====
route('POST', '/api/auth/register', { auth: false, limit: [10, 3600e3] }, ({ body, ip, ua, req }) => {
  if (c.config.disableRegister) throw new HttpError(403, 'Registration is disabled');
  const username = str(body.username, 'username');
  const email = str(body.email, 'email', { max: 320 });
  const password = typeof body.password === 'string' ? body.password : '';
  if (!USER_RE.test(username)) throw bad('username must be 3-32 letters, numbers, dot, dash or underscore');
  if (!EMAIL_RE.test(email)) throw bad('email is not valid');
  if (password.length < 10 || password.length > 200) throw bad('password must be 10-200 characters');
  if (db.prepare('SELECT 1 FROM users WHERE username=? OR email=?').get(username, email)) throw new HttpError(409, 'Username or email already in use');
  const r = db.prepare('INSERT INTO users(username,email,pass) VALUES(?,?,?)').run(username, email, c.hashPassword(password));
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(r.lastInsertRowid);
  audit(user.id, 'register', username, ip);
  sendVerify(user, req);
  return ok({ user: publicUser(user), ...c.issueSession(user, ua) }, 201);
});

route('POST', '/api/auth/login', { auth: false, limit: [30, 15 * 60e3] }, ({ body, ip, ua }) => {
  const login = str(body.login ?? body.email ?? body.username, 'login', { max: 320 });
  const password = typeof body.password === 'string' ? body.password : '';
  const user = db.prepare('SELECT * FROM users WHERE username=? OR email=?').get(login, login);
  if (user) { // per-account throttle: 5 failures per 15 minutes, whatever the source IP
    const fails = db.prepare("SELECT COUNT(*) n FROM audit WHERE user_id=? AND action='login_failed' AND created_at > datetime('now','-15 minutes')").get(user.id).n;
    if (fails >= 5) throw new HttpError(429, 'Too many failed attempts. Try again in a few minutes.');
  }
  const good = c.verifyPassword(password, user ? user.pass : c.DUMMY_HASH);
  if (!user || !good) { audit(user?.id, 'login_failed', login, ip); throw new HttpError(401, 'Invalid credentials'); }
  if (user.totp_enabled) {
    if (!body.otp) throw new HttpError(401, 'Two-factor code required', { otpRequired: true });
    if (!c.verifyTotp(c.decrypt(JSON.parse(user.totp_secret)), body.otp)) { audit(user.id, 'login_failed', '2fa', ip); throw new HttpError(401, 'Invalid two-factor code', { otpRequired: true }); }
  }
  if (c.config.requireVerified && !user.email_verified) throw new HttpError(403, 'Verify your email before signing in', { needsVerification: true });
  audit(user.id, 'login', null, ip);
  return { user: publicUser(user), ...c.issueSession(user, ua) };
});

route('POST', '/api/auth/refresh', { auth: false, limit: [60, 3600e3] }, ({ body, ua }) => {
  const token = str(body.refreshToken, 'refreshToken', { max: 200 });
  const s = db.prepare('SELECT * FROM sessions WHERE token_hash=?').get(c.sha256(token));
  if (!s || s.expires_at < Math.floor(Date.now() / 1000)) throw new HttpError(401, 'Invalid refresh token');
  db.prepare('DELETE FROM sessions WHERE id=?').run(s.id); // rotate
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(s.user_id);
  return c.issueSession(user, ua);
});

route('POST', '/api/auth/logout', { auth: false }, ({ body }) => {
  if (typeof body.refreshToken === 'string') db.prepare('DELETE FROM sessions WHERE token_hash=?').run(c.sha256(body.refreshToken));
  return { ok: true };
});

route('GET', '/api/me', ({ user }) => ({ user: publicUser(user) }));
route('PATCH', '/api/me', ({ user, body, ip }) => {
  const username = str(body.username, 'username', { optional: true });
  const email = str(body.email, 'email', { optional: true, max: 320 });
  if (username && !USER_RE.test(username)) throw bad('username is not valid');
  if (email && !EMAIL_RE.test(email)) throw bad('email is not valid');
  try {
    db.prepare('UPDATE users SET username=COALESCE(?,username), email=COALESCE(?,email), email_verified=CASE WHEN ? IS NOT NULL AND ? != email THEN 0 ELSE email_verified END WHERE id=?').run(username ?? null, email ?? null, email ?? null, email ?? null, user.id);
  } catch { throw new HttpError(409, 'Username or email already in use'); }
  audit(user.id, 'profile_update', null, ip);
  return { user: publicUser(db.prepare('SELECT * FROM users WHERE id=?').get(user.id)) };
});
route('POST', '/api/me/password', { limit: [5, 3600e3] }, ({ user, body, ip }) => {
  const row = db.prepare('SELECT pass FROM users WHERE id=?').get(user.id);
  if (!c.verifyPassword(String(body.currentPassword || ''), row.pass)) throw new HttpError(403, 'Current password is incorrect');
  const np = typeof body.newPassword === 'string' ? body.newPassword : '';
  if (np.length < 10 || np.length > 200) throw bad('newPassword must be 10-200 characters');
  db.prepare('UPDATE users SET pass=? WHERE id=?').run(c.hashPassword(np), user.id);
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id); // sign out everywhere
  audit(user.id, 'password_change', null, ip);
  return { ok: true, note: 'All sessions were revoked. Sign in again.' };
});
route('GET', '/api/me/sessions', ({ user }) => ({ sessions: db.prepare('SELECT id,ua,created_at createdAt,expires_at expiresAt FROM sessions WHERE user_id=?').all(user.id) }));
route('DELETE', '/api/me/sessions/:id', ({ user, params }) => {
  db.prepare('DELETE FROM sessions WHERE id=? AND user_id=?').run(id(params.id), user.id); return { ok: true };
});
route('GET', '/api/me/audit', ({ user, query }) => {
  const limit = Math.min(Number(query.limit) || 50, 200);
  return { events: db.prepare('SELECT id,action,detail,ip,created_at createdAt FROM audit WHERE user_id=? ORDER BY id DESC LIMIT ?').all(user.id, limit) };
});
route('DELETE', '/api/me', ({ user, body, ip }) => {
  const row = db.prepare('SELECT pass FROM users WHERE id=?').get(user.id);
  if (!c.verifyPassword(String(body.password || ''), row.pass)) throw new HttpError(403, 'Password is incorrect');
  audit(null, 'account_deleted', user.username, ip);
  db.prepare('DELETE FROM users WHERE id=?').run(user.id);
  return { ok: true };
});

// ----- email verification + password reset -----
route('POST', '/api/auth/verify', { auth: false, limit: [20, 3600e3] }, ({ body }) => {
  const uid = c.takeEmailToken(str(body.token, 'token', { max: 200 }), 'verify');
  if (!uid) throw bad('This link is invalid or has expired');
  db.prepare('UPDATE users SET email_verified=1 WHERE id=?').run(uid); return { ok: true };
});
route('POST', '/api/auth/resend-verification', { limit: [3, 3600e3] }, ({ user, req }) => {
  if (user.email_verified) return { ok: true, note: 'Already verified' };
  sendVerify(user, req); return { ok: true };
});
route('POST', '/api/auth/forgot', { auth: false, limit: [5, 3600e3] }, ({ body, req, ip }) => {
  const email = str(body.email, 'email', { max: 320 });
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (user) {
    c.sendMail(user.email, 'Reset your Ultra Tech password', `Hi ${user.username},\n\nReset your password: ${linkBase(req)}/?reset=${c.makeEmailToken(user.id, 'reset', 3600)}\n\nThis link expires in 1 hour. If you did not ask for this, ignore this email.`);
    audit(user.id, 'password_reset_requested', null, ip);
  }
  return { ok: true, note: 'If that email has an account, a reset link is on its way.' }; // same answer either way
});
route('POST', '/api/auth/reset', { auth: false, limit: [10, 3600e3] }, ({ body, ip }) => {
  const np = typeof body.newPassword === 'string' ? body.newPassword : '';
  if (np.length < 10 || np.length > 200) throw bad('newPassword must be 10-200 characters');
  const uid = c.takeEmailToken(str(body.token, 'token', { max: 200 }), 'reset');
  if (!uid) throw bad('This link is invalid or has expired');
  db.prepare('UPDATE users SET pass=?, email_verified=1 WHERE id=?').run(c.hashPassword(np), uid);
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(uid);
  audit(uid, 'password_reset', null, ip); return { ok: true };
});

// ----- two-factor (TOTP) -----
route('POST', '/api/me/2fa/setup', { limit: [10, 3600e3] }, ({ user }) => {
  if (user.totp_enabled) throw new HttpError(409, 'Two-factor is already enabled');
  const secret = c.newTotpSecret();
  db.prepare('UPDATE users SET totp_secret=? WHERE id=?').run(JSON.stringify(c.encrypt(secret)), user.id);
  return { secret, otpauthUrl: `otpauth://totp/Ultra%20Tech:${encodeURIComponent(user.email)}?secret=${secret}&issuer=Ultra%20Tech`, note: 'Add this to an authenticator app, then confirm with /api/me/2fa/enable.' };
});
route('POST', '/api/me/2fa/enable', { limit: [10, 3600e3] }, ({ user, body, ip }) => {
  const row = db.prepare('SELECT totp_secret FROM users WHERE id=?').get(user.id);
  if (!row.totp_secret) throw bad('Call /api/me/2fa/setup first');
  if (!c.verifyTotp(c.decrypt(JSON.parse(row.totp_secret)), body.code)) throw bad('That code is not correct');
  db.prepare('UPDATE users SET totp_enabled=1 WHERE id=?').run(user.id); audit(user.id, '2fa_enabled', null, ip); return { ok: true };
});
route('POST', '/api/me/2fa/disable', { limit: [10, 3600e3] }, ({ user, body, ip }) => {
  const row = db.prepare('SELECT pass,totp_secret FROM users WHERE id=?').get(user.id);
  if (!c.verifyPassword(String(body.password || ''), row.pass)) throw new HttpError(403, 'Password is incorrect');
  if (row.totp_secret && !c.verifyTotp(c.decrypt(JSON.parse(row.totp_secret)), body.code)) throw bad('That code is not correct');
  db.prepare('UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?').run(user.id); audit(user.id, '2fa_disabled', null, ip); return { ok: true };
});

// ===== API keys =====
route('GET', '/api/keys', ({ user }) => ({ keys: db.prepare('SELECT id,name,prefix,last_used lastUsed,created_at createdAt FROM api_keys WHERE user_id=?').all(user.id) }));
route('POST', '/api/keys', { limit: [30, 3600e3] }, ({ user, body, ip }) => {
  const name = str(body.name, 'name', { max: 60 });
  const key = 'ut_' + crypto.randomBytes(24).toString('base64url');
  const r = db.prepare('INSERT INTO api_keys(user_id,name,prefix,key_hash) VALUES(?,?,?,?)').run(user.id, name, key.slice(0, 9), c.sha256(key));
  audit(user.id, 'api_key_create', name, ip);
  return ok({ id: Number(r.lastInsertRowid), name, key, note: 'Store this key now. It will not be shown again.' }, 201);
});
route('DELETE', '/api/keys/:id', ({ user, params, ip }) => {
  own('api_keys', params.id, user.id);
  db.prepare('DELETE FROM api_keys WHERE id=?').run(id(params.id)); audit(user.id, 'api_key_delete', params.id, ip); return { ok: true };
});

// ===== projects =====
route('GET', '/api/projects', ({ user }) => ({
  projects: db.prepare(`SELECT p.id,p.name,p.description,p.created_at createdAt,
    (SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id) tasks,
    (SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id AND t.status='done') done
    FROM projects p WHERE p.user_id=? ORDER BY p.id DESC`).all(user.id),
}));
route('POST', '/api/projects', ({ user, body }) => {
  const name = str(body.name, 'name', { max: 100 });
  const description = str(body.description, 'description', { optional: true, max: 1000 }) ?? '';
  const r = db.prepare('INSERT INTO projects(user_id,name,description) VALUES(?,?,?)').run(user.id, name, description);
  const p = { id: Number(r.lastInsertRowid), name, description };
  emit(user.id, 'project.created', p); return ok({ project: p }, 201);
});
route('GET', '/api/projects/:id', ({ user, params }) => ({ project: own('projects', params.id, user.id) }));
route('PATCH', '/api/projects/:id', ({ user, params, body }) => {
  const p = own('projects', params.id, user.id);
  const name = str(body.name, 'name', { optional: true, max: 100 });
  const description = str(body.description, 'description', { optional: true, max: 1000 });
  db.prepare('UPDATE projects SET name=?, description=? WHERE id=?').run(name ?? p.name, description ?? p.description, p.id);
  return { project: db.prepare('SELECT * FROM projects WHERE id=?').get(p.id) };
});
route('DELETE', '/api/projects/:id', ({ user, params }) => {
  const p = own('projects', params.id, user.id); db.prepare('DELETE FROM projects WHERE id=?').run(p.id);
  emit(user.id, 'project.deleted', { id: p.id }); return { ok: true };
});

// ===== tasks =====
route('GET', '/api/projects/:id/tasks', ({ user, params, query }) => {
  const p = own('projects', params.id, user.id);
  let sql = 'SELECT id,title,body,status,priority,due,created_at createdAt,updated_at updatedAt FROM tasks WHERE project_id=?';
  const args = [p.id];
  if (query.status) { if (!STATUSES.includes(query.status)) throw bad('invalid status'); sql += ' AND status=?'; args.push(query.status); }
  return { tasks: db.prepare(sql + ' ORDER BY priority ASC, id DESC').all(...args) };
});
route('POST', '/api/projects/:id/tasks', ({ user, params, body }) => {
  const p = own('projects', params.id, user.id);
  const title = str(body.title, 'title', { max: 200 });
  const text = str(body.body, 'body', { optional: true, max: 5000 }) ?? '';
  const status = body.status ?? 'todo'; if (!STATUSES.includes(status)) throw bad('status must be todo, doing or done');
  const priority = body.priority ?? 2; if (![1, 2, 3].includes(priority)) throw bad('priority must be 1 (high), 2 or 3 (low)');
  const due = body.due ? new Date(body.due) : null; if (due && isNaN(due)) throw bad('due must be a valid date');
  const r = db.prepare('INSERT INTO tasks(project_id,user_id,title,body,status,priority,due) VALUES(?,?,?,?,?,?,?)')
    .run(p.id, user.id, title, text, status, priority, due ? due.toISOString() : null);
  const task = { id: Number(r.lastInsertRowid), projectId: p.id, title, status, priority };
  emit(user.id, 'task.created', task); return ok({ task }, 201);
});
route('PATCH', '/api/tasks/:id', ({ user, params, body }) => {
  const t = own('tasks', params.id, user.id);
  const title = str(body.title, 'title', { optional: true, max: 200 }) ?? t.title;
  const text = body.body === undefined ? t.body : str(body.body, 'body', { optional: true, max: 5000 }) ?? '';
  const status = body.status ?? t.status; if (!STATUSES.includes(status)) throw bad('invalid status');
  const priority = body.priority ?? t.priority; if (![1, 2, 3].includes(priority)) throw bad('invalid priority');
  let due = t.due; if (body.due !== undefined) { due = body.due ? new Date(body.due) : null; if (due && isNaN(due)) throw bad('invalid due'); due = due ? due.toISOString() : null; }
  db.prepare("UPDATE tasks SET title=?,body=?,status=?,priority=?,due=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(title, text, status, priority, due, t.id);
  if (status !== t.status) emit(user.id, 'task.status_changed', { id: t.id, from: t.status, to: status });
  return { task: db.prepare('SELECT id,project_id projectId,title,body,status,priority,due FROM tasks WHERE id=?').get(t.id) };
});
route('DELETE', '/api/tasks/:id', ({ user, params }) => { const t = own('tasks', params.id, user.id); db.prepare('DELETE FROM tasks WHERE id=?').run(t.id); return { ok: true }; });

// ===== snippets =====
const snipOut = (s) => ({ id: s.id, title: s.title, lang: s.lang, code: s.code, tags: s.tags ? s.tags.split(',') : [], createdAt: s.created_at, updatedAt: s.updated_at });
const cleanTags = (t) => {
  if (t === undefined) return undefined;
  if (!Array.isArray(t) || t.length > 20) throw bad('tags must be an array of up to 20 items');
  return [...new Set(t.map((x) => String(x).toLowerCase().trim().replace(/[^a-z0-9_.+#-]/g, '')).filter(Boolean))].join(',');
};
route('GET', '/api/snippets', ({ user, query }) => {
  let sql = 'SELECT * FROM snippets WHERE user_id=?'; const args = [user.id];
  if (query.q) { sql += " AND (title LIKE ? ESCAPE '\\' OR code LIKE ? ESCAPE '\\')"; const q = `%${String(query.q).replace(/[%_\\]/g, '\\$&')}%`; args.push(q, q); }
  if (query.lang) { sql += ' AND lang=?'; args.push(String(query.lang).toLowerCase()); }
  if (query.tag) { sql += " AND (',' || tags || ',') LIKE ?"; args.push(`%,${String(query.tag).toLowerCase().replace(/[%_]/g, '')},%`); }
  const limit = Math.min(Number(query.limit) || 50, 200), offset = Math.max(Number(query.offset) || 0, 0);
  return { snippets: db.prepare(sql + ' ORDER BY updated_at DESC LIMIT ? OFFSET ?').all(...args, limit, offset).map(snipOut) };
});
route('POST', '/api/snippets', ({ user, body }) => {
  const title = str(body.title, 'title', { max: 150 });
  const code = str(body.code, 'code', { max: 100000 });
  const lang = (str(body.lang, 'lang', { optional: true, max: 30 }) ?? 'text').toLowerCase();
  const tags = cleanTags(body.tags) ?? '';
  const r = db.prepare('INSERT INTO snippets(user_id,title,lang,code,tags) VALUES(?,?,?,?,?)').run(user.id, title, lang, code, tags);
  return ok({ snippet: snipOut(db.prepare('SELECT * FROM snippets WHERE id=?').get(r.lastInsertRowid)) }, 201);
});
route('GET', '/api/snippets/:id', ({ user, params }) => ({ snippet: snipOut(own('snippets', params.id, user.id)) }));
route('PATCH', '/api/snippets/:id', ({ user, params, body }) => {
  const s = own('snippets', params.id, user.id);
  const title = str(body.title, 'title', { optional: true, max: 150 }) ?? s.title;
  const code = str(body.code, 'code', { optional: true, max: 100000 }) ?? s.code;
  const lang = (str(body.lang, 'lang', { optional: true, max: 30 }) ?? s.lang).toLowerCase();
  const tags = cleanTags(body.tags) ?? s.tags;
  db.prepare('UPDATE snippets SET title=?,code=?,lang=?,tags=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(title, code, lang, tags, s.id);
  return { snippet: snipOut(db.prepare('SELECT * FROM snippets WHERE id=?').get(s.id)) };
});
route('DELETE', '/api/snippets/:id', ({ user, params }) => { const s = own('snippets', params.id, user.id); db.prepare('DELETE FROM snippets WHERE id=?').run(s.id); return { ok: true }; });

// ===== secrets vault (AES-256-GCM, per project) =====
const SECRET_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
route('GET', '/api/projects/:id/secrets', ({ user, params }) => {
  const p = own('projects', params.id, user.id);
  return { secrets: db.prepare('SELECT name, updated_at updatedAt FROM secrets WHERE project_id=? ORDER BY name').all(p.id) };
});
route('PUT', '/api/projects/:id/secrets/:name', { limit: [60, 3600e3] }, ({ user, params, body, ip }) => {
  const p = own('projects', params.id, user.id);
  if (!SECRET_NAME.test(params.name)) throw bad('name must look like an env var, e.g. DATABASE_URL');
  const value = str(body.value, 'value', { max: 10000 });
  const e = c.encrypt(value);
  db.prepare(`INSERT INTO secrets(project_id,user_id,name,iv,tag,data) VALUES(?,?,?,?,?,?)
    ON CONFLICT(project_id,name) DO UPDATE SET iv=excluded.iv,tag=excluded.tag,data=excluded.data,updated_at=CURRENT_TIMESTAMP`)
    .run(p.id, user.id, params.name, e.iv, e.tag, e.data);
  audit(user.id, 'secret_set', `${p.id}/${params.name}`, ip);
  return { ok: true, name: params.name };
});
route('GET', '/api/projects/:id/secrets/:name', { limit: [60, 3600e3] }, ({ user, params, ip }) => {
  const p = own('projects', params.id, user.id);
  const row = db.prepare('SELECT * FROM secrets WHERE project_id=? AND name=?').get(p.id, params.name);
  if (!row) throw new HttpError(404, 'Not found');
  audit(user.id, 'secret_read', `${p.id}/${params.name}`, ip);
  return { name: row.name, value: c.decrypt(row) };
});
route('DELETE', '/api/projects/:id/secrets/:name', ({ user, params, ip }) => {
  const p = own('projects', params.id, user.id);
  db.prepare('DELETE FROM secrets WHERE project_id=? AND name=?').run(p.id, params.name);
  audit(user.id, 'secret_delete', `${p.id}/${params.name}`, ip); return { ok: true };
});
// Export the whole project vault as a .env file
route('GET', '/api/projects/:id/secrets.env', { limit: [10, 3600e3] }, ({ user, params, ip }) => {
  const p = own('projects', params.id, user.id);
  const text = db.prepare('SELECT * FROM secrets WHERE project_id=? ORDER BY name').all(p.id)
    .map((r) => `${r.name}=${JSON.stringify(c.decrypt(r))}`).join('\n') + '\n';
  audit(user.id, 'secret_export', String(p.id), ip);
  return { raw: text, type: 'text/plain; charset=utf-8' };
});

// ===== webhook bins (request catcher) =====
route('GET', '/api/bins', ({ user, req }) => ({
  bins: db.prepare('SELECT id,name,token,created_at createdAt,(SELECT COUNT(*) FROM bin_requests r WHERE r.bin_id=bins.id) requests FROM bins WHERE user_id=?').all(user.id)
    .map((b) => ({ ...b, url: `${req.baseUrl}/hook/${b.token}` })),
}));
route('POST', '/api/bins', ({ user, body, req }) => {
  const name = str(body.name, 'name', { max: 60 });
  const token = crypto.randomBytes(12).toString('base64url');
  const r = db.prepare('INSERT INTO bins(user_id,name,token) VALUES(?,?,?)').run(user.id, name, token);
  return ok({ bin: { id: Number(r.lastInsertRowid), name, token, url: `${req.baseUrl}/hook/${token}` } }, 201);
});
route('GET', '/api/bins/:id/requests', ({ user, params, query }) => {
  const b = own('bins', params.id, user.id);
  const limit = Math.min(Number(query.limit) || 50, 200);
  return { requests: db.prepare('SELECT id,method,path,headers,body,ip,created_at createdAt FROM bin_requests WHERE bin_id=? ORDER BY id DESC LIMIT ?').all(b.id, limit).map((r) => ({ ...r, headers: JSON.parse(r.headers) })) };
});
route('DELETE', '/api/bins/:id', ({ user, params }) => { const b = own('bins', params.id, user.id); db.prepare('DELETE FROM bins WHERE id=?').run(b.id); return { ok: true }; });
// Public capture endpoint: any method.
for (const m of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) {
  route(m, '/hook/:token', { auth: false, limit: [120, 60e3] }, ({ params, req, body, rawBody, ip }) => {
    const b = db.prepare('SELECT id FROM bins WHERE token=?').get(params.token);
    if (!b) throw new HttpError(404, 'Unknown bin');
    const count = db.prepare('SELECT COUNT(*) n FROM bin_requests WHERE bin_id=?').get(b.id).n;
    if (count >= 500) db.prepare('DELETE FROM bin_requests WHERE id IN (SELECT id FROM bin_requests WHERE bin_id=? ORDER BY id LIMIT 50)').run(b.id);
    db.prepare('INSERT INTO bin_requests(bin_id,method,path,headers,body,ip) VALUES(?,?,?,?,?,?)')
      .run(b.id, req.method, req.url, JSON.stringify(req.headers), (rawBody || '').slice(0, 100000), ip);
    return { ok: true };
  });
}

// ===== outgoing webhooks =====
route('GET', '/api/webhooks', ({ user }) => ({ webhooks: db.prepare('SELECT id,url,events,active,last_status lastStatus,created_at createdAt FROM webhooks WHERE user_id=?').all(user.id) }));
route('POST', '/api/webhooks', ({ user, body }) => {
  const url = str(body.url, 'url', { max: 500 });
  if (!c.isSafeWebhookUrl(url)) throw bad('url must be a public http(s) address');
  const events = Array.isArray(body.events) && body.events.length ? body.events.map(String).join(',') : '*';
  const secret = crypto.randomBytes(24).toString('hex');
  const r = db.prepare('INSERT INTO webhooks(user_id,url,events,secret) VALUES(?,?,?,?)').run(user.id, url, events, secret);
  return ok({ id: Number(r.lastInsertRowid), url, events, secret, note: 'Verify deliveries with the X-UltraTech-Signature header (HMAC-SHA256 of the raw body).' }, 201);
});
route('PATCH', '/api/webhooks/:id', ({ user, params, body }) => {
  const w = own('webhooks', params.id, user.id);
  db.prepare('UPDATE webhooks SET active=? WHERE id=?').run(body.active === false ? 0 : 1, w.id); return { ok: true };
});
route('DELETE', '/api/webhooks/:id', ({ user, params }) => { const w = own('webhooks', params.id, user.id); db.prepare('DELETE FROM webhooks WHERE id=?').run(w.id); return { ok: true }; });

// ===== dashboard =====
route('GET', '/api/stats', ({ user }) => {
  const n = (sql) => db.prepare(sql).get(user.id).n;
  return {
    projects: n('SELECT COUNT(*) n FROM projects WHERE user_id=?'),
    tasks: { open: n("SELECT COUNT(*) n FROM tasks WHERE user_id=? AND status!='done'"), done: n("SELECT COUNT(*) n FROM tasks WHERE user_id=? AND status='done'"),
      overdue: n("SELECT COUNT(*) n FROM tasks WHERE user_id=? AND status!='done' AND due IS NOT NULL AND due < datetime('now')") },
    snippets: n('SELECT COUNT(*) n FROM snippets WHERE user_id=?'),
    secrets: n('SELECT COUNT(*) n FROM secrets WHERE user_id=?'),
    apiKeys: n('SELECT COUNT(*) n FROM api_keys WHERE user_id=?'),
    bins: n('SELECT COUNT(*) n FROM bins WHERE user_id=?'),
  };
});

// ===== developer tools =====
route('GET', '/api/tools/uuid', { limit: [120, 60e3] }, ({ query }) => ({ uuids: Array.from({ length: Math.min(Number(query.count) || 1, 50) }, () => crypto.randomUUID()) }));
route('POST', '/api/tools/hash', { limit: [120, 60e3] }, ({ body }) => {
  const algo = String(body.algorithm || 'sha256').toLowerCase();
  if (!['md5', 'sha1', 'sha256', 'sha384', 'sha512'].includes(algo)) throw bad('algorithm must be md5, sha1, sha256, sha384 or sha512');
  const out = {}; const input = str(body.input, 'input', { max: 100000 });
  out[algo] = crypto.createHash(algo).update(input).digest('hex'); return out;
});
route('POST', '/api/tools/base64', { limit: [120, 60e3] }, ({ body }) => {
  const input = str(body.input, 'input', { max: 100000 });
  if (body.mode === 'decode') return { output: Buffer.from(input, 'base64').toString('utf8') };
  return { output: Buffer.from(input, 'utf8').toString('base64'), url: Buffer.from(input, 'utf8').toString('base64url') };
});
route('POST', '/api/tools/jwt-decode', { limit: [120, 60e3] }, ({ body }) => {
  const parts = str(body.token, 'token', { max: 8000 }).split('.');
  if (parts.length !== 3) throw bad('not a JWT');
  try {
    const dec = (s) => JSON.parse(Buffer.from(s, 'base64url').toString());
    const payload = dec(parts[1]);
    return { header: dec(parts[0]), payload, expired: payload.exp ? payload.exp * 1000 < Date.now() : null, note: 'Decoded only. The signature is NOT verified.' };
  } catch { throw bad('token is not valid base64url JSON'); }
});
route('POST', '/api/tools/json', { limit: [120, 60e3] }, ({ body }) => {
  const input = str(body.input, 'input', { max: 500000 });
  try {
    const v = JSON.parse(input);
    return { valid: true, pretty: JSON.stringify(v, null, 2), minified: JSON.stringify(v) };
  } catch (e) { return { valid: false, error: e.message }; }
});
route('GET', '/api/tools/password', { limit: [120, 60e3] }, ({ query }) => {
  const len = Math.min(Math.max(Number(query.length) || 24, 8), 128);
  const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789' + (query.symbols === '0' ? '' : '!@#$%^&*-_=+');
  return { password: Array.from({ length: len }, () => set[crypto.randomInt(set.length)]).join('') };
});
route('GET', '/api/tools/time', { limit: [120, 60e3] }, ({ query }) => {
  const v = query.value; let d;
  if (!v) d = new Date(); else if (/^\d+$/.test(v)) d = new Date(Number(v) < 1e12 ? Number(v) * 1000 : Number(v)); else d = new Date(v);
  if (isNaN(d)) throw bad('could not parse value');
  return { iso: d.toISOString(), unix: Math.floor(d / 1000), unixMs: d.getTime(), utc: d.toUTCString() };
});
route('POST', '/api/tools/url', { limit: [120, 60e3] }, ({ body }) => {
  let u; try { u = new URL(str(body.input, 'input', { max: 4000 })); } catch { throw bad('not a valid absolute URL'); }
  return { protocol: u.protocol, host: u.host, hostname: u.hostname, port: u.port, pathname: u.pathname, hash: u.hash, query: Object.fromEntries(u.searchParams) };
});
route('POST', '/api/tools/hmac', { limit: [120, 60e3] }, ({ body }) => ({
  hmacSha256: crypto.createHmac('sha256', str(body.secret, 'secret', { max: 1000 })).update(str(body.input, 'input', { max: 100000 })).digest('hex'),
}));

// ===== self-documentation =====
route('GET', '/api/docs', { auth: false }, () => ({
  name: 'Ultra Tech API', auth: 'Authorization: Bearer <accessToken> or X-API-Key: <key>',
  routes: c.routes.filter((r) => !r.pattern.startsWith('/hook/') || r.method === 'POST')
    .map((r) => ({ method: r.method, path: r.pattern, auth: r.auth, rateLimit: r.limit ? `${r.limit[0]} per ${Math.round(r.limit[1] / 60000)} min` : undefined })),
}));
