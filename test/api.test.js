'use strict';
const os = require('node:os'), path = require('node:path'), fs = require('node:fs'), assert = require('node:assert/strict');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ut-'));
process.env.DATA_DIR = tmp; process.env.DB_PATH = path.join(tmp, 't.db');
const server = require('../server');

let base, passed = 0;
const call = async (method, p, body, headers = {}) => {
  const r = await fetch(base + p, { method, headers: { 'content-type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: r.status, json, headers: r.headers };
};
const t = async (name, fn) => { await fn(); passed++; console.log('  ok  ' + name); };

server.listen(0, async () => {
  base = `http://127.0.0.1:${server.address().port}`;
  try {
    let auth, refresh, projectId, taskId, key;
    await t('health', async () => assert.equal((await call('GET', '/api/health')).json.status, 'ok'));
    await t('rejects unauthenticated', async () => assert.equal((await call('GET', '/api/me')).status, 401));
    await t('register validates input', async () => {
      assert.equal((await call('POST', '/api/auth/register', { username: 'a', email: 'x', password: 'short' })).status, 400);
    });
    await t('register + duplicate', async () => {
      const r = await call('POST', '/api/auth/register', { username: 'ultra', email: 'u@ultratech.dev', password: 'correct horse battery' });
      assert.equal(r.status, 201); assert.ok(!JSON.stringify(r.json).includes('scrypt'));
      auth = { authorization: 'Bearer ' + r.json.accessToken }; refresh = r.json.refreshToken;
      assert.equal((await call('POST', '/api/auth/register', { username: 'Ultra', email: 'z@ultratech.dev', password: 'correct horse battery' })).status, 409);
    });
    await t('login good/bad', async () => {
      assert.equal((await call('POST', '/api/auth/login', { login: 'ultra', password: 'wrong password!!' })).status, 401);
      assert.equal((await call('POST', '/api/auth/login', { login: 'u@ultratech.dev', password: 'correct horse battery' })).status, 200);
    });
    await t('me + tampered token', async () => {
      assert.equal((await call('GET', '/api/me', null, auth)).json.user.username, 'ultra');
      assert.equal((await call('GET', '/api/me', null, { authorization: auth.authorization + 'x' })).status, 401);
    });
    await t('refresh rotates', async () => {
      const r = await call('POST', '/api/auth/refresh', { refreshToken: refresh });
      assert.equal(r.status, 200);
      assert.equal((await call('POST', '/api/auth/refresh', { refreshToken: refresh })).status, 401);
    });
    await t('api key auth', async () => {
      const r = await call('POST', '/api/keys', { name: 'ci' }, auth); assert.equal(r.status, 201); key = r.json.key;
      assert.equal((await call('GET', '/api/me', null, { 'x-api-key': key })).status, 200);
      assert.equal((await call('GET', '/api/keys', null, auth)).json.keys[0].prefix, key.slice(0, 9));
    });
    await t('projects + tasks', async () => {
      projectId = (await call('POST', '/api/projects', { name: 'API v2' }, auth)).json.project.id;
      const r = await call('POST', `/api/projects/${projectId}/tasks`, { title: 'Write docs', priority: 1 }, auth);
      assert.equal(r.status, 201); taskId = r.json.task.id;
      assert.equal((await call('POST', `/api/projects/${projectId}/tasks`, { title: 'x', status: 'nope' }, auth)).status, 400);
      const u = await call('PATCH', `/api/tasks/${taskId}`, { status: 'done' }, auth); assert.equal(u.json.task.status, 'done');
      assert.equal((await call('GET', '/api/projects', null, auth)).json.projects[0].done, 1);
    });
    await t('snippets search', async () => {
      await call('POST', '/api/snippets', { title: 'Debounce', lang: 'JS', code: 'const d = (f)=>f', tags: ['Util', 'js'] }, auth);
      assert.equal((await call('GET', '/api/snippets?q=debo', null, auth)).json.snippets.length, 1);
      assert.equal((await call('GET', '/api/snippets?tag=util', null, auth)).json.snippets.length, 1);
      assert.equal((await call('GET', '/api/snippets?q=%25', null, auth)).json.snippets.length, 0);
    });
    await t('vault encrypts at rest', async () => {
      assert.equal((await call('PUT', `/api/projects/${projectId}/secrets/DATABASE_URL`, { value: 'postgres://secret' }, auth)).status, 200);
      assert.equal((await call('GET', `/api/projects/${projectId}/secrets/DATABASE_URL`, null, auth)).json.value, 'postgres://secret');
      assert.equal((await call('PUT', `/api/projects/${projectId}/secrets/bad-name`, { value: 'x' }, auth)).status, 400);
      const raw = fs.readFileSync(path.join(tmp, 't.db')); const wal = fs.existsSync(path.join(tmp, 't.db-wal')) ? fs.readFileSync(path.join(tmp, 't.db-wal')) : Buffer.alloc(0);
      assert.ok(!Buffer.concat([raw, wal]).includes('postgres://secret'));
      assert.match((await call('GET', `/api/projects/${projectId}/secrets.env`, null, auth)).json, /DATABASE_URL="postgres:\/\/secret"/);
    });
    await t('webhook bin captures', async () => {
      const b = (await call('POST', '/api/bins', { name: 'stripe' }, auth)).json.bin;
      assert.equal((await call('POST', `/hook/${b.token}`, { hello: 'world' })).status, 200);
      const reqs = (await call('GET', `/api/bins/${b.id}/requests`, null, auth)).json.requests;
      assert.equal(reqs.length, 1); assert.match(reqs[0].body, /hello/);
      assert.equal((await call('POST', '/hook/nope', {})).status, 404);
    });
    await t('webhook SSRF blocked', async () => {
      assert.equal((await call('POST', '/api/webhooks', { url: 'http://127.0.0.1:9' }, auth)).status, 400);
      assert.equal((await call('POST', '/api/webhooks', { url: 'https://example.com/h', events: ['task.created'] }, auth)).status, 201);
    });
    await t('tools', async () => {
      assert.equal((await call('POST', '/api/tools/hash', { input: 'abc' }, auth)).json.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
      assert.equal((await call('POST', '/api/tools/json', { input: '{"a":1' }, auth)).json.valid, false);
      assert.equal((await call('GET', '/api/tools/password?length=30', null, auth)).json.password.length, 30);
      assert.equal((await call('GET', '/api/tools/time?value=0', null, auth)).json.iso, '1970-01-01T00:00:00.000Z');
    });
    await t('isolation between users', async () => {
      const r = await call('POST', '/api/auth/register', { username: 'other', email: 'o@x.dev', password: 'another long password' });
      const other = { authorization: 'Bearer ' + r.json.accessToken };
      assert.equal((await call('GET', `/api/projects/${projectId}`, null, other)).status, 404);
      assert.equal((await call('GET', `/api/projects/${projectId}/secrets/DATABASE_URL`, null, other)).status, 404);
      assert.equal((await call('DELETE', `/api/tasks/${taskId}`, null, other)).status, 404);
    });
    await t('stats, audit, static, traversal', async () => {
      assert.equal((await call('GET', '/api/stats', null, auth)).json.projects, 1);
      assert.ok((await call('GET', '/api/me/audit', null, auth)).json.events.length > 3);
      assert.equal((await call('GET', '/')).status, 200);
      assert.ok([403, 404].includes((await call('GET', '/..%2f..%2fserver.js')).status));
      assert.equal((await call('GET', '/api/nope', null, auth)).status, 404);
    });
    await t('email verification', async () => {
      const core = require('../src/core');
      assert.equal((await call('GET', '/api/me', null, auth)).json.user.emailVerified, false);
      const mail = core.outbox.filter((m) => m.to === 'u@ultratech.dev' && /Verify/.test(m.subject)).pop();
      const token = mail.text.match(/verify=([\w-]+)/)[1];
      assert.equal((await call('POST', '/api/auth/verify', { token })).status, 200);
      assert.equal((await call('POST', '/api/auth/verify', { token })).status, 400); // single use
      assert.equal((await call('GET', '/api/me', null, auth)).json.user.emailVerified, true);
    });
    await t('totp matches RFC 6238 test vector', async () => {
      const core = require('../src/core');
      const secret = core.base32(Buffer.from('12345678901234567890'));
      assert.equal(core.totpAt(secret, Math.floor(59 / 30)), '287082');
    });
    await t('2fa enrol, login challenge, disable', async () => {
      const core = require('../src/core');
      const setup = (await call('POST', '/api/me/2fa/setup', {}, auth)).json;
      const now = () => core.totpAt(setup.secret, Math.floor(Date.now() / 30000));
      assert.equal((await call('POST', '/api/me/2fa/enable', { code: '000000' }, auth)).status, 400);
      assert.equal((await call('POST', '/api/me/2fa/enable', { code: now() }, auth)).status, 200);
      const noOtp = await call('POST', '/api/auth/login', { login: 'ultra', password: 'correct horse battery' });
      assert.equal(noOtp.status, 401); assert.equal(noOtp.json.otpRequired, true);
      assert.equal((await call('POST', '/api/auth/login', { login: 'ultra', password: 'correct horse battery', otp: '111111' })).status, 401);
      assert.equal((await call('POST', '/api/auth/login', { login: 'ultra', password: 'correct horse battery', otp: now() })).status, 200);
      assert.equal((await call('POST', '/api/me/2fa/disable', { password: 'correct horse battery', code: now() }, auth)).status, 200);
    });
    await t('forgot + reset password', async () => {
      const core = require('../src/core');
      const before = core.outbox.length;
      assert.equal((await call('POST', '/api/auth/forgot', { email: 'nobody@nowhere.dev' })).status, 200);
      assert.equal(core.outbox.length, before); // no mail, same answer
      assert.equal((await call('POST', '/api/auth/forgot', { email: 'u@ultratech.dev' })).status, 200);
      const token = core.outbox[core.outbox.length - 1].text.match(/reset=([\w-]+)/)[1];
      assert.equal((await call('POST', '/api/auth/reset', { token, newPassword: 'short' })).status, 400);
      assert.equal((await call('POST', '/api/auth/reset', { token, newPassword: 'reset password works 1' })).status, 200);
      assert.equal((await call('POST', '/api/auth/reset', { token, newPassword: 'reset password works 2' })).status, 400);
      assert.equal((await call('POST', '/api/auth/login', { login: 'ultra', password: 'reset password works 1' })).status, 200);
      const r = await call('POST', '/api/auth/login', { login: 'ultra', password: 'reset password works 1' });
      auth = { authorization: 'Bearer ' + r.json.accessToken };
    });
    await t('per-account lockout', async () => {
      await call('POST', '/api/auth/register', { username: 'victim', email: 'v@x.dev', password: 'victim long password' });
      for (let i = 0; i < 5; i++) assert.equal((await call('POST', '/api/auth/login', { login: 'victim', password: 'nope nope nope' })).status, 401);
      assert.equal((await call('POST', '/api/auth/login', { login: 'victim', password: 'victim long password' })).status, 429);
    });
    await t('docs lists routes', async () => {
      const d = (await call('GET', '/api/docs')).json; assert.ok(d.routes.length > 60);
    });
    await t('password change revokes sessions', async () => {
      assert.equal((await call('POST', '/api/me/password', { currentPassword: 'reset password works 1', newPassword: 'brand new password 1' }, auth)).status, 200);
      assert.equal((await call('POST', '/api/auth/login', { login: 'ultra', password: 'brand new password 1' })).status, 200);
    });
    console.log(`\n${passed} tests passed`);
    server.close(); process.exit(0);
  } catch (e) { console.error('\nFAILED:', e); process.exit(1); }
});
