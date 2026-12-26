'use strict';
// Uptime monitoring: tables, safe checker, scheduler and API routes.
const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns');
const net = require('node:net');
const c = require('./core');
const { db, route, str, id, bad, HttpError, emit } = c;

db.exec(`
CREATE TABLE IF NOT EXISTS monitors(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, url TEXT NOT NULL, interval_min INTEGER NOT NULL DEFAULT 5,
  status TEXT NOT NULL DEFAULT 'pending', last_ms INTEGER, last_code INTEGER,
  next_at INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS checks(
  id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  ok INTEGER NOT NULL, code INTEGER, ms INTEGER, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  started_at INTEGER NOT NULL, ended_at INTEGER, reason TEXT);
CREATE INDEX IF NOT EXISTS idx_checks ON checks(monitor_id, at);
`);

// ---------- block private and internal addresses ----------
const blocked = new net.BlockList();
for (const [ip, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) blocked.addSubnet(ip, bits, 'ipv4');
const global6 = new net.BlockList(); global6.addSubnet('2000::', 3, 'ipv6');
const tunnel6 = new net.BlockList(); tunnel6.addSubnet('2002::', 16, 'ipv6');
const isPublic = (ip) => (net.isIPv4(ip) ? !blocked.check(ip, 'ipv4') : global6.check(ip, 'ipv6') && !tunnel6.check(ip, 'ipv6'));

// Checks the address actually used for the connection, so DNS tricks don't get through.
function safeLookup(host, options, cb) {
  dns.lookup(host, { ...options, all: true }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || list.some((a) => !isPublic(a.address))) return cb(new Error('Address not allowed'));
    if (options.all) return cb(null, list);
    cb(null, list[0].address, list[0].family);
  });
}
function parseUrl(raw) {
  let u; try { u = new URL(raw); } catch { throw bad('url is not valid'); }
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw bad('url must be a plain http or https address');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || (net.isIP(host) && !isPublic(host))) throw bad('That address is not allowed');
  return u;
}
function probe(raw) {
  return new Promise((resolve) => {
    const start = Date.now();
    let timer, req;
    const done = (ok, code, reason) => { clearTimeout(timer); resolve({ ok, code, reason, ms: Date.now() - start }); };
    try {
      const u = parseUrl(raw);
      req = (u.protocol === 'https:' ? https : http).request(u, { method: 'GET', lookup: safeLookup, agent: false, headers: { 'user-agent': 'UltraTech-Monitor' } }, (res) => {
        const code = res.statusCode;
        done(code < 400, code, code < 400 ? null : `HTTP ${code}`);
        res.destroy();
      });
      req.on('error', (e) => done(false, null, e.message));
      timer = setTimeout(() => { done(false, null, 'Timed out'); req.destroy(); }, 15000);
      req.end();
    } catch (e) { done(false, null, e.message); }
  });
}

// ---------- scheduler ----------
const now = () => Math.floor(Date.now() / 1000);
const running = new Set();
async function check(m) {
  if (running.has(m.id)) return;
  running.add(m.id);
  try {
    db.prepare('UPDATE monitors SET next_at=? WHERE id=?').run(now() + m.interval_min * 60, m.id);
    const r = await probe(m.url);
    const cur = db.prepare('SELECT * FROM monitors WHERE id=?').get(m.id);
    if (!cur) return; // deleted while checking
    const status = r.ok ? 'up' : 'down';
    db.prepare('INSERT INTO checks(monitor_id,ok,code,ms,at) VALUES(?,?,?,?,?)').run(m.id, r.ok ? 1 : 0, r.code, r.ms, now());
    db.prepare('UPDATE monitors SET status=?, last_ms=?, last_code=? WHERE id=?').run(status, r.ms, r.code, m.id);
    if (status === 'down' && cur.status !== 'down') {
      db.prepare('INSERT INTO incidents(monitor_id,started_at,reason) VALUES(?,?,?)').run(m.id, now(), r.reason);
      emit(cur.user_id, 'monitor.down', { id: m.id, name: cur.name, url: cur.url, reason: r.reason });
    } else if (status === 'up' && cur.status === 'down') {
      db.prepare('UPDATE incidents SET ended_at=? WHERE monitor_id=? AND ended_at IS NULL').run(now(), m.id);
      emit(cur.user_id, 'monitor.up', { id: m.id, name: cur.name, url: cur.url });
    }
  } catch (e) {
    console.error('[monitor]', e.message);
  } finally {
    running.delete(m.id);
  }
}
function tick() {
  try {
    for (const m of db.prepare('SELECT * FROM monitors WHERE next_at<=? ORDER BY next_at LIMIT 20').all(now())) check(m);
  } catch (e) { console.error('[monitor]', e.message); }
}
setInterval(tick, 30e3).unref();
setInterval(() => {
  try { db.prepare('DELETE FROM checks WHERE at<?').run(now() - 7 * 86400); } catch (e) { console.error('[monitor]', e.message); }
}, 3600e3).unref();

// ---------- routes ----------
const own = (rid, uid) => {
  const row = db.prepare('SELECT * FROM monitors WHERE id=? AND user_id=?').get(id(rid), uid);
  if (!row) throw new HttpError(404, 'Not found');
  return row;
};
route('GET', '/api/monitors', ({ user }) => ({
  monitors: db.prepare(`SELECT m.id,m.name,m.url,m.interval_min intervalMin,m.status,m.last_ms lastMs,m.last_code lastCode,
    (SELECT ROUND(AVG(ok)*100,2) FROM checks k WHERE k.monitor_id=m.id AND k.at>?) uptime24h
    FROM monitors m WHERE m.user_id=? ORDER BY m.id DESC`).all(now() - 86400, user.id),
}));
route('POST', '/api/monitors', { limit: [30, 3600e3] }, ({ user, body }) => {
  const name = str(body.name, 'name', { max: 100 });
  const url = parseUrl(str(body.url, 'url', { max: 500 })).href;
  const interval = body.intervalMin ?? 5;
  if (![1, 5, 10, 15, 30].includes(interval)) throw bad('intervalMin must be 1, 5, 10, 15 or 30');
  if (db.prepare('SELECT COUNT(*) n FROM monitors WHERE user_id=?').get(user.id).n >= 10) throw bad('You can have up to 10 monitors');
  const r = db.prepare('INSERT INTO monitors(user_id,name,url,interval_min) VALUES(?,?,?,?)').run(user.id, name, url, interval);
  const m = db.prepare('SELECT * FROM monitors WHERE id=?').get(r.lastInsertRowid);
  check(m); // first check right away
  return { status: 201, data: { monitor: { id: m.id, name, url, intervalMin: interval, status: 'pending' } } };
});
route('DELETE', '/api/monitors/:id', ({ user, params }) => {
  const m = own(params.id, user.id);
  db.prepare('DELETE FROM monitors WHERE id=?').run(m.id);
  return { ok: true };
});
route('GET', '/api/monitors/:id/checks', ({ user, params }) => {
  const m = own(params.id, user.id);
  return { checks: db.prepare('SELECT ok,code,ms,at FROM checks WHERE monitor_id=? ORDER BY at DESC LIMIT 100').all(m.id) };
});
route('GET', '/api/incidents', ({ user }) => ({
  incidents: db.prepare(`SELECT i.id,m.name,i.started_at startedAt,i.ended_at endedAt,i.reason
    FROM incidents i JOIN monitors m ON m.id=i.monitor_id WHERE m.user_id=? ORDER BY i.id DESC LIMIT 50`).all(user.id),
}));
