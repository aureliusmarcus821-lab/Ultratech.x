'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const c = require('./src/core');
require('./src/routes');
require('./src/monitor');
const PUBLIC = path.join(__dirname, 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

function secHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
}
function send(res, status, data, type = 'application/json') {
  const body = type === 'application/json' ? JSON.stringify(data) : data;
  res.writeHead(status, { 'Content-Type': type });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', (d) => { size += d.length; if (size > c.config.maxBody) { reject(new c.HttpError(413, 'Body too large')); req.destroy(); } else chunks.push(d); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  secHeaders(res);
  const ip = ((c.config.trustProxy && req.headers['x-forwarded-for']) || req.socket.remoteAddress || '').split(',')[0].trim();
  const host = req.headers.host || 'localhost';
  const proto = (c.config.trustProxy && req.headers['x-forwarded-proto']) || 'http';
  req.baseUrl = `${proto}://${host}`;
  const url = new URL(req.url, 'http://x');
  const pathname = url.pathname;

  if (c.config.corsOrigin) {
    res.setHeader('Access-Control-Allow-Origin', c.config.corsOrigin);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  }

  try {
    const routable = pathname.startsWith('/api/') || pathname.startsWith('/hook/');
    if (!routable) {
      // static files
      if (req.method !== 'GET' && req.method !== 'HEAD') throw new c.HttpError(405, 'Method not allowed');
      let file = path.normalize(path.join(PUBLIC, pathname === '/' ? 'index.html' : pathname));
      if (!file.startsWith(PUBLIC + path.sep) && file !== PUBLIC) throw new c.HttpError(403, 'Forbidden');
      if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) throw new c.HttpError(404, 'Not found');
      return send(res, 200, fs.readFileSync(file), MIME[path.extname(file)] || 'application/octet-stream');
    }

    const globalWait = c.rateLimit(`g:${ip}`, 300, 60e3);
    if (globalWait) { res.setHeader('Retry-After', globalWait); throw new c.HttpError(429, 'Too many requests'); }

    let matched = null, params = {}; let pathMatch = false;
    for (const r of c.routes) {
      const m = r.re.exec(pathname);
      if (!m) continue;
      pathMatch = true;
      if (r.method !== req.method) continue;
      matched = r; r.keys.forEach((k, i) => { params[k] = decodeURIComponent(m[i + 1]); }); break;
    }
    if (!matched) throw new c.HttpError(pathMatch ? 405 : 404, pathMatch ? 'Method not allowed' : 'Not found');

    if (matched.limit) {
      const wait = c.rateLimit(`${matched.method}:${matched.re}:${ip}`, matched.limit[0], matched.limit[1]);
      if (wait) { res.setHeader('Retry-After', wait); throw new c.HttpError(429, 'Too many requests, slow down'); }
    }
    let user = null;
    if (matched.auth) { user = c.authenticate(req); if (!user) throw new c.HttpError(401, 'Authentication required'); }

    let rawBody = '', body = {};
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      rawBody = await readBody(req);
      if (rawBody && !pathname.startsWith('/hook/')) {
        try { body = JSON.parse(rawBody); } catch { throw new c.HttpError(400, 'Body must be valid JSON'); }
        if (typeof body !== 'object' || body === null || Array.isArray(body)) throw new c.HttpError(400, 'Body must be a JSON object');
      }
    }
    const result = await matched.handler({ req, res, params, query: Object.fromEntries(url.searchParams), body, rawBody, user, ip, ua: req.headers['user-agent'] });
    if (result && result.raw !== undefined) return send(res, 200, result.raw, result.type);
    if (result && typeof result.status === 'number' && 'data' in result) return send(res, result.status, result.data);
    return send(res, 200, result ?? { ok: true });
  } catch (e) {
    if (e instanceof c.HttpError) return send(res, e.status, { error: e.message, ...(e.extra || {}) });
    console.error('[error]', req.method, req.url, e);
    return send(res, 500, { error: 'Internal server error' });
  }
});

if (require.main === module) {
  server.listen(c.config.port, () => console.log(`Ultra Tech API listening on :${c.config.port}`));
  const stop = () => server.close(() => { c.db.close(); process.exit(0); });
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
}
module.exports = server;
