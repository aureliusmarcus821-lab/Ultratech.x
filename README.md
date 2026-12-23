# Ultra Tech backend

A zero-dependency Node.js API for a developer workspace. Needs Node 22.5 or newer. It uses only built-in modules (`node:http`, `node:sqlite`, `node:crypto`), so there is nothing to `npm install`.

## Run

    cp .env.example .env      # then set JWT_SECRET and VAULT_SECRET (openssl rand -hex 32)
    npm start                 # http://localhost:3000
    npm test                  # 23 end-to-end tests

The full dashboard at `/` is wired to the API: sign in, projects with a task board and secrets, snippets, webhook bins, API keys, dev tools and security settings. It has a light and dark theme. Environment variables are read from the process environment, so on a host set them in its dashboard (or run `node --env-file=.env --no-warnings server.js` locally).

## Features

- **Accounts**: scrypt password hashing, JWT access tokens (15 min), rotating refresh tokens (30 days), session list and revoke, password change that signs out everywhere, account deletion.
- **Email verification and password reset**: single-use, expiring links. The forgot-password answer is identical whether or not the email exists.
- **Two-factor authentication**: TOTP (RFC 6238) for any authenticator app, with a login challenge. Tested against the RFC test vector.
- **Brute-force protection**: 5 failed sign-ins lock an account for 15 minutes whatever the source IP, on top of per-IP limits.
- **Self-documenting**: `GET /api/docs` lists every route.
- **API keys**: `X-API-Key: ut_...` works anywhere a Bearer token does. Keys are stored hashed and shown once.
- **Projects and tasks**: kanban-style status (todo, doing, done), priority 1-3, due dates, per-project progress.
- **Snippets**: code library with language, tags and search.
- **Secrets vault**: per-project env vars encrypted with AES-256-GCM, with `.env` export.
- **Webhook bins**: public URL that records any incoming request, for testing Stripe, GitHub and similar webhooks.
- **Outgoing webhooks**: signed (`X-UltraTech-Signature: sha256=<HMAC of raw body>`) events: `project.created`, `project.deleted`, `task.created`, `task.status_changed`.
- **Dev tools**: UUIDs, hashes, base64, JWT decoder, JSON formatter, password generator, timestamp converter, URL parser, HMAC.
- **Safety**: rate limits (global and per sensitive route), audit log, strict validation, ownership checks on every row, SSRF filter on webhook URLs, security headers, body size limit.

## Endpoints

All `/api` routes except health, register, login, refresh, logout and `/hook/*` need `Authorization: Bearer <accessToken>` or `X-API-Key`.

| Area | Routes |
|---|---|
| System | `GET /api/health`, `GET /api/stats`, `GET /api/docs` |
| Auth | `POST /api/auth/register`, `/login`, `/refresh`, `/logout`, `/verify`, `/resend-verification`, `/forgot`, `/reset` |
| 2FA | `POST /api/me/2fa/setup`, `/enable`, `/disable` |
| Account | `GET/PATCH/DELETE /api/me`, `POST /api/me/password`, `GET /api/me/sessions`, `DELETE /api/me/sessions/:id`, `GET /api/me/audit` |
| API keys | `GET/POST /api/keys`, `DELETE /api/keys/:id` |
| Projects | `GET/POST /api/projects`, `GET/PATCH/DELETE /api/projects/:id` |
| Tasks | `GET/POST /api/projects/:id/tasks?status=`, `PATCH/DELETE /api/tasks/:id` |
| Snippets | `GET /api/snippets?q=&lang=&tag=&limit=&offset=`, `POST`, `GET/PATCH/DELETE /api/snippets/:id` |
| Secrets | `GET /api/projects/:id/secrets`, `PUT/GET/DELETE /api/projects/:id/secrets/:NAME`, `GET /api/projects/:id/secrets.env` |
| Bins | `GET/POST /api/bins`, `GET /api/bins/:id/requests`, `DELETE /api/bins/:id`, any method on `/hook/:token` |
| Webhooks | `GET/POST /api/webhooks`, `PATCH/DELETE /api/webhooks/:id` |
| Tools | `GET /api/tools/uuid`, `/password`, `/time`; `POST /api/tools/hash`, `/base64`, `/jwt-decode`, `/json`, `/url`, `/hmac` |

Quick try:

    curl -s localhost:3000/api/auth/register -H 'content-type: application/json' \
      -d '{"username":"me","email":"me@example.com","password":"a long password"}'

## Email

Set `RESEND_API_KEY` (from resend.com) and `MAIL_FROM` to send real verification and reset emails. Set `APP_URL` to your public address (for example `https://ultratech.onrender.com`) so links point to the right place. Without a key, emails are printed to the server log and kept in memory, which is fine for development only. Set `REQUIRE_VERIFIED=1` to block sign-in until the email is verified.

## Deploying on Render

1. Create a **Web Service** from this folder. Build command: none. Start command: `npm start`.
2. Add a **persistent disk** and set `DATA_DIR` to its mount path (for example `/data`). Without a disk, the database is wiped on every deploy and restart.
3. Set `JWT_SECRET` and `VAULT_SECRET` as environment variables. **Back up `VAULT_SECRET`: if you lose it, stored secrets cannot be decrypted.**
4. Set `APP_URL` and the email variables above.
5. Set `DISABLE_REGISTER=1` after you create your own account if the site is private.

## Known limits

- Rate limiting is in memory and per process. It reads `X-Forwarded-For`, which is correct behind Render's proxy. If you expose the server directly, set `TRUST_PROXY=0`.
- Two-factor has no backup codes yet. Losing the authenticator means an admin must reset it in the database.
- The dashboard keeps tokens in `localStorage`, so keep the site free of third-party scripts.
- SQLite suits one server. For multiple instances, move to Postgres.
