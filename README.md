# WebPwn Collective — Admin Panel

*(Product branding renamed from "SentinelAI" — see `IMPLEMENTATION_NOTES.md`
§7 for exactly what changed and what intentionally didn't. Internal
identifiers — Python package/module names, file names like
`sentinelai.html`, API routes, the database file name, directory names —
were left as-is on purpose, for backward compatibility and to avoid
unrelated churn.)*

A secure admin panel (API key management, quota tracking, automatic key
rotation, network/security/audit logging) added in front of the existing
**WebPwn Collective** (formerly SentinelAI) recon tool. See
`IMPLEMENTATION_NOTES.md` for a full account of what was found in the
original project and why things were built the way they were.

## ⚠️ Do this first, regardless of anything else below

The uploaded `Sentinelai_unified.html` had **five live-looking API keys
hardcoded in plaintext** in the client-side JavaScript (Shodan,
VirusTotal, OpenAI, xAI/Grok, NVD). They have been removed from the app in
this delivery, but **rotate/revoke all five in each provider's dashboard
now** — anyone who had viewed that page's source previously could have
copied them.

## Project layout

```
sentinelai-admin/
├── backend/                  FastAPI application (the admin panel's API)
│   ├── app/
│   │   ├── main.py           App entrypoint — mounts everything below
│   │   ├── config.py         Env-var driven settings
│   │   ├── database.py       SQLAlchemy engine/session (SQLite by default)
│   │   ├── models.py         All tables: admins, sessions, API keys,
│   │   │                     rotation policies/history, network logs,
│   │   │                     security events, audit logs
│   │   ├── security.py       Password hashing, secret encryption, CSRF,
│   │   │                     log redaction
│   │   ├── crud.py           Audit/security/network log writers +
│   │   │                     concurrency-safe quota consumption
│   │   ├── rotation_service.py  Auto/manual key rotation logic
│   │   ├── deps.py           Session auth, CSRF, RBAC dependencies
│   │   └── routers/
│   │       ├── auth.py       Login/logout/MFA/admin management
│   │       ├── keys.py       API key CRUD
│   │       ├── rotation.py   Rotation policies + manual rotation + history
│   │       ├── logs.py       Network logs / security events / audit log
│   │       ├── dashboard.py  Aggregated dashboard stats
│   │       └── proxy.py      Server-side calls to Shodan/VirusTotal/NVD/
│   │                         OpenAI/Grok — this is what keeps secrets out
│   │                         of the browser
│   ├── alembic/               Migrations (one initial migration included)
│   ├── tests/                 Pytest suite (35 tests)
│   ├── seed.py                Creates the first Super Admin account
│   ├── requirements.txt
│   └── .env.example
├── frontend/admin/            The admin panel UI (static HTML/CSS/JS,
│                               no build step, no external dependencies)
└── original-app/
    └── sentinelai.html        The original tool, with its hardcoded keys
                                removed and its provider calls rewired to
                                the backend's /api/v2/* proxy endpoints
```

## Setup

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Generate and fill in the two required secrets:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"               # → SESSION_SECRET
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # → ENCRYPTION_KEY
# Edit .env and paste both in.

# Apply the database schema (SQLite file by default, see DATABASE_URL in .env)
python3 -m alembic upgrade head

# Create the first Super Admin (prompts via env vars, see .env.example)
python3 seed.py
# → prints the generated password ONCE if you didn't set SEED_ADMIN_PASSWORD. Save it.

# Run it
python3 -m uvicorn app.main:app --reload --port 8000
```

Then open:
- **Admin panel:** http://localhost:8000/admin/
- **Original SentinelAI tool:** http://localhost:8000/app/sentinelai.html
  (set its sidebar "API Base" field to `http://localhost:8000` and log in
  to the admin panel in the same browser first — the tool now calls the
  backend's proxy endpoints using your session cookie instead of embedding
  provider keys)
- **API docs:** 

## Phase 2 — Port Scanner

A real TCP port scanner lives in the Admin Panel under **Port Scanner**. Nothing
can be scanned until it's on the **Authorized targets** list (IP, CIDR, hostname,
or `*.domain` wildcard) — add targets there first. Scans run for real against
whatever you authorize; there is no demo/simulated mode. Five profiles: Quick,
Standard (1-1024), Extended (1-8000), Full (all 65,535 ports — can take a few
minutes), and Custom. The same view also shows a real Live Feed and Asset
Intelligence table, both derived from actual scan data — nothing fabricated.
See `IMPLEMENTATION_NOTES.md` §8-9 for the full design (SSRF protections,
limits, what's intentionally not exposed over the web API, and known
limitations).

## Network Proxies

**Network Proxies** in the Admin Panel lets you configure an HTTP/HTTPS/SOCKS5
proxy (credentials encrypted at rest, never returned in API responses) and
run a real connection test against it — a genuine protocol handshake, not a
simulated success. A proxy host that resolves to a restricted destination
(loopback, private, link-local, cloud metadata) is rejected unless it's
already on the Authorized Targets list.

## Adding provider API keys

The recon tool can't call Shodan/VirusTotal/OpenAI/Grok/NVD until you add
a key for each provider you want to use, in **Admin Panel → API Keys → New
Key**. Paste the real secret once; it's encrypted at rest and only ever
shown again as a masked preview.

## Environment variables

See `backend/.env.example` for the full list with comments. The two that
matter most:

| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | Signs/identifies admin sessions. Required in production. |
| `ENCRYPTION_KEY` | Encrypts stored provider API keys at rest (Fernet). **Back this up** — losing it means every stored key must be re-entered. Required in production. |

Both are auto-generated as ephemeral dev-only values with a printed
warning if left blank outside `ENV=production`, so nothing is ever
silently hardcoded.

## Running tests

```bash
cd backend
python3 -m pytest tests/ -v
```

35 tests cover: login/lockout/CSRF/RBAC, API key lifecycle, quota
enforcement (including a real concurrent-threads race test), automatic and
manual key rotation (including "no standby available"), log redaction, and
unauthorized-access checks across every admin endpoint.

## Database migrations

```bash
# After changing backend/app/models.py:
python3 -m alembic revision --autogenerate -m "describe the change"
python3 -m alembic upgrade head
```

Switching to Postgres is a one-line change — set `DATABASE_URL` in `.env`
to a `postgresql+psycopg2://...` DSN and run `pip install psycopg2-binary`.

## Roles

- **Super Admin** — everything, including creating other admins and hard-deleting keys.
- **Admin** — create/edit/revoke API keys, configure rotation, read everything.
- **Auditor** — read-only: dashboard, logs, audit trail, key list (no secrets ever shown to anyone, any role).

## Deployment notes (you're currently set up for local/self-hosted)

When you're ready to put this on real infrastructure:
1. Set `ENV=production` — this makes `SESSION_SECRET`/`ENCRYPTION_KEY` required (no silent dev fallback) and tightens default cookie settings (`COOKIE_SECURE=true`).
2. Put it behind HTTPS (the session cookie is `Secure` + `HttpOnly` in production and won't work meaningfully over plain HTTP).
3. Point `DATABASE_URL` at Postgres rather than SQLite if you expect concurrent writers at any real scale.
4. The in-memory rate limiter (`app/rate_limit.py`) is per-process — fine for a single instance; swap for a Redis-backed limiter if you run multiple workers/instances behind a load balancer.
5. Set `CORS_ORIGINS` to your actual frontend origin(s).

## Known limitation / scoping note

"API Key Management" here is scoped to managing the **upstream provider
credentials SentinelAI itself consumes** (Shodan, VirusTotal, OpenAI,
Grok, NVD) — not issuing SentinelAI's own API keys to external third-party
consumers, since nothing in the original project indicated SentinelAI
exposes a public API of its own. If you actually need the latter (e.g. to
let other systems call into SentinelAI with issued keys), that's a
different, additive feature — let me know and it can be built on top of
this foundation.
