# VibeBreaker

VibeBreaker finds security vulnerabilities in vibe-coded (AI-generated) web apps and explains how to fix them in plain English, with masked secrets, coverage transparency, and copy-paste prompts for AI coding tools.

> **Security Warning — Localhost Only**
>
> This version of VibeBreaker binds to `127.0.0.1` only and uses private per-browser session cookies (no user accounts).
> **Do NOT deploy it publicly** or bind it to `0.0.0.0` until full authentication and deployment hardening are implemented.

## Features
- **Code Scan**: Upload a `.zip` archive, drag-and-drop/pick a **local folder** (skips `node_modules`, `.git`, and build output before upload; includes `.env` for masked secret scanning), or scan a **public GitHub repo**. Static analysis only; uploaded code is deleted immediately after scanning.
- **Live URL Scan** (after ownership verification): Prove domain ownership via **DNS TXT** or **`/.well-known/vibebreaker-verify.txt`**. Uses **DNS-rebinding-safe IP pinning** (blocks loopback, RFC1918, cloud metadata, and IPv4-mapped IPv6 on every redirect). Checks `/.env`, `/.git/HEAD`, CORS, security headers, and **same-origin JS bundles** for exposed secrets.
- **Pluggable Scanner Modules**: Gitleaks (`secrets`), OSV-Scanner + npm/PyPI registry & typosquat checks (`dependencies`), local offline Semgrep rules (`database_rules`, `auth_idor`, `client_trust`, `webhooks`, `injection_xss`, `rate_limiting`), and non-destructive HTTP checks (`live_exposure`, `live_headers_cors`).
- **Private Browser History**: 256-bit random `HttpOnly`, `SameSite=Lax` cookie (hashed SHA-256 stored in DB), 404 isolation across sessions, CSRF same-origin enforcement, 7-day auto-delete, and **Delete my history**.

## Database Status
- **Default (local dev):** SQLite (`backend/vibebreaker.db`).
- **Docker / production target:** PostgreSQL 16 via SQLAlchemy + `docker-compose.yml`.
  Note: PostgreSQL and `docker-compose.yml` are configured but **untested locally** because Docker/PostgreSQL are not installed on this machine.
- Check `/api/health` at any time to see the active DB engine and installed scanner binaries.

## Running Locally (PowerShell)

```powershell
# Backend (127.0.0.1:8000)
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# Frontend (127.0.0.1:3000)
cd frontend
npm run dev

# Backend tests (uses isolated temp SQLite DB)
.\backend\.venv\Scripts\python.exe -m pytest backend\tests -v

# Frontend type-check, build, and headless Playwright E2E
cd frontend
npm run typecheck
npm run build
npx playwright test
```
