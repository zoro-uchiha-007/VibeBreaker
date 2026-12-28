# VibeBreaker

VibeBreaker finds security vulnerabilities in vibe-coded (AI-generated) web apps and explains how to fix them in plain English, with masked secrets, honest coverage transparency, and copy-paste prompts for AI coding tools.

- **Live Demo (frontend-only sample data):** https://vibebreaker-demo.vercel.app
- **Repository:** https://github.com/zoro-uchiha-007/VibeBreaker

## Operating Modes

1. **Demo Mode (`NEXT_PUBLIC_DEMO_MODE=true`)**: Frontend-only static sample reports generated from `demo-app/vulnerable` (score `0`, 29 findings) and `demo-app/fixed` (score `100`, 0 findings). Zero backend, database, or uploads. Filters, grouping, fix plan, copy AI prompt, export, compare, and `localStorage` dismiss/restore work in-browser.
2. **Local Mode (default)**: Full static code scanning (ZIP, folder drag-and-drop, public GitHub async with step-based progress) and ownership-verified live URL scanning on `127.0.0.1` using SQLite (`backend/vibebreaker.db`).
3. **Invite-Only Docker / PostgreSQL Queue Mode**:
   - Persistent `ScanJob` queue processed by a separate non-root `worker` (`uid=10001`).
   - Isolated ephemeral non-root scanner container (`backend/Dockerfile.scanner`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, CPU/memory/PID/tmpfs limits, `--network=none`, no DB drivers or secrets).
   - Fail-closed startup validation refuses to start in `public_mode` or `queue` mode with a default DB password, missing invite code, insecure CORS, or disabled sandbox.
   - Persistent DB-backed rate limits (per IP `20/60s`, per session `10/60s`, global queue cap `20`), invite-code gate (`VIBEBREAKER_REQUIRE_INVITE`, `VIBEBREAKER_INVITE_CODE`), and kill switch (`VIBEBREAKER_SCANS_ENABLED`).

## Features
- **Code Scan**: ZIP upload, folder drag-and-drop (skips `node_modules`, `.git`, build output before upload; scans `.env` with masked output), and public GitHub shallow clone (`hooksPath` disabled, symlinks disabled).
- **Live URL Scan**: Requires ownership verification via DNS TXT or `/.well-known/vibebreaker-verify.txt`. Uses DNS-rebinding-safe IP pinning (blocks loopback, RFC1918, link-local/metadata, IPv4-mapped IPv6, and NAT64-wrapped private IPv4). Checks `/.env`, `/.git/HEAD`, CORS, security headers, and up to 20 same-origin JS bundles.
- **Scanner Modules**: Gitleaks (`secrets`), OSV-Scanner + npm/PyPI registry & typosquat checks (`dependencies`, with legitimate libraries such as `grequests` allowlisted), offline Semgrep YAML rules (`database_rules`, `auth_idor`, `client_trust`, `webhooks`, `injection_xss`, `rate_limiting` covering Express inline & separate-handler routes, Sequelize raw SQL, FastAPI, Flask, React, Go, and Java/Kotlin), and non-destructive HTTP checks (`live_exposure`, `live_headers_cors`).
- **Private Browser History**: Random 256-bit `HttpOnly`, `SameSite=Lax` cookie (`vb_session`, `Secure` on HTTPS/public mode); only the SHA-256 hash is stored in the DB. Cross-session requests return `404`. Scans auto-delete after 7 days; includes **Delete my history**.
- **Honest Coverage**: Partial, skipped, or error checks are always shown beside the score and included as explicit warnings in Markdown reports and AI fix prompts — a partial scan never displays a green "all clear" badge.

## Database, Migrations & Verification Status
- **Local dev default:** SQLite (`backend/vibebreaker.db`).
- **Docker / production:** PostgreSQL 16 (`postgres:16-alpine`), tested end-to-end with API → `ScanJob` queue → Worker → isolated `vibebreaker-scanner:latest` container (`--network=none`, non-root `10001`, payload deleted in `finally`).
- **Migrations & backups:** `alembic upgrade head` verified on empty PostgreSQL 16 (7 tables incl. `alembic_version`), plus `pg_dump`/restore roundtrip verified.
- **CI:** GitHub Actions (`.github/workflows/ci.yml`) runs backend pytest (SQLite + PostgreSQL 16), frontend normal + demo builds, Playwright E2E, and Docker image builds (`scanner`, `backend`, `frontend`).
- **Not yet tested:** Full `deploy/docker-compose.prod.yml` host worker execution inside a live Linux VPS/VM with Rootless Docker daemon.

## Running Locally (PowerShell)

```powershell
# Backend (127.0.0.1:8000)
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# Frontend (127.0.0.1:3000)
cd frontend
npm run dev

# Backend tests (isolated temp SQLite DB, or set VIBEBREAKER_TEST_DATABASE_URL for PostgreSQL)
.\backend\.venv\Scripts\pytest.exe backend\tests -q

# Frontend type-check, build, and headless Playwright E2E
cd frontend
npm run typecheck
npm run build
npx playwright test
```

## Production VPS Preparation
See [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md) for the single-VPS setup with Caddy HTTPS, firewall rules, automated PostgreSQL backups, kill switch, rootless Docker/Podman isolation notes, monitoring, and rollback steps.
