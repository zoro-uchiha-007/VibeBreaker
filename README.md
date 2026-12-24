# VibeBreaker

VibeBreaker finds security vulnerabilities in vibe-coded (AI-generated) web apps and explains how to fix them in plain English, with masked secrets and copy-paste prompts for AI coding tools.

> **Security Warning — Localhost Only (Single-User Mode)**
>
> This version of VibeBreaker is **single-user and binds to `127.0.0.1` only**.
> **Do NOT deploy it publicly** or bind it to `0.0.0.0` until authentication and per-user ownership of scans, reports, and verified domains are implemented.

## Database Status

- **Default (local dev):** SQLite (`backend/vibebreaker.db`).
- **Configured target:** PostgreSQL via SQLAlchemy (`VIBEBREAKER_DATABASE_URL=postgresql://...`).
  Note: PostgreSQL support is configured in code but **untested until run against a live PostgreSQL instance**.
- Check `/api/health` at any time to see which database engine and scanner binaries are active.

## Scanner Tools

VibeBreaker uses established CLI tools directly instead of duplicating their rules in Python:
- **Gitleaks** — secret detection in source code (plus custom gap check for secret-named public frontend env vars)
- **OSV-Scanner** — known vulnerability lookup in dependency lockfiles/manifests (plus custom gap checks for unpinned versions and suspicious install scripts)
- **Semgrep** — static analysis rules (introduced in Phase 3)

If a required binary is missing, the corresponding check is marked `partial` or `not_run` (never silently reported as passing).

## Running Phase 1 Backend & Tests

```powershell
# Start API on localhost only (127.0.0.1:8000)
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# Run Phase 1 test suite
.\backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```
