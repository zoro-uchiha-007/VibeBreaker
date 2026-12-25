from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBEBREAKER_", env_file=".env", extra="ignore")

    app_name: str = "VibeBreaker"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8000

    # Database: PostgreSQL in production/Docker; SQLite fallback for local dev.
    # Note: PostgreSQL path is implemented via SQLAlchemy but untested until run against Postgres.
    database_url: str = f"sqlite:///{(BASE_DIR / 'vibebreaker.db').as_posix()}"

    # Safe upload & extraction limits (tightened for public hosting)
    max_zip_bytes: int = 25 * 1024 * 1024          # 25 MB compressed
    max_extracted_bytes: int = 100 * 1024 * 1024   # 100 MB uncompressed
    max_extracted_files: int = 5_000
    scan_timeout_seconds: int = 120

    # Persistent rate limiting (requests per window)
    rate_limit_requests: int = 20                  # per IP
    rate_limit_session_requests: int = 10          # per session
    rate_limit_window_seconds: int = 60
    max_queued_jobs: int = 20                      # global queue cap

    # Public hosting / HTTPS / cross-subdomain cookies (app.* + api.*)
    public_mode: bool = False
    cookie_secure: bool = False
    cookie_domain: str | None = None               # e.g. ".yourdomain.com"

    # Kill switch & invite-only access gate (no user accounts)
    scans_enabled: bool = True
    require_invite: bool = False
    invite_code: str = ""

    # Worker & container sandbox execution
    # worker_mode: "inline" (default for local dev/tests) | "queue" (separate worker process)
    worker_mode: str = "inline"
    worker_poll_seconds: float = 1.0
    sandbox_enabled: bool = False
    sandbox_required: bool = False                 # True in invite/public mode: NEVER fall back to host
    sandbox_image: str = "vibebreaker-scanner:latest"
    sandbox_cpus: str = "1"
    sandbox_memory: str = "1g"
    sandbox_tmpfs_mb: int = 256
    sandbox_pids_limit: int = 256
    shared_uploads_dir: str = str(BASE_DIR / "tmp_scans")
    sandbox_host_mount_dir: str | None = None

    # Temp directory root for uploads/clones (always deleted in finally block)
    temp_dir: str = str(BASE_DIR / "tmp_scans")

    # Allowed frontend origins (strict CORS + CSRF allowlist)
    cors_origins: list[str] = [
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    ]


settings = Settings()
