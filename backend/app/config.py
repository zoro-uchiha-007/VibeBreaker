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

    # Safe upload & extraction limits
    max_zip_bytes: int = 50 * 1024 * 1024          # 50 MB compressed
    max_extracted_bytes: int = 200 * 1024 * 1024   # 200 MB uncompressed
    max_extracted_files: int = 10_000
    scan_timeout_seconds: int = 120

    # Rate limiting (requests per window per client IP)
    rate_limit_requests: int = 30
    rate_limit_window_seconds: int = 60

    # Temp directory root for uploads/clones (always deleted in finally block)
    temp_dir: str = str(BASE_DIR / "tmp_scans")

    # Local dev frontend origins (localhost only)
    cors_origins: list[str] = [
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    ]


settings = Settings()
