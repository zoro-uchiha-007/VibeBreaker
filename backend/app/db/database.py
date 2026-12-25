from __future__ import annotations

from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from app.config import settings


def _make_engine(url: str):
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False})
    return create_engine(url, pool_pre_ping=True)


engine = _make_engine(settings.database_url)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_database_status() -> dict:
    dialect = engine.dialect.name
    if dialect == "sqlite":
        return {
            "engine": "sqlite",
            "note": "Using local SQLite fallback for development. PostgreSQL support is configured in SQLAlchemy/docker-compose.yml but is untested until run against a PostgreSQL instance.",
            "postgresql_tested": False,
        }
    return {
        "engine": dialect,
        "note": f"Connected using {dialect} dialect.",
        "postgresql_tested": dialect == "postgresql",
    }


def init_db() -> None:
    from sqlalchemy import inspect, text
    from app.db import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    # Lightweight schema evolution for existing dev DBs
    insp = inspect(engine)
    if insp.has_table("scans"):
        cols = {c["name"] for c in insp.get_columns("scans")}
        with engine.begin() as conn:
            if "owner_session_hash" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN owner_session_hash VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_scans_owner_session_hash ON scans (owner_session_hash)"))
            if "progress_stage" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN progress_stage VARCHAR(255)"))
            if "progress_completed" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN progress_completed INTEGER NOT NULL DEFAULT 0"))
            if "progress_total" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN progress_total INTEGER NOT NULL DEFAULT 1"))
            if "progress_percent" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN progress_percent INTEGER NOT NULL DEFAULT 0"))
            if "updated_at" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN updated_at TIMESTAMP"))
    if insp.has_table("domain_verifications"):
        cols = {c["name"] for c in insp.get_columns("domain_verifications")}
        if "owner_session_hash" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE domain_verifications ADD COLUMN owner_session_hash VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_domain_verifications_owner_session_hash ON domain_verifications (owner_session_hash)"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
