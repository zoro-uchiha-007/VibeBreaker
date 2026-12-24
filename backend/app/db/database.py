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
    # Lightweight SQLite schema evolution for existing dev DBs
    insp = inspect(engine)
    if insp.has_table("scans"):
        cols = {c["name"] for c in insp.get_columns("scans")}
        if "owner_session_hash" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE scans ADD COLUMN owner_session_hash VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_scans_owner_session_hash ON scans (owner_session_hash)"))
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
