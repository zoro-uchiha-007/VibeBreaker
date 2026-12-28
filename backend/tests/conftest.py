from __future__ import annotations

import hashlib
import shutil
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings
from app.db import database as db_mod
from app.main import app


REAL_DB_PATH = BACKEND_DIR / "vibebreaker.db"


def _file_digest(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@pytest.fixture(scope="session", autouse=True)
def isolate_test_database(tmp_path_factory):
    """
    Redirect all backend tests to a temporary SQLite database and an isolated
    per-run temp scan directory so concurrent runs never collide, and verify
    that the real development database (`backend/vibebreaker.db`) is untouched.
    """
    real_digest_before = _file_digest(REAL_DB_PATH)

    orig_temp_dir = settings.temp_dir
    run_id = uuid.uuid4().hex[:10]
    test_temp_dir = BACKEND_DIR / "tmp_scans_test" / f"pytest_{run_id}"
    test_temp_dir.mkdir(parents=True, exist_ok=True)
    settings.temp_dir = str(test_temp_dir)

    import os
    pg_test_url = os.environ.get("VIBEBREAKER_TEST_DATABASE_URL", "").strip()
    temp_db_path = tmp_path_factory.mktemp("vb_test_db") / "test_vibebreaker.db"
    if pg_test_url:
        test_engine = create_engine(pg_test_url, pool_pre_ping=True)
    else:
        test_engine = create_engine(
            f"sqlite:///{temp_db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    orig_engine = db_mod.engine
    orig_session_local = db_mod.SessionLocal

    # Swap module-level engine and sessionmaker across imported modules
    db_mod.engine = test_engine
    db_mod.SessionLocal = TestSessionLocal

    # Re-create tables in the isolated test DB
    from app.db import models  # noqa: F401
    db_mod.Base.metadata.create_all(bind=test_engine)

    # Also update modules that imported SessionLocal directly
    import app.core.engine as engine_mod
    import app.api.scans as scans_mod
    if hasattr(engine_mod, "SessionLocal"):
        engine_mod.SessionLocal = TestSessionLocal
    if hasattr(scans_mod, "SessionLocal"):
        scans_mod.SessionLocal = TestSessionLocal

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[db_mod.get_db] = _override_get_db

    try:
        yield temp_db_path
    finally:
        app.dependency_overrides.pop(db_mod.get_db, None)
        test_engine.dispose()
        db_mod.engine = orig_engine
        db_mod.SessionLocal = orig_session_local
        settings.temp_dir = orig_temp_dir
        shutil.rmtree(test_temp_dir, ignore_errors=True)

        real_digest_after = _file_digest(REAL_DB_PATH)
        assert real_digest_after == real_digest_before, (
            "Test suite modified the real development database (backend/vibebreaker.db)!"
        )


@pytest.fixture(autouse=True)
def clear_rate_limits_between_tests():
    """Keep tests isolated from each other's sliding-window rate-limit hits (especially on fast CI)."""
    from app.db.models import RateLimitHit

    db = db_mod.SessionLocal()
    try:
        db.query(RateLimitHit).delete()
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()
