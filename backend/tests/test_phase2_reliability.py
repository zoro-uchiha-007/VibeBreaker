from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.safe_archive import make_scan_temp_dir
from app.db import database as db_mod
from app.db.models import Scan, ScanJob
from app.worker import recover_stuck_jobs, sweep_orphan_temp_dirs


def test_recover_stuck_job_marks_failed_and_deletes_payload():
    payload_root = make_scan_temp_dir("vb_stuck_")
    src_dir = payload_root / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.js").write_text("console.log('x');", encoding="utf-8")

    db = db_mod.SessionLocal()
    try:
        scan = Scan(
            owner_session_hash="b" * 64,
            mode="zip",
            target_label="stuck.zip",
            status="running",
            created_at=datetime.now(timezone.utc) - timedelta(minutes=20),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        job = ScanJob(
            scan_id=scan.id,
            owner_session_hash="b" * 64,
            mode="zip",
            payload_path=str(src_dir),
            status="running",
            started_at=datetime.now(timezone.utc) - timedelta(minutes=20),
        )
        db.add(job)
        db.commit()

        recovered = recover_stuck_jobs(db, stale_seconds=60)
        assert recovered >= 1

        db.refresh(job)
        db.refresh(scan)
        assert job.status == "failed"
        assert scan.status == "failed"
        assert "recovered" in (job.error_message or "").lower()
        assert not payload_root.exists()
    finally:
        db.close()


def test_sweep_orphan_temp_dirs_removes_stale_only():
    stale_dir = make_scan_temp_dir("vb_old_")
    fresh_dir = make_scan_temp_dir("vb_new_")
    old_ts = time.time() - 7200
    os.utime(stale_dir, (old_ts, old_ts))

    removed = sweep_orphan_temp_dirs(max_age_seconds=1800)
    assert removed >= 1
    assert not stale_dir.exists()
    assert fresh_dir.exists()
    fresh_dir.rmdir()
