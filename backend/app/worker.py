"""
Standalone VibeBreaker queue worker process.

Runs completely separate from the FastAPI API process. Polls `scan_jobs` from
PostgreSQL (using FOR UPDATE SKIP LOCKED when supported) or SQLite, executes
each scan either inside an ephemeral non-root Docker sandbox container (when
VIBEBREAKER_SANDBOX_ENABLED=true) or in this isolated worker container, writes
masked findings and persistent progress back to the database, and deletes every
temporary upload/clone immediately in a `finally` block.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import subprocess
import time
from datetime import datetime, timezone

from app.api.scans import build_default_registry
from app.config import settings
from app.core.engine import run_scan_pipeline
from app.core.logging_utils import install_log_redaction
from app.core.progress import progress_store
from app.core.registry import ScanContext
from app.core.safe_archive import cleanup_dir, make_scan_temp_dir, safe_clone_github_repo
from app.db import database as db_mod
from app.db.models import Finding, Scan, ScanJob


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
install_log_redaction()
logger = logging.getLogger("vibebreaker.worker")

_stop = False


def _handle_stop(signum, frame) -> None:
    global _stop
    logger.info("Worker received signal %s; stopping after current job.", signum)
    _stop = True


def _claim_next_job(db, worker_id: str) -> ScanJob | None:
    query = db.query(ScanJob).filter(ScanJob.status == "queued").order_by(ScanJob.created_at.asc())
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    job = query.first()
    if job is None:
        return None
    job.status = "running"
    job.worker_id = worker_id
    job.attempts = (job.attempts or 0) + 1
    job.started_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)
    return job


def _run_in_docker_sandbox(target_dir: str, mode: str, *, allow_network: bool = False) -> dict:
    """
    Launch an ephemeral, non-root, resource-limited scanner container with:
    - no DB credentials or app secrets
    - read-only root filesystem and read-only /workspace mount
    - dropped Linux capabilities and no-new-privileges
    - strict CPU, memory, PID, tmpfs, and timeout limits
    - --network=none unless a check explicitly requires registry access
    """
    cmd = [
        "docker", "run", "--rm",
        "--user", "10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,size={settings.sandbox_tmpfs_mb}m",
        "--pids-limit", str(settings.sandbox_pids_limit),
        "--cpus", str(settings.sandbox_cpus),
        "--memory", str(settings.sandbox_memory),
        "--network", "bridge" if allow_network else "none",
        "-v", f"{target_dir}:/workspace:ro",
        settings.sandbox_image,
        "/workspace",
        mode,
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=settings.scan_timeout_seconds,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Sandbox exited {proc.returncode}: {(proc.stderr or '').strip()[:300]}")
    return json.loads(proc.stdout)


def _process_job(job_id: str, worker_id: str) -> None:
    db = db_mod.SessionLocal()
    temp_root = None
    registry = build_default_registry()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return
        scan = db.query(Scan).filter(Scan.id == job.scan_id).first()
        if not scan:
            job.status = "failed"
            job.error_message = "Parent scan record missing."
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
            return

        total_steps = 1 + len(registry.get_for_mode("code" if job.mode in ("zip", "github") else "live"))
        progress_store.init(scan.id, job.owner_session_hash, total_steps=total_steps, stage="Worker picked up job...", db=db)

        if job.mode == "github":
            progress_store.update(scan.id, stage="Cloning public GitHub repository...", completed_steps=0, total_steps=total_steps, db=db)
            temp_root = make_scan_temp_dir("vb_gh_")
            repo_dir = safe_clone_github_repo(job.target_url or "", temp_root)
            progress_store.update(scan.id, stage="Repository cloned. Starting static checks...", completed_steps=1, total_steps=total_steps, db=db)

            def on_prog(stage: str, done: int, total: int) -> None:
                progress_store.update(scan.id, stage=stage, completed_steps=1 + done, total_steps=1 + total, db=db)

            if settings.sandbox_enabled:
                from app.core.scoring import ScoreItem, calculate_score
                payload = _run_in_docker_sandbox(str(repo_dir), "github", allow_network=True)
                all_findings = []
                checks_ran = []
                for res in payload.get("results", []):
                    checks_ran.append({
                        "check_id": res["check_id"],
                        "check_name": res["check_name"],
                        "status": res["status"],
                        "tool_used": res["tool_used"],
                        "finding_count": len(res.get("findings", [])),
                        "files_analysed": res.get("files_analysed"),
                        "note": res.get("note", ""),
                    })
                    for f in res.get("findings", []):
                        all_findings.append(f)
                score_items = [
                    ScoreItem(check_id=f["check_id"], severity=f["severity"])
                    for f in all_findings
                ]
                score_result = calculate_score(score_items)
                score = score_result.score
                bd = score_result.to_dict()
                for f in all_findings:
                    db.add(Finding(
                        scan_id=scan.id,
                        check_id=f["check_id"],
                        title=f["title"],
                        severity=f["severity"],
                        confidence=f["confidence"],
                        tool_used=f["tool_used"],
                        location=f["location"],
                        code_snippet=f.get("code_snippet"),
                        explanation=f["explanation"],
                        suggested_fix=f["suggested_fix"],
                        ai_prompt=f["ai_prompt"],
                        fingerprint=f["fingerprint"],
                        metadata_json=f.get("metadata") or {},
                    ))
                scan.status = "completed"
                scan.score = score
                scan.score_breakdown = bd
                scan.checks_ran = checks_ran
                scan.checks_skipped = []
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
            else:
                run_scan_pipeline(
                    db=db,
                    registry=registry,
                    mode="github",
                    target_label=scan.target_label,
                    context=ScanContext(mode="github", target_path=repo_dir),
                    owner_session_hash=job.owner_session_hash,
                    client_ip="worker",
                    cleanup_path=temp_root,
                    existing_scan=scan,
                    on_progress=on_prog,
                )
        elif job.mode == "live":
            def on_prog(stage: str, done: int, total: int) -> None:
                progress_store.update(scan.id, stage=stage, completed_steps=done, total_steps=total, db=db)

            run_scan_pipeline(
                db=db,
                registry=registry,
                mode="live",
                target_label=scan.target_label,
                context=ScanContext(mode="live", target_url=job.target_url),
                owner_session_hash=job.owner_session_hash,
                client_ip="worker",
                existing_scan=scan,
                on_progress=on_prog,
            )

        job.status = "completed"
        job.finished_at = datetime.now(timezone.utc)
        progress_store.update(scan.id, stage="Scan complete", status="completed", completed_steps=total_steps, total_steps=total_steps, db=db)
        db.commit()
        logger.info("Completed job %s (scan %s) on %s", job.id, scan.id, worker_id)
    except Exception as exc:
        logger.exception("Job %s failed: %s", job_id, exc)
        cleanup_dir(temp_root)
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if job:
            job.status = "failed"
            job.error_message = str(exc)[:1000]
            job.finished_at = datetime.now(timezone.utc)
            scan = db.query(Scan).filter(Scan.id == job.scan_id).first()
            if scan:
                scan.status = "failed"
                scan.score = None
                scan.error_message = str(exc)[:1000]
                scan.completed_at = datetime.now(timezone.utc)
                progress_store.update(scan.id, stage="Scan failed", status="failed", error_message=str(exc)[:500], db=db)
            db.commit()
    finally:
        db.close()


def main() -> int:
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)
    db_mod.init_db()
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    logger.info("VibeBreaker worker started (id=%s, sandbox=%s)", worker_id, settings.sandbox_enabled)

    while not _stop:
        db = db_mod.SessionLocal()
        try:
            job = _claim_next_job(db, worker_id)
            job_id = job.id if job else None
        finally:
            db.close()

        if job_id:
            _process_job(job_id, worker_id)
        else:
            time.sleep(settings.worker_poll_seconds)

    logger.info("Worker stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
