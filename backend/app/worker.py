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
from app.core.startup_checks import validate_startup_config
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


def _resolve_sandbox_mount(target_dir: str) -> str:
    """
    If worker runs inside a container with a shared host volume, translate
    the in-container path to the corresponding host path for `docker run -v`.
    """
    if settings.sandbox_host_mount_dir and settings.shared_uploads_dir:
        src = str(target_dir).replace("\\", "/")
        base = str(settings.shared_uploads_dir).rstrip("/\\").replace("\\", "/")
        if src.startswith(base):
            rel = src[len(base):].lstrip("/")
            host_base = settings.sandbox_host_mount_dir.rstrip("/\\")
            return f"{host_base}/{rel}" if rel else host_base
    return target_dir


def _run_in_docker_sandbox(target_dir: str, mode: str, *, allow_network: bool = False, job_id: str | None = None) -> dict:
    """
    Launch an ephemeral, non-root, resource-limited scanner container with:
    - no DB credentials, no invite code, and no app secrets
    - read-only root filesystem and read-only /workspace mount
    - dropped Linux capabilities and no-new-privileges
    - strict CPU, memory, PID, tmpfs, and timeout limits
    - --network=none unless a check explicitly requires registry access
    Never falls back to running scanned code on the host.
    """
    mount_src = _resolve_sandbox_mount(target_dir)
    cmd = [
        "docker", "run", "--rm",
        "--label", "vibebreaker.sandbox=true",
        *(["--label", f"vibebreaker.job_id={job_id}"] if job_id else []),
        "--user", "10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,size={settings.sandbox_tmpfs_mb}m",
        "--pids-limit", str(settings.sandbox_pids_limit),
        "--cpus", str(settings.sandbox_cpus),
        "--memory", str(settings.sandbox_memory),
        "--network", "bridge" if allow_network else "none",
        "-v", f"{mount_src}:/workspace:ro",
        settings.sandbox_image,
        "/workspace",
        mode,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.scan_timeout_seconds,
            check=False,
            stdin=subprocess.DEVNULL,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Isolation sandbox failed (refusing host fallback): {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"Isolation sandbox exited {proc.returncode} (refusing host fallback): {(proc.stderr or '').strip()[:300]}"
        )
    return json.loads(proc.stdout)


def _persist_sandbox_results(db, scan: Scan, payload: dict) -> None:
    from app.core.scoring import ScoreItem, calculate_score

    all_findings = []
    checks_ran = []
    checks_skipped = []
    for res in payload.get("results", []):
        entry = {
            "check_id": res["check_id"],
            "check_name": res["check_name"],
            "status": res["status"],
            "tool_used": res["tool_used"],
            "finding_count": len(res.get("findings", [])),
            "files_analysed": res.get("files_analysed"),
            "note": res.get("note", ""),
        }
        if res["status"] in ("ran", "partial"):
            checks_ran.append(entry)
        else:
            checks_skipped.append(entry)
        for f in res.get("findings", []):
            all_findings.append(f)

    coverage = {
        "ran": [c["check_id"] for c in checks_ran if c["status"] == "ran"],
        "partial": [c["check_id"] for c in checks_ran if c["status"] == "partial"],
        "not_checked": [c["check_id"] for c in checks_skipped if c["status"] == "not_checked"],
        "not_run": [c["check_id"] for c in checks_skipped if c["status"] == "not_run"],
        "error": [c["check_id"] for c in checks_skipped if c["status"] == "error"],
    }
    score_items = [
        ScoreItem(check_id=f["check_id"], severity=f["severity"], confidence=f["confidence"])
        for f in all_findings
    ]
    score, bd = calculate_score(score_items, coverage=coverage)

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
    scan.checks_skipped = checks_skipped
    scan.completed_at = datetime.now(timezone.utc)
    db.commit()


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

        must_sandbox = settings.sandbox_enabled or settings.sandbox_required or settings.public_mode

        if job.mode == "zip":
            from pathlib import Path
            raw_payload = job.payload_path or ""
            payload_dir = Path(_resolve_sandbox_mount(raw_payload)) if settings.sandbox_host_mount_dir else Path(raw_payload)
            temp_root = payload_dir.parent if payload_dir.name == "src" else payload_dir
            if not payload_dir.exists():
                raise RuntimeError("Uploaded payload directory is missing or already deleted.")

            def on_prog(stage: str, done: int, total: int) -> None:
                progress_store.update(scan.id, stage=stage, completed_steps=done, total_steps=total, db=db)

            if must_sandbox:
                progress_store.update(scan.id, stage="Running checks in isolated container...", completed_steps=0, total_steps=total_steps, db=db)
                payload = _run_in_docker_sandbox(str(payload_dir), "zip", allow_network=False)
                _persist_sandbox_results(db, scan, payload)
            else:
                run_scan_pipeline(
                    db=db,
                    registry=registry,
                    mode="zip",
                    target_label=scan.target_label,
                    context=ScanContext(mode="zip", target_path=payload_dir),
                    owner_session_hash=job.owner_session_hash,
                    client_ip="worker",
                    cleanup_path=temp_root,
                    existing_scan=scan,
                    on_progress=on_prog,
                )
        elif job.mode == "github":
            progress_store.update(scan.id, stage="Cloning public GitHub repository...", completed_steps=0, total_steps=total_steps, db=db)
            temp_root = make_scan_temp_dir("vb_gh_")
            repo_dir = safe_clone_github_repo(job.target_url or "", temp_root)
            progress_store.update(scan.id, stage="Repository cloned. Starting static checks...", completed_steps=1, total_steps=total_steps, db=db)

            def on_prog(stage: str, done: int, total: int) -> None:
                progress_store.update(scan.id, stage=stage, completed_steps=1 + done, total_steps=1 + total, db=db)

            if must_sandbox:
                progress_store.update(scan.id, stage="Running checks in isolated container...", completed_steps=1, total_steps=total_steps, db=db)
                payload = _run_in_docker_sandbox(str(repo_dir), "github", allow_network=False)
                _persist_sandbox_results(db, scan, payload)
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
        cleanup_dir(temp_root)
        db.close()


def recover_stuck_jobs(db, stale_seconds: int | None = None) -> int:
    """
    Fail jobs stuck in 'running' past `stale_seconds` (e.g. after worker crash/OOM),
    and delete any leftover uploaded payload directory.
    """
    from datetime import timedelta
    from pathlib import Path

    threshold = stale_seconds if stale_seconds is not None else max(300, settings.scan_timeout_seconds * 2)
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=threshold)
    stuck = (
        db.query(ScanJob)
        .filter(ScanJob.status == "running", ScanJob.started_at < cutoff)
        .all()
    )
    count = 0
    for job in stuck:
        if job.payload_path:
            p = Path(job.payload_path)
            cleanup_dir(p.parent if p.name == "src" else p)
        job.status = "failed"
        job.error_message = "Worker crashed or exceeded maximum scan duration; job recovered as failed."
        job.finished_at = datetime.now(timezone.utc)
        scan = db.query(Scan).filter(Scan.id == job.scan_id).first()
        if scan and scan.status in ("queued", "running"):
            scan.status = "failed"
            scan.score = None
            scan.error_message = job.error_message
            scan.completed_at = datetime.now(timezone.utc)
            progress_store.update(scan.id, stage="Scan failed (recovered)", status="failed", error_message=job.error_message, db=db)
        count += 1
    if count:
        db.commit()
        logger.warning("Recovered %d stuck scan job(s).", count)
    return count


def sweep_orphan_temp_dirs(db=None, max_age_seconds: int = 1800) -> int:
    """
    Remove leftover `vb_*` temp directories older than max_age_seconds.
    CRITICAL: Never deletes directories referenced by any `queued` or `running` ScanJob,
    even if those jobs have waited longer than max_age_seconds (e.g. 20 queued jobs x 120s).
    """
    from pathlib import Path

    root = Path(settings.temp_dir)
    if not root.exists():
        return 0

    protected: set[Path] = set()
    if db is not None:
        active_jobs = (
            db.query(ScanJob)
            .filter(ScanJob.status.in_(("queued", "running")), ScanJob.payload_path.isnot(None))
            .all()
        )
        for j in active_jobs:
            p = Path(j.payload_path).resolve()
            protected.add(p)
            protected.add(p.parent)

    now = time.time()
    removed = 0
    for child in root.iterdir():
        if not child.is_dir() or not child.name.startswith("vb_"):
            continue
        resolved = child.resolve()
        if resolved in protected:
            continue
        try:
            if (now - child.stat().st_mtime) > max_age_seconds:
                cleanup_dir(child)
                removed += 1
        except OSError:
            pass
    if removed:
        logger.info("Cleaned up %d orphaned temp directory(ies).", removed)
    return removed


def cleanup_orphan_sandbox_containers(max_age_seconds: int = 600) -> int:
    """Force-remove orphaned scanner containers labeled `vibebreaker.sandbox=true`."""
    try:
        proc = subprocess.run(
            ["docker", "ps", "-a", "--filter", "label=vibebreaker.sandbox=true", "--format", "{{.ID}} {{.CreatedAt}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return 0
    except (OSError, subprocess.TimeoutExpired):
        return 0

    removed = 0
    for line in proc.stdout.strip().splitlines():
        parts = line.split(" ", 1)
        cid = parts[0].strip()
        if not cid:
            continue
        try:
            rm = subprocess.run(["docker", "rm", "-f", cid], capture_output=True, text=True, timeout=10, check=False)
            if rm.returncode == 0:
                removed += 1
        except (OSError, subprocess.TimeoutExpired):
            pass
    if removed:
        logger.warning("Removed %d orphaned sandbox container(s).", removed)
    return removed


def main() -> int:
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)
    validate_startup_config()
    db_mod.init_db()
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    logger.info("VibeBreaker worker started (id=%s, sandbox=%s)", worker_id, settings.sandbox_enabled)

    last_sweep = 0.0
    while not _stop:
        now = time.time()
        if now - last_sweep >= 60.0:
            db_sweep = db_mod.SessionLocal()
            try:
                recover_stuck_jobs(db_sweep)
                sweep_orphan_temp_dirs(db=db_sweep)
            finally:
                db_sweep.close()
            cleanup_orphan_sandbox_containers()
            last_sweep = now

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
