from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from starlette.concurrency import run_in_threadpool
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.checks import build_default_registry
from app.config import settings
from app.core.access import enforce_invite, enforce_scans_enabled
from app.core.engine import log_audit, run_scan_pipeline
from app.core.rate_limit import check_global_queue_limit, enforce_rate_limit
from app.core.registry import ScanContext
from app.core.safe_archive import (
    UnsafeArchiveError,
    cleanup_dir,
    make_scan_temp_dir,
    safe_clone_github_repo,
    safe_extract_zip,
    validate_github_url,
)
from app.core.scoring import ScoreItem, calculate_score
from app.core.session import (
    enforce_same_origin,
    ensure_session_hash,
    get_existing_session_hash,
    purge_expired_scans,
)
from app.db.database import get_db
from urllib.parse import urlparse

from app.core.progress import progress_store
from app.core.ssrf import SSRFBlockedError, validate_and_resolve_host
from app.db import database as db_mod
from app.db.models import DomainVerification, Finding, Scan, ScanJob
from app.models.schemas import (
    BulkDismissRequest,
    DismissFindingRequest,
    FindingOut,
    GitHubScanRequest,
    LiveScanRequest,
    ScanDetailOut,
    ScanDiffOut,
    ScanSummaryOut,
)


router = APIRouter(prefix="/api/scans", tags=["scans"])
registry = build_default_registry()


def _coverage_from_scan(scan: Scan) -> dict[str, list[str]]:
    bd = scan.score_breakdown or {}
    cov = bd.get("coverage")
    if isinstance(cov, dict):
        return cov
    return {"ran": [], "partial": [], "not_checked": [], "not_run": [], "error": []}


def _compute_adjusted_score(scan: Scan) -> tuple[int | None, dict | None, int]:
    dismissed_count = sum(1 for f in scan.findings if f.dismissed)
    if scan.score is None:
        return None, None, dismissed_count
    if dismissed_count == 0:
        return scan.score, scan.score_breakdown, 0

    active_items = [
        ScoreItem(check_id=f.check_id, severity=f.severity, confidence=f.confidence)
        for f in scan.findings
        if not f.dismissed
    ]
    adj_score, adj_breakdown = calculate_score(active_items, coverage=_coverage_from_scan(scan))
    return adj_score, adj_breakdown, dismissed_count


def _get_owned_scan(db: Session, scan_id: str, session_hash: str | None) -> Scan:
    """
    Fetch a scan owned by the caller's session.
    Returns 404 for missing, unowned, or another session's scan (never leaks existence).
    """
    if not session_hash:
        raise HTTPException(status_code=404, detail="Scan not found.")
    scan = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.owner_session_hash == session_hash)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


def _to_finding_out(f: Finding) -> FindingOut:
    return FindingOut(
        id=f.id,
        check_id=f.check_id,
        title=f.title,
        severity=f.severity,
        confidence=f.confidence,
        tool_used=f.tool_used,
        location=f.location,
        code_snippet=f.code_snippet,
        explanation=f.explanation,
        suggested_fix=f.suggested_fix,
        ai_prompt=f.ai_prompt,
        fingerprint=f.fingerprint,
        metadata=f.metadata_json,
        dismissed=bool(f.dismissed),
        dismissal_reason=f.dismissal_reason,
        dismissed_at=f.dismissed_at,
    )


def _to_summary(scan: Scan) -> ScanSummaryOut:
    adj_score, _, dismissed_count = _compute_adjusted_score(scan)
    bd = scan.score_breakdown or {}
    return ScanSummaryOut(
        id=scan.id,
        mode=scan.mode,
        target_label=scan.target_label,
        status=scan.status,
        files_scanned=scan.files_scanned,
        score=scan.score,
        adjusted_score=adj_score,
        dismissed_count=dismissed_count,
        score_label=bd.get("score_label"),
        coverage=_coverage_from_scan(scan),
        summary_counts=scan.summary_counts,
        database_engine=scan.database_engine,
        error_message=scan.error_message,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
    )


def _to_detail(scan: Scan) -> ScanDetailOut:
    adj_score, adj_breakdown, dismissed_count = _compute_adjusted_score(scan)
    bd = scan.score_breakdown or {}
    return ScanDetailOut(
        id=scan.id,
        mode=scan.mode,
        target_label=scan.target_label,
        status=scan.status,
        files_scanned=scan.files_scanned,
        score=scan.score,
        adjusted_score=adj_score,
        dismissed_count=dismissed_count,
        score_label=bd.get("score_label"),
        coverage=_coverage_from_scan(scan),
        summary_counts=scan.summary_counts,
        database_engine=scan.database_engine,
        error_message=scan.error_message,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
        score_breakdown=scan.score_breakdown,
        adjusted_score_breakdown=adj_breakdown,
        checks_ran=scan.checks_ran,
        checks_skipped=scan.checks_skipped,
        findings=[_to_finding_out(f) for f in scan.findings],
    )


@router.get("", response_model=list[ScanSummaryOut])
def list_scans(
    request: Request,
    response: Response,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    purge_expired_scans(db)
    session_hash = ensure_session_hash(request, response)
    safe_limit = max(1, min(limit, 200))
    # Only return scans owned by this session; unowned legacy scans stay hidden
    scans = (
        db.query(Scan)
        .filter(Scan.owner_session_hash == session_hash)
        .order_by(desc(Scan.created_at))
        .limit(safe_limit)
        .all()
    )
    return [_to_summary(s) for s in scans]


@router.delete("", dependencies=[Depends(enforce_same_origin)])
def delete_my_history(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    session_hash = get_existing_session_hash(request)
    if not session_hash:
        return {"deleted_scans": 0}
    scans = db.query(Scan).filter(Scan.owner_session_hash == session_hash).all()
    deleted = len(scans)
    for scan in scans:
        db.delete(scan)
    db.commit()
    log_audit(
        db,
        event_type="history_deleted",
        status="completed",
        client_ip=request.client.host if request.client else "unknown",
        details={"deleted_scans": deleted},
    )
    return {"deleted_scans": deleted}


@router.get("/{scan_id}", response_model=ScanDetailOut)
def get_scan(scan_id: str, request: Request, db: Session = Depends(get_db)):
    purge_expired_scans(db)
    session_hash = get_existing_session_hash(request)
    scan = _get_owned_scan(db, scan_id, session_hash)
    return _to_detail(scan)


@router.delete("/{scan_id}", dependencies=[Depends(enforce_same_origin)])
def delete_scan(scan_id: str, request: Request, db: Session = Depends(get_db)):
    session_hash = get_existing_session_hash(request)
    scan = _get_owned_scan(db, scan_id, session_hash)
    db.delete(scan)
    db.commit()
    log_audit(
        db,
        event_type="scan_deleted",
        status="completed",
        scan_id=scan_id,
        client_ip=request.client.host if request.client else "unknown",
    )
    return {"deleted": True, "id": scan_id}


@router.get("/{scan_id}/compare", response_model=ScanDiffOut)
def compare_scans(
    scan_id: str,
    previous_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    """Compare two scans owned by the caller's session and return Fixed / New / Remaining findings."""
    session_hash = get_existing_session_hash(request)
    current = _get_owned_scan(db, scan_id, session_hash)
    previous = _get_owned_scan(db, previous_id, session_hash)

    cur_by_fp = {f.fingerprint: f for f in current.findings if not f.dismissed}
    prev_by_fp = {f.fingerprint: f for f in previous.findings if not f.dismissed}

    fixed = [_to_finding_out(f) for fp, f in prev_by_fp.items() if fp not in cur_by_fp]
    new = [_to_finding_out(f) for fp, f in cur_by_fp.items() if fp not in prev_by_fp]
    remaining = [_to_finding_out(f) for fp, f in cur_by_fp.items() if fp in prev_by_fp]

    score_delta = (
        current.score - previous.score
        if current.score is not None and previous.score is not None
        else None
    )
    return ScanDiffOut(
        current_scan_id=current.id,
        previous_scan_id=previous.id,
        current_target=current.target_label,
        previous_target=previous.target_label,
        current_score=current.score,
        previous_score=previous.score,
        score_delta=score_delta,
        fixed_count=len(fixed),
        new_count=len(new),
        remaining_count=len(remaining),
        fixed=fixed,
        new=new,
        remaining=remaining,
    )


@router.post(
    "/{scan_id}/findings/dismiss-bulk",
    response_model=ScanDetailOut,
    dependencies=[Depends(enforce_same_origin)],
)
def dismiss_findings_bulk(
    scan_id: str,
    payload: BulkDismissRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    session_hash = get_existing_session_hash(request)
    scan = _get_owned_scan(db, scan_id, session_hash)
    now = datetime.now(timezone.utc)
    clean_reason = payload.reason.strip()

    rows = (
        db.query(Finding)
        .filter(Finding.scan_id == scan_id, Finding.id.in_(payload.finding_ids))
        .all()
    )
    for finding in rows:
        finding.dismissed = True
        finding.dismissal_reason = clean_reason
        finding.dismissed_at = now
    db.commit()
    db.refresh(scan)

    log_audit(
        db,
        event_type="findings_dismissed_bulk",
        status="completed",
        scan_id=scan.id,
        client_ip=request.client.host if request.client else "unknown",
        details={"count": len(rows), "reason": clean_reason},
    )
    return _to_detail(scan)


@router.post(
    "/{scan_id}/findings/{finding_id}/dismiss",
    response_model=ScanDetailOut,
    dependencies=[Depends(enforce_same_origin)],
)
def dismiss_finding(
    scan_id: str,
    finding_id: str,
    payload: DismissFindingRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    session_hash = get_existing_session_hash(request)
    scan = _get_owned_scan(db, scan_id, session_hash)
    finding = db.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    finding.dismissed = True
    finding.dismissal_reason = payload.reason.strip()
    finding.dismissed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)

    log_audit(
        db,
        event_type="finding_dismissed",
        status="completed",
        scan_id=scan.id,
        target=finding.location,
        client_ip=request.client.host if request.client else "unknown",
        details={"finding_id": finding.id, "reason": finding.dismissal_reason},
    )
    return _to_detail(scan)


@router.post(
    "/{scan_id}/findings/{finding_id}/restore",
    response_model=ScanDetailOut,
    dependencies=[Depends(enforce_same_origin)],
)
def restore_finding(
    scan_id: str,
    finding_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    session_hash = get_existing_session_hash(request)
    scan = _get_owned_scan(db, scan_id, session_hash)
    finding = db.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    finding.dismissed = False
    finding.dismissal_reason = None
    finding.dismissed_at = None
    db.commit()
    db.refresh(scan)

    log_audit(
        db,
        event_type="finding_restored",
        status="completed",
        scan_id=scan.id,
        target=finding.location,
        client_ip=request.client.host if request.client else "unknown",
        details={"finding_id": finding.id},
    )
    return _to_detail(scan)


@router.post(
    "/code",
    response_model=ScanDetailOut,
    dependencies=[
        Depends(enforce_same_origin),
        Depends(enforce_scans_enabled),
        Depends(enforce_invite),
        Depends(enforce_rate_limit),
    ],
)
async def scan_code_zip(
    request: Request,
    response: Response,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    purge_expired_scans(db)
    session_hash = ensure_session_hash(request, response)
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip archive.")

    client_ip = request.client.host if request.client else "unknown"
    temp_root = make_scan_temp_dir("vb_zip_")
    zip_path = temp_root / "upload.zip"
    extract_dir = temp_root / "src"

    try:
        size = 0
        with open(zip_path, "wb") as out:
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > settings.max_zip_bytes:
                    raise UnsafeArchiveError(
                        f"ZIP exceeds max allowed size ({settings.max_zip_bytes // (1024 * 1024)} MB)."
                    )
                out.write(chunk)

        extract_dir.mkdir(parents=True, exist_ok=True)
        safe_extract_zip(zip_path, extract_dir)
        zip_path.unlink(missing_ok=True)
    except UnsafeArchiveError as exc:
        cleanup_dir(temp_root)
        log_audit(
            db,
            event_type="scan_zip",
            status="rejected",
            target=filename,
            client_ip=client_ip,
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        cleanup_dir(temp_root)
        raise

    if settings.worker_mode == "queue":
        check_global_queue_limit(db)
        total_steps = len(registry.get_for_mode("code"))
        scan = Scan(
            owner_session_hash=session_hash,
            mode="zip",
            target_label=Path(filename).name,
            status="queued",
            database_engine=db_mod.get_database_status()["engine"],
            progress_stage="Queued for isolated worker...",
            progress_completed=0,
            progress_total=total_steps,
            progress_percent=0,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        job = ScanJob(
            scan_id=scan.id,
            owner_session_hash=session_hash,
            mode="zip",
            payload_path=str(extract_dir),
            status="queued",
        )
        db.add(job)
        db.commit()
        return _to_detail(scan)

    scan = await run_in_threadpool(
        run_scan_pipeline,
        db=db,
        registry=registry,
        mode="zip",
        target_label=Path(filename).name,
        context=ScanContext(mode="zip", target_path=extract_dir),
        owner_session_hash=session_hash,
        client_ip=client_ip,
        cleanup_path=temp_root,
    )
    return _to_detail(scan)


def _validate_relative_upload_path(rel_path: str, base_resolved: Path) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise UnsafeArchiveError("Invalid file path in folder upload.")
    normalized = rel_path.replace("\\", "/").lstrip()
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise UnsafeArchiveError(f"Absolute path blocked in folder upload: {rel_path}")
    parts = normalized.split("/")
    if any(p in ("..", ".") or p == "" for p in parts):
        raise UnsafeArchiveError(f"Path traversal or invalid segment blocked: {rel_path}")
    target = (base_resolved / normalized).resolve()
    if base_resolved != target and base_resolved not in target.parents:
        raise UnsafeArchiveError(f"Path traversal blocked: {rel_path}")
    return target


@router.post(
    "/folder",
    response_model=ScanDetailOut,
    dependencies=[
        Depends(enforce_same_origin),
        Depends(enforce_scans_enabled),
        Depends(enforce_invite),
        Depends(enforce_rate_limit),
    ],
)
async def scan_code_folder(
    request: Request,
    response: Response,
    files: list[UploadFile] = File(...),
    paths: str = Form(...),
    folder_name: str = Form("folder-upload"),
    db: Session = Depends(get_db),
):
    purge_expired_scans(db)
    session_hash = ensure_session_hash(request, response)
    client_ip = request.client.host if request.client else "unknown"

    try:
        rel_paths = json.loads(paths)
        if not isinstance(rel_paths, list) or len(rel_paths) != len(files):
            raise UnsafeArchiveError("Folder upload metadata mismatch (paths must match files).")
    except (json.JSONDecodeError, UnsafeArchiveError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if len(files) > settings.max_extracted_files:
        raise HTTPException(
            status_code=400,
            detail=f"Folder exceeds max allowed file count ({settings.max_extracted_files}).",
        )

    temp_root = make_scan_temp_dir("vb_dir_")
    extract_dir = temp_root / "src"
    extract_dir.mkdir(parents=True, exist_ok=True)
    extract_resolved = extract_dir.resolve()
    total_bytes = 0

    try:
        for upload, raw_rel in zip(files, rel_paths):
            target = _validate_relative_upload_path(str(raw_rel), extract_resolved)
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "wb") as out:
                while True:
                    chunk = await upload.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > settings.max_extracted_bytes:
                        raise UnsafeArchiveError(
                            f"Folder exceeds max allowed size ({settings.max_extracted_bytes // (1024 * 1024)} MB)."
                        )
                    out.write(chunk)
    except UnsafeArchiveError as exc:
        cleanup_dir(temp_root)
        log_audit(
            db,
            event_type="scan_folder",
            status="rejected",
            target=folder_name[:200],
            client_ip=client_ip,
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        cleanup_dir(temp_root)
        raise

    safe_label = Path(folder_name.replace("\\", "/")).name or "folder-upload"
    if settings.worker_mode == "queue":
        check_global_queue_limit(db)
        total_steps = len(registry.get_for_mode("code"))
        scan = Scan(
            owner_session_hash=session_hash,
            mode="zip",
            target_label=f"{safe_label} (folder)",
            status="queued",
            database_engine=db_mod.get_database_status()["engine"],
            progress_stage="Queued for isolated worker...",
            progress_completed=0,
            progress_total=total_steps,
            progress_percent=0,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        job = ScanJob(
            scan_id=scan.id,
            owner_session_hash=session_hash,
            mode="zip",
            payload_path=str(extract_dir),
            status="queued",
        )
        db.add(job)
        db.commit()
        return _to_detail(scan)

    scan = await run_in_threadpool(
        run_scan_pipeline,
        db=db,
        registry=registry,
        mode="zip",
        target_label=f"{safe_label} (folder)",
        context=ScanContext(mode="zip", target_path=extract_dir),
        owner_session_hash=session_hash,
        client_ip=client_ip,
        cleanup_path=temp_root,
    )
    return _to_detail(scan)


@router.post(
    "/github",
    response_model=ScanDetailOut,
    dependencies=[
        Depends(enforce_same_origin),
        Depends(enforce_scans_enabled),
        Depends(enforce_invite),
        Depends(enforce_rate_limit),
    ],
)
def scan_github_repo(
    payload: GitHubScanRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    purge_expired_scans(db)
    session_hash = ensure_session_hash(request, response)
    client_ip = request.client.host if request.client else "unknown"
    try:
        canonical = validate_github_url(payload.repo_url)
    except UnsafeArchiveError as exc:
        log_audit(
            db,
            event_type="scan_github",
            status="rejected",
            target=payload.repo_url,
            client_ip=client_ip,
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    temp_root = make_scan_temp_dir("vb_gh_")
    try:
        repo_dir = safe_clone_github_repo(canonical, temp_root)
    except UnsafeArchiveError as exc:
        cleanup_dir(temp_root)
        log_audit(
            db,
            event_type="scan_github",
            status="failed",
            target=canonical,
            client_ip=client_ip,
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        cleanup_dir(temp_root)
        raise

    scan = run_scan_pipeline(
        db=db,
        registry=registry,
        mode="github",
        target_label=canonical.removesuffix(".git"),
        context=ScanContext(mode="github", target_path=repo_dir),
        owner_session_hash=session_hash,
        client_ip=client_ip,
        cleanup_path=temp_root,
    )
    return _to_detail(scan)


@router.get("/{scan_id}/progress")
def get_scan_progress(scan_id: str, request: Request, db: Session = Depends(get_db)):
    """Return persistent step-by-step progress for a scan owned by this browser session."""
    session_hash = get_existing_session_hash(request)
    if not session_hash:
        raise HTTPException(status_code=404, detail="Scan not found.")

    live = progress_store.get(scan_id)
    if live is not None:
        if live.owner_session_hash != session_hash:
            raise HTTPException(status_code=404, detail="Scan not found.")
        return live.to_dict()

    # Persistent DB progress (survives restarts & shared across API/worker containers)
    scan = _get_owned_scan(db, scan_id, session_hash)
    total = max(1, scan.progress_total or 1)
    done = scan.progress_completed or 0
    if scan.status == "completed":
        return {
            "scan_id": scan.id,
            "status": "completed",
            "stage": "Scan complete",
            "completed_steps": total,
            "total_steps": total,
            "percent": 100,
            "error_message": None,
        }
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "stage": scan.progress_stage or (scan.error_message or scan.status),
        "completed_steps": done,
        "total_steps": total,
        "percent": int(scan.progress_percent or 0),
        "error_message": scan.error_message,
    }


def _run_github_scan_worker(
    scan_id: str,
    canonical_url: str,
    target_label: str,
    session_hash: str,
    client_ip: str,
    total_steps: int,
) -> None:
    db = db_mod.SessionLocal()
    temp_root = None
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            return
        progress_store.update(scan_id, stage="Cloning public GitHub repository...", completed_steps=0, total_steps=total_steps, db=db)
        temp_root = make_scan_temp_dir("vb_gh_")
        repo_dir = safe_clone_github_repo(canonical_url, temp_root)
        progress_store.update(scan_id, stage="Repository cloned. Starting static checks...", completed_steps=1, total_steps=total_steps, db=db)

        def on_prog(stage: str, done: int, total: int) -> None:
            # Step 1 is cloning; steps 2..N+1 are the checks
            progress_store.update(scan_id, stage=stage, completed_steps=1 + done, total_steps=1 + total, db=db)

        run_scan_pipeline(
            db=db,
            registry=registry,
            mode="github",
            target_label=target_label,
            context=ScanContext(mode="github", target_path=repo_dir),
            owner_session_hash=session_hash,
            client_ip=client_ip,
            cleanup_path=temp_root,
            existing_scan=scan,
            on_progress=on_prog,
        )
        progress_store.update(scan_id, stage="Scan complete", status="completed", completed_steps=total_steps, total_steps=total_steps, db=db)
    except Exception as exc:
        cleanup_dir(temp_root)
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "failed"
            scan.score = None
            scan.error_message = str(exc)
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
        progress_store.update(scan_id, stage="Scan failed", status="failed", error_message=str(exc), db=db)
    finally:
        db.close()


@router.post(
    "/github/start",
    dependencies=[
        Depends(enforce_same_origin),
        Depends(enforce_scans_enabled),
        Depends(enforce_invite),
        Depends(enforce_rate_limit),
    ],
)
def start_github_scan_async(
    payload: GitHubScanRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    purge_expired_scans(db)
    check_global_queue_limit(db)
    session_hash = ensure_session_hash(request, response)
    client_ip = request.client.host if request.client else "unknown"
    try:
        canonical = validate_github_url(payload.repo_url)
    except UnsafeArchiveError as exc:
        log_audit(
            db,
            event_type="scan_github",
            status="rejected",
            target=payload.repo_url,
            client_ip=client_ip,
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target_label = canonical.removesuffix(".git")
    total_steps = 1 + len(registry.get_for_mode("code"))
    initial_status = "queued" if settings.worker_mode == "queue" else "running"
    scan = Scan(
        owner_session_hash=session_hash,
        mode="github",
        target_label=target_label,
        status=initial_status,
        database_engine=db_mod.get_database_status()["engine"],
        progress_stage="Queued for worker..." if initial_status == "queued" else "Queued...",
        progress_completed=0,
        progress_total=total_steps,
        progress_percent=0,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    if settings.worker_mode == "queue":
        job = ScanJob(
            scan_id=scan.id,
            owner_session_hash=session_hash,
            mode="github",
            target_url=canonical,
            status="queued",
        )
        db.add(job)
        db.commit()
        return {"scan_id": scan.id, "status": "queued", "total_steps": total_steps}

    progress_store.init(scan.id, session_hash, total_steps=total_steps, stage="Queued...", db=db)

    worker = threading.Thread(
        target=_run_github_scan_worker,
        args=(scan.id, canonical, target_label, session_hash, client_ip, total_steps),
        daemon=True,
    )
    worker.start()

    return {"scan_id": scan.id, "status": "running", "total_steps": total_steps}


@router.post(
    "/live",
    response_model=ScanDetailOut,
    dependencies=[
        Depends(enforce_same_origin),
        Depends(enforce_scans_enabled),
        Depends(enforce_invite),
        Depends(enforce_rate_limit),
    ],
)
def scan_live_url(
    payload: LiveScanRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    purge_expired_scans(db)
    session_hash = ensure_session_hash(request, response)
    client_ip = request.client.host if request.client else "unknown"
    target_url = payload.url.strip()

    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Enter a valid http:// or https:// URL.")
    domain = parsed.hostname.lower().rstrip(".")

    # Require unexpired verified ownership belonging to THIS browser session
    now = datetime.now(timezone.utc)
    verified = (
        db.query(DomainVerification)
        .filter(
            DomainVerification.owner_session_hash == session_hash,
            DomainVerification.domain == domain,
            DomainVerification.verified == True,  # noqa: E712
        )
        .all()
    )
    active_verif = [
        v for v in verified
        if v.expires_at is None or (v.expires_at.replace(tzinfo=timezone.utc) if v.expires_at.tzinfo is None else v.expires_at) > now
    ]
    if not active_verif:
        log_audit(
            db,
            event_type="scan_live",
            status="rejected",
            target=target_url,
            client_ip=client_ip,
            details={"reason": "domain_not_verified", "domain": domain},
        )
        raise HTTPException(
            status_code=403,
            detail=f"Domain '{domain}' is not verified for this browser session. Verify ownership at /verify first.",
        )

    # Pre-validate SSRF before starting the live scan pipeline
    try:
        validate_and_resolve_host(target_url)
    except SSRFBlockedError as exc:
        log_audit(
            db,
            event_type="scan_live",
            status="rejected",
            target=target_url,
            client_ip=client_ip,
            details={"reason": f"ssrf_blocked: {exc}"},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scan = run_scan_pipeline(
        db=db,
        registry=registry,
        mode="live",
        target_label=target_url,
        context=ScanContext(mode="live", target_url=target_url),
        owner_session_hash=session_hash,
        client_ip=client_ip,
    )
    return _to_detail(scan)
