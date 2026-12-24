from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.checks import build_default_registry
from app.config import settings
from app.core.engine import log_audit, run_scan_pipeline
from app.core.rate_limit import enforce_rate_limit
from app.core.registry import ScanContext
from app.core.safe_archive import (
    UnsafeArchiveError,
    cleanup_dir,
    make_scan_temp_dir,
    safe_clone_github_repo,
    safe_extract_zip,
    validate_github_url,
)
from app.db.database import get_db
from app.db.models import Scan
from app.models.schemas import FindingOut, GitHubScanRequest, ScanDetailOut, ScanSummaryOut


router = APIRouter(prefix="/api/scans", tags=["scans"])
registry = build_default_registry()


def _to_summary(scan: Scan) -> ScanSummaryOut:
    return ScanSummaryOut(
        id=scan.id,
        mode=scan.mode,
        target_label=scan.target_label,
        status=scan.status,
        files_scanned=scan.files_scanned,
        score=scan.score,
        summary_counts=scan.summary_counts,
        database_engine=scan.database_engine,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
    )


def _to_detail(scan: Scan) -> ScanDetailOut:
    return ScanDetailOut(
        id=scan.id,
        mode=scan.mode,
        target_label=scan.target_label,
        status=scan.status,
        files_scanned=scan.files_scanned,
        score=scan.score,
        summary_counts=scan.summary_counts,
        database_engine=scan.database_engine,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
        score_breakdown=scan.score_breakdown,
        checks_ran=scan.checks_ran,
        checks_skipped=scan.checks_skipped,
        error_message=scan.error_message,
        findings=[
            FindingOut(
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
            )
            for f in scan.findings
        ],
    )


@router.get("", response_model=list[ScanSummaryOut])
def list_scans(limit: int = 50, db: Session = Depends(get_db)):
    safe_limit = max(1, min(limit, 200))
    scans = db.query(Scan).order_by(desc(Scan.created_at)).limit(safe_limit).all()
    return [_to_summary(s) for s in scans]


@router.get("/{scan_id}", response_model=ScanDetailOut)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _to_detail(scan)


@router.post("/code", response_model=ScanDetailOut, dependencies=[Depends(enforce_rate_limit)])
async def scan_code_zip(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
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
        # Remove the original zip right away; extracted folder is removed in pipeline finally block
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

    scan = run_scan_pipeline(
        db=db,
        registry=registry,
        mode="zip",
        target_label=Path(filename).name,
        context=ScanContext(mode="zip", target_path=extract_dir),
        client_ip=client_ip,
        cleanup_path=temp_root,
    )
    return _to_detail(scan)


@router.post("/github", response_model=ScanDetailOut, dependencies=[Depends(enforce_rate_limit)])
def scan_github_repo(
    payload: GitHubScanRequest,
    request: Request,
    db: Session = Depends(get_db),
):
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
        client_ip=client_ip,
        cleanup_path=temp_root,
    )
    return _to_detail(scan)
