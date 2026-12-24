from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal

from sqlalchemy.orm import Session

from app.core.registry import CheckMode, CheckRegistry, CheckResult, ScanContext
from app.core.safe_archive import cleanup_dir
from app.core.scoring import ScoreItem, calculate_score
from app.db.database import get_database_status
from app.db.models import AuditLog, Finding, Scan


COUNT_SKIP_DIRS = {".git", "__pycache__"}


def _count_files(root: Path | None) -> int:
    if not root or not root.exists():
        return 0
    count = 0
    for _, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in COUNT_SKIP_DIRS]
        count += len(filenames)
    return count


def log_audit(
    db: Session,
    *,
    event_type: str,
    status: str,
    scan_id: str | None = None,
    target: str | None = None,
    client_ip: str | None = None,
    details: dict | None = None,
) -> None:
    entry = AuditLog(
        event_type=event_type,
        scan_id=scan_id,
        target=target,
        client_ip=client_ip,
        status=status,
        details=details or {},
    )
    db.add(entry)
    db.commit()


def run_scan_pipeline(
    *,
    db: Session,
    registry: CheckRegistry,
    mode: Literal["zip", "github", "live"],
    target_label: str,
    context: ScanContext,
    owner_session_hash: str | None = None,
    client_ip: str | None = None,
    cleanup_path=None,
    existing_scan: Scan | None = None,
    on_progress: Callable[[str, int, int], None] | None = None,
) -> Scan:
    """
    Execute all registered checks for the given mode, score the findings,
    persist Scan + Findings + AuditLog, and always delete temporary extracted code.
    An empty upload or failed/empty clone is never scored 100.
    """
    db_status = get_database_status()
    if existing_scan is not None:
        scan = existing_scan
        scan.status = "running"
        scan.database_engine = db_status["engine"]
        db.commit()
        db.refresh(scan)
    else:
        scan = Scan(
            owner_session_hash=owner_session_hash,
            mode=mode,
            target_label=target_label,
            status="running",
            database_engine=db_status["engine"],
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

    context.scan_id = scan.id
    check_mode: CheckMode = "live" if mode == "live" else "code"

    checks_ran: list[dict] = []
    checks_skipped: list[dict] = []
    coverage: dict[str, list[str]] = {
        "ran": [],
        "partial": [],
        "not_checked": [],
        "not_run": [],
        "error": [],
    }
    all_drafts = []

    try:
        if check_mode == "code":
            files_scanned = _count_files(context.target_path)
            scan.files_scanned = files_scanned
            if files_scanned == 0:
                scan.status = "failed"
                scan.score = None
                scan.score_breakdown = {
                    "final_score": None,
                    "score_label": "No files scanned — empty upload or clone is never scored 100",
                    "coverage": coverage,
                }
                scan.error_message = "No files were found to scan. Empty uploads or clones cannot receive a security score."
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(scan)
                log_audit(
                    db,
                    event_type=f"scan_{mode}",
                    status="failed",
                    scan_id=scan.id,
                    target=target_label,
                    client_ip=client_ip,
                    details={"reason": "empty_target", "files_scanned": 0},
                )
                return scan

        checks_for_mode = registry.get_for_mode(check_mode)
        total_checks = len(checks_for_mode)

        for idx, check in enumerate(checks_for_mode):
            if on_progress:
                on_progress(f"Running {check.name}...", idx, total_checks)
            try:
                result: CheckResult = check.run(context)
            except Exception as exc:  # isolate individual check failures
                result = CheckResult(
                    check_id=check.id,
                    check_name=check.name,
                    status="error",
                    tool_used="unknown",
                    note=f"Check failed unexpectedly: {type(exc).__name__}",
                )

            summary = {
                "check_id": result.check_id,
                "check_name": result.check_name,
                "status": result.status,
                "tool_used": result.tool_used,
                "finding_count": len(result.findings),
                "files_analysed": result.files_analysed,
                "note": result.note,
            }
            coverage.setdefault(result.status, []).append(result.check_id)
            if result.status in ("ran", "partial"):
                checks_ran.append(summary)
            else:
                checks_skipped.append(summary)
            all_drafts.extend(result.findings)
            if on_progress:
                on_progress(f"Completed {check.name}", idx + 1, total_checks)

        score_items = [
            ScoreItem(check_id=d.check_id, severity=d.severity, confidence=d.confidence)
            for d in all_drafts
        ]
        score, breakdown = calculate_score(score_items, coverage=coverage)

        for draft in all_drafts:
            db.add(
                Finding(
                    scan_id=scan.id,
                    check_id=draft.check_id,
                    title=draft.title[:255],
                    severity=draft.severity,
                    confidence=draft.confidence,
                    tool_used=draft.tool_used[:64],
                    location=draft.location[:512],
                    code_snippet=draft.code_snippet,
                    explanation=draft.explanation,
                    suggested_fix=draft.suggested_fix,
                    ai_prompt=draft.ai_prompt,
                    fingerprint=draft.fingerprint[:128],
                    metadata_json=draft.metadata,
                )
            )

        scan.status = "completed"
        scan.score = score
        scan.score_breakdown = breakdown
        scan.checks_ran = checks_ran
        scan.checks_skipped = checks_skipped
        scan.summary_counts = breakdown["severity_counts"]
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(scan)

        log_audit(
            db,
            event_type=f"scan_{mode}",
            status="completed",
            scan_id=scan.id,
            target=target_label,
            client_ip=client_ip,
            details={
                "files_scanned": scan.files_scanned,
                "score": score,
                "finding_count": len(all_drafts),
                "coverage": coverage,
            },
        )
        return scan
    except Exception as exc:
        scan.status = "failed"
        scan.score = None
        scan.error_message = str(exc)
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        log_audit(
            db,
            event_type=f"scan_{mode}",
            status="failed",
            scan_id=scan.id,
            target=target_label,
            client_ip=client_ip,
            details={"error": str(exc)},
        )
        raise
    finally:
        cleanup_dir(cleanup_path)
