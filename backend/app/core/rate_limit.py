from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.core.session import get_existing_session_hash
from app.db.database import get_db
from app.db.models import RateLimitHit, ScanJob


def _check_bucket(db: Session, bucket_key: str, max_requests: int, window_seconds: int) -> bool:
    """Persistent DB-backed sliding-window check (survives restarts and multi-replica deploys)."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=window_seconds)

    # Prune old rows for this bucket (cheap with index on bucket_key + created_at)
    db.query(RateLimitHit).filter(
        RateLimitHit.bucket_key == bucket_key,
        RateLimitHit.created_at < cutoff,
    ).delete(synchronize_session=False)

    count = (
        db.query(RateLimitHit)
        .filter(
            RateLimitHit.bucket_key == bucket_key,
            RateLimitHit.created_at >= cutoff,
        )
        .count()
    )
    if count >= max_requests:
        db.commit()
        return False

    db.add(RateLimitHit(bucket_key=bucket_key, created_at=now))
    db.commit()
    return True


def _client_ip(request: Request) -> str:
    # Only honor X-Forwarded-For when running behind a trusted reverse proxy in public_mode
    if settings.public_mode:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",", 1)[0].strip()[:64]
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(request: Request, db: Session = Depends(get_db)) -> None:
    """Enforce persistent per-IP AND per-session rate limits."""
    ip = _client_ip(request)
    if not _check_bucket(db, f"ip:{ip}", settings.rate_limit_requests, settings.rate_limit_window_seconds):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for your IP address. Please wait before trying again.",
        )

    session_hash = get_existing_session_hash(request)
    if session_hash:
        if not _check_bucket(
            db,
            f"sess:{session_hash}",
            settings.rate_limit_session_requests,
            settings.rate_limit_window_seconds,
        ):
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded for your browser session. Please wait before trying again.",
            )


def check_global_queue_limit(db: Session) -> None:
    """Reject new queued jobs with 503 if global active/queued job cap is reached."""
    active = (
        db.query(ScanJob)
        .filter(ScanJob.status.in_(("queued", "running")))
        .count()
    )
    if active >= settings.max_queued_jobs:
        raise HTTPException(
            status_code=503,
            detail=f"Scanner queue is full ({active}/{settings.max_queued_jobs} active jobs). Please try again shortly.",
        )
