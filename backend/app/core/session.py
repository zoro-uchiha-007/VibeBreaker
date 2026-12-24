from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request, Response
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import Scan


SESSION_COOKIE_NAME = "vb_session"
SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60  # 7 days
RETENTION_DAYS = 7

ALLOWED_ORIGINS = {
    o.rstrip("/")
    for o in (
        *settings.cors_origins,
        f"http://{settings.bind_host}:{settings.bind_port}",
        f"http://localhost:{settings.bind_port}",
    )
}


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_existing_session_hash(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token or len(token) < 16:
        return None
    return hash_session_token(token)


def ensure_session_hash(request: Request, response: Response) -> str:
    """
    Return the SHA-256 hash of the caller's session cookie, minting a new
    256-bit random HttpOnly SameSite=Lax cookie if none exists.
    Only the hash is stored in the database.
    """
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token or len(token) < 16:
        token = secrets.token_urlsafe(32)
        is_https = request.url.scheme == "https"
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_MAX_AGE_SECONDS,
            httponly=True,
            samesite="lax",
            secure=is_https,
            path="/",
        )
    return hash_session_token(token)


def enforce_same_origin(request: Request) -> None:
    """Block cross-site state-changing requests via Origin and Sec-Fetch-Site checks."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return

    fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
    if fetch_site == "cross-site":
        raise HTTPException(
            status_code=403,
            detail="Cross-site request blocked.",
        )

    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin and origin not in ALLOWED_ORIGINS:
        raise HTTPException(
            status_code=403,
            detail="Cross-origin request blocked.",
        )


def purge_expired_scans(db: Session) -> int:
    """Delete scans older than RETENTION_DAYS (7 days)."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
    expired = db.query(Scan).filter(Scan.created_at < cutoff).all()
    count = len(expired)
    for scan in expired:
        db.delete(scan)
    if count:
        db.commit()
    return count
