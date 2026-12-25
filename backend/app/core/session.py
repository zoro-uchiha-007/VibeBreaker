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

def get_allowed_origins() -> set[str]:
    origins = {o.rstrip("/") for o in settings.cors_origins if o}
    if not settings.public_mode:
        origins.add(f"http://{settings.bind_host}:{settings.bind_port}")
        origins.add(f"http://localhost:{settings.bind_port}")
    return origins


ALLOWED_ORIGINS = get_allowed_origins()


def is_https_request(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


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
        secure_flag = settings.cookie_secure or settings.public_mode or is_https_request(request)
        cookie_kwargs = dict(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_MAX_AGE_SECONDS,
            httponly=True,
            samesite="lax",
            secure=secure_flag,
            path="/",
        )
        if settings.cookie_domain:
            cookie_kwargs["domain"] = settings.cookie_domain
        response.set_cookie(**cookie_kwargs)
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
    allowed = get_allowed_origins()
    if origin and origin not in allowed:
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
