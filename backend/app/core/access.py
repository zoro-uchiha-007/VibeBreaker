from __future__ import annotations

import hashlib
import secrets

from fastapi import HTTPException, Request, Response

from app.config import settings
from app.core.session import SESSION_MAX_AGE_SECONDS, is_https_request


INVITE_COOKIE_NAME = "vb_invite"


def is_invite_required() -> bool:
    return bool(settings.require_invite or settings.invite_code.strip())


def _invite_hash(code: str) -> str:
    return hashlib.sha256(f"vb-invite:{code.strip()}".encode("utf-8")).hexdigest()


def verify_invite_code(candidate: str | None) -> bool:
    expected = settings.invite_code.strip()
    if not expected:
        return not settings.require_invite
    if not candidate:
        return False
    return secrets.compare_digest(candidate.strip(), expected)


def has_valid_invite(request: Request) -> bool:
    if not is_invite_required():
        return True
    expected = settings.invite_code.strip()
    if not expected:
        return False

    header_code = request.headers.get("x-invite-code")
    if header_code and secrets.compare_digest(header_code.strip(), expected):
        return True

    cookie_hash = request.cookies.get(INVITE_COOKIE_NAME)
    if cookie_hash and secrets.compare_digest(cookie_hash, _invite_hash(expected)):
        return True
    return False


def set_invite_cookie(request: Request, response: Response) -> None:
    expected = settings.invite_code.strip()
    if not expected:
        return
    secure_flag = settings.cookie_secure or settings.public_mode or is_https_request(request)
    kwargs = dict(
        key=INVITE_COOKIE_NAME,
        value=_invite_hash(expected),
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=secure_flag,
        path="/",
    )
    if settings.cookie_domain:
        kwargs["domain"] = settings.cookie_domain
    response.set_cookie(**kwargs)


def enforce_invite(request: Request) -> None:
    if not has_valid_invite(request):
        raise HTTPException(
            status_code=401,
            detail="Valid invite code required.",
        )


def enforce_scans_enabled() -> None:
    if not settings.scans_enabled:
        raise HTTPException(
            status_code=503,
            detail="New scans are temporarily disabled by the administrator.",
        )
