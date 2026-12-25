from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.access import enforce_invite
from app.core.engine import log_audit
from app.core.rate_limit import enforce_rate_limit
from app.core.session import (
    enforce_same_origin,
    ensure_session_hash,
    get_existing_session_hash,
)
from app.core.verification import (
    check_domain_ownership,
    generate_verification_token,
    make_dns_txt_instruction,
    make_well_known_instruction,
    normalize_domain,
    verification_expiry,
)
from app.db.database import get_db
from app.db.models import DomainVerification
from app.models.schemas import (
    DomainVerificationOut,
    VerifyCheckResultOut,
    VerifyStartRequest,
)


router = APIRouter(prefix="/api/verify", tags=["verify"])


def _to_out(rec: DomainVerification) -> DomainVerificationOut:
    instr = (
        make_dns_txt_instruction(rec.domain, rec.token)
        if rec.method == "dns_txt"
        else make_well_known_instruction(rec.domain, rec.token)
    )
    return DomainVerificationOut(
        id=rec.id,
        domain=rec.domain,
        method=rec.method,
        token=rec.token,
        instruction=instr,
        verified=bool(rec.verified),
        verified_at=rec.verified_at,
        expires_at=rec.expires_at,
        created_at=rec.created_at,
    )


@router.get("", response_model=list[DomainVerificationOut])
def list_verifications(request: Request, response: Response, db: Session = Depends(get_db)):
    session_hash = ensure_session_hash(request, response)
    rows = (
        db.query(DomainVerification)
        .filter(DomainVerification.owner_session_hash == session_hash)
        .order_by(desc(DomainVerification.created_at))
        .limit(50)
        .all()
    )
    return [_to_out(r) for r in rows]


@router.post(
    "/start",
    response_model=DomainVerificationOut,
    dependencies=[Depends(enforce_same_origin), Depends(enforce_invite), Depends(enforce_rate_limit)],
)
def start_verification(
    payload: VerifyStartRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    session_hash = ensure_session_hash(request, response)
    try:
        domain = normalize_domain(payload.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    token = generate_verification_token()
    rec = DomainVerification(
        owner_session_hash=session_hash,
        domain=domain,
        method=payload.method,
        token=token,
        verified=False,
        expires_at=verification_expiry(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    log_audit(
        db,
        event_type="verify_start",
        status="pending",
        target=domain,
        client_ip=request.client.host if request.client else "unknown",
        details={"method": payload.method, "verification_id": rec.id},
    )
    return _to_out(rec)


@router.post(
    "/{verification_id}/check",
    response_model=VerifyCheckResultOut,
    dependencies=[Depends(enforce_same_origin), Depends(enforce_invite), Depends(enforce_rate_limit)],
)
def run_verification_check(
    verification_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    session_hash = get_existing_session_hash(request)
    if not session_hash:
        raise HTTPException(status_code=404, detail="Verification record not found.")

    rec = (
        db.query(DomainVerification)
        .filter(
            DomainVerification.id == verification_id,
            DomainVerification.owner_session_hash == session_hash,
        )
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail="Verification record not found.")

    ok, msg = check_domain_ownership(
        domain=rec.domain,
        method=rec.method,
        token=rec.token,
    )
    if ok:
        rec.verified = True
        rec.verified_at = datetime.now(timezone.utc)
        rec.expires_at = verification_expiry()
        db.commit()
        db.refresh(rec)

    log_audit(
        db,
        event_type="verify_check",
        status="verified" if ok else "failed",
        target=rec.domain,
        client_ip=request.client.host if request.client else "unknown",
        details={"method": rec.method, "verification_id": rec.id, "message": msg},
    )
    return VerifyCheckResultOut(verification=_to_out(rec), message=msg)
