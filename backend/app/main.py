from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.api.scans import router as scans_router
from app.api.verify import router as verify_router
from app.config import settings
from app.core.access import is_invite_required, set_invite_cookie, verify_invite_code
from app.core.logging_utils import install_log_redaction
from app.core.rate_limit import enforce_rate_limit
from app.core.session import get_allowed_origins, is_https_request, purge_expired_scans
from app.core.startup_checks import validate_startup_config
from app.core.tools import find_tool
from app.db import database as db_mod
from app.models.schemas import HealthOut


install_log_redaction()


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_startup_config()
    db_mod.init_db()
    db = db_mod.SessionLocal()
    try:
        purge_expired_scans(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.3.0",
    description=(
        "Security scanner for vibe-coded apps with private per-browser session history, "
        "persistent job queue, secret masking, and 7-day auto-deletion."
    ),
    lifespan=lifespan,
)


@app.middleware("http")
async def csrf_and_security_headers_middleware(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
        if fetch_site == "cross-site":
            return JSONResponse(status_code=403, content={"detail": "Cross-site request blocked."})
        origin = (request.headers.get("origin") or "").rstrip("/")
        if origin and origin not in get_allowed_origins():
            return JSONResponse(status_code=403, content={"detail": "Cross-origin request blocked."})

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if settings.public_mode or is_https_request(request):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=list(get_allowed_origins()),
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)

app.include_router(scans_router)
app.include_router(verify_router)


class InviteVerifyRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=256)


@app.post("/api/invite/verify", tags=["system"], dependencies=[Depends(enforce_rate_limit)])
def verify_invite(payload: InviteVerifyRequest, request: Request, response: Response):
    if not is_invite_required():
        return {"ok": True, "invite_required": False}
    if not verify_invite_code(payload.code):
        raise HTTPException(status_code=401, detail="Invalid invite code.")
    set_invite_cookie(request, response)
    return {"ok": True, "invite_required": True}


@app.get("/api/health", response_model=HealthOut, tags=["system"])
def health():
    return HealthOut(
        status="ok",
        app=settings.app_name,
        bind_host=settings.bind_host,
        database=db_mod.get_database_status(),
        tools={
            "gitleaks": find_tool("gitleaks") is not None,
            "osv-scanner": find_tool("osv-scanner") is not None,
            "semgrep": find_tool("semgrep") is not None,
        },
        single_user_localhost_only=not settings.public_mode,
        scans_enabled=bool(settings.scans_enabled),
        invite_required=is_invite_required(),
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.bind_host,
        port=settings.bind_port,
        reload=False,
    )
