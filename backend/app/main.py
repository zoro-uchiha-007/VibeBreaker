from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.scans import router as scans_router
from app.config import settings
from app.core.tools import find_tool
from app.db.database import get_database_status, init_db
from app.models.schemas import HealthOut


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description=(
        "Localhost-only single-user security scanner for vibe-coded apps. "
        "Do NOT expose publicly until authentication and per-user ownership are added."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

app.include_router(scans_router)


@app.get("/api/health", response_model=HealthOut, tags=["system"])
def health():
    return HealthOut(
        status="ok",
        app=settings.app_name,
        bind_host=settings.bind_host,
        database=get_database_status(),
        tools={
            "gitleaks": find_tool("gitleaks") is not None,
            "osv-scanner": find_tool("osv-scanner") is not None,
            "semgrep": find_tool("semgrep") is not None,
        },
        single_user_localhost_only=True,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.bind_host,
        port=settings.bind_port,
        reload=False,
    )
