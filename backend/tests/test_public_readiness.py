from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks.auth_idor import AuthIdorCheck
from app.checks.rate_limiting import RateLimitingCheck
from app.config import settings
from app.core.logging_utils import redact_log_text
from app.core.progress import progress_store
from app.core.rate_limit import check_global_queue_limit
from app.core.registry import ScanContext
from app.db import database as db_mod
from app.db.models import RateLimitHit, Scan, ScanJob
from app.main import app


def test_secret_log_redaction():
    sample = (
        "Cookie: vb_session=supersecrettoken123456; "
        "Authorization: Bearer abc.def.ghi; "
        "token=ghp_DemoToken1234567890abcdef; "
        "key=sb_secret_DemoSecretValue12345"
    )
    redacted = redact_log_text(sample)
    assert "supersecrettoken123456" not in redacted
    assert "abc.def.ghi" not in redacted
    assert "ghp_DemoToken1234567890abcdef" not in redacted
    assert "sb_secret_DemoSecretValue12345" not in redacted


def test_persistent_progress_and_queue_limit(monkeypatch):
    db = db_mod.SessionLocal()
    try:
        scan = Scan(
            owner_session_hash="a" * 64,
            mode="github",
            target_label="https://github.com/octocat/Hello-World",
            status="queued",
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        progress_store.init(scan.id, "a" * 64, total_steps=5, stage="Queued", db=db)
        progress_store.update(scan.id, stage="Running secrets", completed_steps=3, total_steps=5, db=db)

        db.refresh(scan)
        assert scan.progress_completed == 3
        assert scan.progress_total == 5
        assert scan.progress_percent == 60
        assert scan.progress_stage == "Running secrets"

        # Fill queue up to cap (set cap to 1 for test)
        monkeypatch.setattr(settings, "max_queued_jobs", 1)
        job = ScanJob(scan_id=scan.id, owner_session_hash="a" * 64, mode="github", status="queued")
        db.add(job)
        db.commit()

        with pytest.raises(HTTPException) as exc:
            check_global_queue_limit(db)
        assert exc.value.status_code == 503
    finally:
        db.close()


def test_https_security_headers_and_secure_cookie(monkeypatch):
    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    monkeypatch.setattr(settings, "sandbox_required", True)
    monkeypatch.setattr(settings, "cookie_secure", True)
    monkeypatch.setattr(settings, "cookie_domain", ".example.com")
    monkeypatch.setattr(settings, "cors_origins", ["https://app.example.com"])

    with TestClient(app) as client:
        res = client.get("/api/scans", headers={"X-Forwarded-Proto": "https"})
        assert res.status_code == 200
        assert res.headers.get("x-content-type-options") == "nosniff"
        assert res.headers.get("x-frame-options") == "DENY"
        assert "max-age=" in (res.headers.get("strict-transport-security") or "")
        set_cookie = (res.headers.get("set-cookie") or "").lower()
        assert "httponly" in set_cookie
        assert "secure" in set_cookie
        assert "domain=.example.com" in set_cookie


def test_express_sensitive_get_and_rate_limit_rules():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        vuln_js = root / "vuln.js"
        vuln_js.write_text(
            "\n".join([
                "app.get('/api/admin/users', async (req, res) => {",
                "  const users = await db.user.findMany();",
                "  res.json(users);",
                "});",
                "router.post('/api/signup', function(req, res) {",
                "  return createUser(req.body);",
                "});",
            ]),
            encoding="utf-8",
        )
        safe_js = root / "safe.js"
        safe_js.write_text(
            "\n".join([
                "app.get('/api/admin/users', requireAdmin, async (req, res) => {",
                "  if (!req.user?.isAdmin) return res.status(403).end();",
                "  const users = await db.user.findMany();",
                "  res.json(users);",
                "});",
                "router.post('/api/signup', rateLimit({ max: 10 }), function(req, res) {",
                "  return createUser(req.body);",
                "});",
            ]),
            encoding="utf-8",
        )

        ctx = ScanContext(mode="zip", target_path=root)
        auth_res = AuthIdorCheck().run(ctx)
        rl_res = RateLimitingCheck().run(ctx)

        assert any("vuln.js" in f.location for f in auth_res.findings)
        assert not any("safe.js" in f.location for f in auth_res.findings)
        assert any("vuln.js" in f.location for f in rl_res.findings)
        assert not any("safe.js" in f.location for f in rl_res.findings)


def test_persistent_rate_limit_hits_table():
    db = db_mod.SessionLocal()
    try:
        db.query(RateLimitHit).delete()
        db.commit()
    finally:
        db.close()

    with TestClient(app) as client:
        res = client.post("/api/scans/github/start", json={"repo_url": "https://not-github.example.com/a/b"})
        assert res.status_code == 400

    db2 = db_mod.SessionLocal()
    try:
        assert db2.query(RateLimitHit).count() >= 1
    finally:
        db2.close()
