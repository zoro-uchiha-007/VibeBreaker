from __future__ import annotations

import io
import sqlite3
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.session import SESSION_COOKIE_NAME, hash_session_token, purge_expired_scans
from app.db import database as db_mod
from app.db.models import Scan
from app.main import app


def _sample_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("config.ts", "export const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n")
    return buf.getvalue()


def test_two_sessions_cannot_access_each_others_scans():
    with TestClient(app) as client_a, TestClient(app) as client_b:
        # Browser A uploads a scan
        res_a = client_a.post(
            "/api/scans/code",
            files={"file": ("session-a.zip", _sample_zip(), "application/zip")},
        )
        assert res_a.status_code == 200
        set_cookie = res_a.headers.get("set-cookie", "")
        assert "httponly" in set_cookie.lower()
        assert "samesite=lax" in set_cookie.lower()

        scan_a = res_a.json()
        scan_a_id = scan_a["id"]
        finding_a_id = scan_a["findings"][0]["id"]
        raw_token_a = client_a.cookies.get(SESSION_COOKIE_NAME)
        assert raw_token_a and len(raw_token_a) >= 32

        # Raw session token must NEVER be stored in DB — only its SHA-256 hash
        conn = sqlite3.connect(db_mod.engine.url.database)
        try:
            row = conn.execute("SELECT owner_session_hash FROM scans WHERE id = ?", (scan_a_id,)).fetchone()
            assert row is not None
            assert row[0] != raw_token_a
            assert row[0] == hash_session_token(raw_token_a)
        finally:
            conn.close()

        # Browser A can see its own scan
        assert any(s["id"] == scan_a_id for s in client_a.get("/api/scans").json())
        assert client_a.get(f"/api/scans/{scan_a_id}").status_code == 200

        # Browser B uploads its own scan
        res_b = client_b.post(
            "/api/scans/code",
            files={"file": ("session-b.zip", _sample_zip(), "application/zip")},
        )
        assert res_b.status_code == 200
        scan_b_id = res_b.json()["id"]

        # Browser B cannot list, view, dismiss, restore, or delete Browser A's scan (404)
        b_list_ids = [s["id"] for s in client_b.get("/api/scans").json()]
        assert scan_b_id in b_list_ids
        assert scan_a_id not in b_list_ids

        assert client_b.get(f"/api/scans/{scan_a_id}").status_code == 404
        assert client_b.post(
            f"/api/scans/{scan_a_id}/findings/{finding_a_id}/dismiss",
            json={"reason": "Trying to tamper"},
        ).status_code == 404
        assert client_b.post(
            f"/api/scans/{scan_a_id}/findings/{finding_a_id}/restore"
        ).status_code == 404
        assert client_b.delete(f"/api/scans/{scan_a_id}").status_code == 404

        # Delete my history for B leaves A's scan intact
        del_b = client_b.delete("/api/scans")
        assert del_b.status_code == 200
        assert del_b.json()["deleted_scans"] >= 1
        assert client_b.get("/api/scans").json() == []
        assert client_a.get(f"/api/scans/{scan_a_id}").status_code == 200


def test_unowned_scans_are_hidden_and_expired_scans_are_purged():
    db = db_mod.SessionLocal()
    try:
        legacy = Scan(
            owner_session_hash=None,
            mode="github",
            target_label="legacy-unowned",
            status="completed",
            files_scanned=10,
            score=100,
        )
        expired = Scan(
            owner_session_hash=hash_session_token("a" * 40),
            mode="zip",
            target_label="expired-8-days-old.zip",
            status="completed",
            files_scanned=2,
            score=80,
            created_at=datetime.now(timezone.utc) - timedelta(days=8),
        )
        db.add_all([legacy, expired])
        db.commit()
        legacy_id = legacy.id
        expired_id = expired.id
    finally:
        db.close()

    with TestClient(app) as client:
        rows = client.get("/api/scans").json()
        assert all(r["id"] != legacy_id for r in rows)
        assert all(r["id"] != expired_id for r in rows)
        assert client.get(f"/api/scans/{legacy_id}").status_code == 404

    db2 = db_mod.SessionLocal()
    try:
        assert db2.query(Scan).filter(Scan.id == expired_id).first() is None
    finally:
        db2.close()


def test_cross_site_state_changing_requests_are_blocked():
    with TestClient(app) as client:
        res_origin = client.post(
            "/api/scans/github",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
            headers={"Origin": "https://evil.example.com"},
        )
        assert res_origin.status_code == 403

        res_fetch_site = client.delete(
            "/api/scans",
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert res_fetch_site.status_code == 403


def test_github_async_start_validation_and_progress_isolation():
    from app.core.progress import progress_store

    with TestClient(app) as client_a, TestClient(app) as client_b:
        # Invalid URL rejected with 400
        bad = client_a.post(
            "/api/scans/github/start",
            json={"repo_url": "https://evil.example.com/owner/repo"},
        )
        assert bad.status_code == 400

        # Create a session-owned scan record + live progress entry for Browser A
        res_a = client_a.post(
            "/api/scans/code",
            files={"file": ("prog-a.zip", _sample_zip(), "application/zip")},
        )
        assert res_a.status_code == 200
        scan_a_id = res_a.json()["id"]
        token_a = client_a.cookies.get(SESSION_COOKIE_NAME)
        assert token_a

        progress_store.init(scan_a_id, hash_session_token(token_a), total_steps=4, stage="Testing")
        progress_store.update(scan_a_id, stage="Running secrets", completed_steps=2, total_steps=4)

        # Browser A sees real percentage (2 / 4 = 50%)
        prog_a = client_a.get(f"/api/scans/{scan_a_id}/progress")
        assert prog_a.status_code == 200
        data_a = prog_a.json()
        assert data_a["completed_steps"] == 2
        assert data_a["total_steps"] == 4
        assert data_a["percent"] == 50
        assert data_a["stage"] == "Running secrets"

        # Browser B cannot read Browser A's progress (404)
        assert client_b.get(f"/api/scans/{scan_a_id}/progress").status_code == 404
