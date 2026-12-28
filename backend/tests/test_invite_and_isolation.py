from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.core.logging_utils import redact_log_text
from app.db import database as db_mod
from app.db.models import ScanJob
from app.main import app
from app.worker import _run_in_docker_sandbox


def _make_zip(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_invite_gate_and_log_redaction(monkeypatch):
    monkeypatch.setattr(settings, "require_invite", True)
    monkeypatch.setattr(settings, "invite_code", "TEST-INVITE-998877")

    assert "TEST-INVITE-998877" not in redact_log_text("Header X-Invite-Code: TEST-INVITE-998877")
    assert "TEST-INVITE-998877" not in redact_log_text("leaked TEST-INVITE-998877 in error")

    with TestClient(app) as client:
        h = client.get("/api/health").json()
        assert h["invite_required"] is True

        # Missing invite code -> 401
        r1 = client.post(
            "/api/scans/github/start",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )
        assert r1.status_code == 401

        # Wrong invite code -> 401
        r2 = client.post("/api/invite/verify", json={"code": "wrong-code"})
        assert r2.status_code == 401

        # Valid invite code -> sets HttpOnly vb_invite cookie
        r3 = client.post("/api/invite/verify", json={"code": "TEST-INVITE-998877"})
        assert r3.status_code == 200
        assert "httponly" in (r3.headers.get("set-cookie") or "").lower()

        # Now scan request passes invite check (even if URL validation fails -> 400, not 401)
        r4 = client.post(
            "/api/scans/github/start",
            json={"repo_url": "https://not-github.example.com/a/b"},
        )
        assert r4.status_code == 400


def test_kill_switch_blocks_new_scans_but_keeps_reads(monkeypatch):
    monkeypatch.setattr(settings, "scans_enabled", False)
    with TestClient(app) as client:
        assert client.get("/api/health").json()["scans_enabled"] is False
        assert client.get("/api/scans").status_code == 200
        res = client.post(
            "/api/scans/github/start",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )
        assert res.status_code == 503
        assert "disabled" in res.json()["detail"].lower()


def test_sandbox_fail_closed_never_falls_back_to_host(monkeypatch):
    monkeypatch.setattr(settings, "sandbox_image", "nonexistent-vibebreaker-image:does-not-exist")
    with pytest.raises(RuntimeError) as exc:
        _run_in_docker_sandbox("/tmp/does-not-exist", "zip", allow_network=False)
    assert "refusing host fallback" in str(exc.value).lower()


def test_zip_folder_github_all_enqueue_when_worker_mode_queue(monkeypatch):
    monkeypatch.setattr(settings, "worker_mode", "queue")
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    monkeypatch.setattr(settings, "sandbox_required", True)
    with TestClient(app) as client:
        # 1. ZIP enqueue
        z = _make_zip({"index.js": "console.log('hi');\n"})
        r_zip = client.post("/api/scans/code", files={"file": ("q.zip", z, "application/zip")})
        assert r_zip.status_code == 200
        assert r_zip.json()["status"] == "queued"

        # 2. Folder enqueue
        r_dir = client.post(
            "/api/scans/folder",
            files=[("files", ("app.js", b"console.log('hi');\n", "text/javascript"))],
            data={"paths": '["src/app.js"]', "folder_name": "my-app"},
        )
        assert r_dir.status_code == 200
        assert r_dir.json()["status"] == "queued"

        # 3. GitHub enqueue
        r_gh = client.post(
            "/api/scans/github/start",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )
        assert r_gh.status_code == 200
        assert r_gh.json()["status"] == "queued"

        ids = [r_zip.json()["id"], r_dir.json()["id"], r_gh.json()["scan_id"]]

    db = db_mod.SessionLocal()
    try:
        jobs = db.query(ScanJob).filter(ScanJob.scan_id.in_(ids)).all()
        assert len(jobs) == 3
        assert {j.mode for j in jobs} == {"zip", "github"}
    finally:
        db.close()


def test_escape_upload_folder_and_size_limit_blocked(monkeypatch):
    with TestClient(app) as client:
        # Folder path traversal escape -> 400
        r_trav = client.post(
            "/api/scans/folder",
            files=[("files", ("evil.txt", b"boom", "text/plain"))],
            data={"paths": '["../../etc/passwd"]', "folder_name": "evil"},
        )
        assert r_trav.status_code == 400

        # ZIP path traversal escape -> 400
        bad_zip = _make_zip({"../../evil.txt": "boom"})
        r_zip_trav = client.post("/api/scans/code", files={"file": ("trav.zip", bad_zip, "application/zip")})
        assert r_zip_trav.status_code == 400

        # Exceed upload size limit -> 400
        monkeypatch.setattr(settings, "max_zip_bytes", 100)
        big_zip = _make_zip({"big.txt": "A" * 5000})
        r_big = client.post("/api/scans/code", files={"file": ("big.zip", big_zip, "application/zip")})
        assert r_big.status_code == 400


def test_cross_session_isolation_for_queued_scan(monkeypatch):
    monkeypatch.setattr(settings, "worker_mode", "queue")
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    monkeypatch.setattr(settings, "sandbox_required", True)
    with TestClient(app) as client_a, TestClient(app) as client_b:
        r_a = client_a.post(
            "/api/scans/github/start",
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )
        assert r_a.status_code == 200
        scan_id = r_a.json()["scan_id"]

        # Browser A can read progress
        assert client_a.get(f"/api/scans/{scan_id}/progress").status_code == 200
        # Browser B gets 404 on scan and progress
        assert client_b.get(f"/api/scans/{scan_id}").status_code == 404
        assert client_b.get(f"/api/scans/{scan_id}/progress").status_code == 404
