from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.main import app


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VULN_DIR = REPO_ROOT / "demo-app" / "vulnerable"


def _zip_directory(directory: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in directory.rglob("*"):
            if file.is_file():
                zf.write(file, file.relative_to(directory).as_posix())
    return buf.getvalue()


def test_health_endpoint_reports_db_and_tools():
    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        assert data["bind_host"] == "127.0.0.1"
        assert data["single_user_localhost_only"] is True
        assert data["database"]["engine"] == "sqlite"
        assert data["database"]["postgresql_tested"] is False
        assert data["tools"]["gitleaks"] is True
        assert data["tools"]["osv-scanner"] is True


def test_scan_code_zip_end_to_end_and_deletes_temp_files():
    zip_bytes = _zip_directory(VULN_DIR)
    tmp_root = Path(settings.temp_dir)
    before = set(tmp_root.iterdir()) if tmp_root.exists() else set()

    with TestClient(app) as client:
        res = client.post(
            "/api/scans/code",
            files={"file": ("vulnerable-demo.zip", zip_bytes, "application/zip")},
        )
        assert res.status_code == 200, res.text
        report = res.json()
        assert report["status"] == "completed"
        assert report["score"] is not None and report["score"] <= 59
        assert len(report["findings"]) >= 4
        assert report["score_breakdown"]["disclaimer"]

        # Temp upload/extract directories must be deleted after scan
        after = set(tmp_root.iterdir()) if tmp_root.exists() else set()
        assert after == before

        # Scan must be retrievable from history & detail endpoints
        hist = client.get("/api/scans")
        assert hist.status_code == 200
        assert any(s["id"] == report["id"] for s in hist.json())

        detail = client.get(f"/api/scans/{report['id']}")
        assert detail.status_code == 200
        assert detail.json()["id"] == report["id"]


def test_scan_code_rejects_non_zip():
    with TestClient(app) as client:
        res = client.post(
            "/api/scans/code",
            files={"file": ("notes.txt", b"hello", "text/plain")},
        )
        assert res.status_code == 400
