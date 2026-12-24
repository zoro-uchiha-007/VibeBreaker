from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.main import app


def test_folder_upload_scans_env_file_masks_secret_and_cleans_up():
    fake_gh = "ghp_VibeBreakDemo9k2M7pQ4xR8tW3zN6bC5vL1aF"
    tmp_root = Path(settings.temp_dir)
    before = set(tmp_root.iterdir()) if tmp_root.exists() else set()

    with TestClient(app) as client:
        res = client.post(
            "/api/scans/folder",
            data={
                "folder_name": "my-vibe-app",
                "paths": json.dumps([".env", "src/index.ts"]),
            },
            files=[
                ("files", (".env", f"GITHUB_TOKEN={fake_gh}\n".encode("utf-8"), "text/plain")),
                ("files", ("index.ts", b"export const ok = true;\n", "text/plain")),
            ],
        )
        assert res.status_code == 200, res.text
        report = res.json()
        assert report["status"] == "completed"
        assert report["files_scanned"] == 2
        assert fake_gh not in res.text
        assert any(".env" in f["location"] for f in report["findings"])

        after = set(tmp_root.iterdir()) if tmp_root.exists() else set()
        assert after == before


def test_folder_upload_blocks_path_traversal_and_absolute_paths():
    with TestClient(app) as client:
        for bad_path in ("../escape.txt", "/etc/passwd", "C:\\Windows\\system32\\evil.txt", "src/../../escape.txt"):
            res = client.post(
                "/api/scans/folder",
                data={"folder_name": "bad", "paths": json.dumps([bad_path])},
                files=[("files", ("x.txt", b"nope", "text/plain"))],
            )
            assert res.status_code == 400, f"Expected 400 for {bad_path}, got {res.status_code}"


def test_folder_upload_blocks_oversized_payload(monkeypatch):
    monkeypatch.setattr(settings, "max_extracted_bytes", 1024)
    with TestClient(app) as client:
        res = client.post(
            "/api/scans/folder",
            data={"folder_name": "big", "paths": json.dumps(["big.txt"])},
            files=[("files", ("big.txt", b"A" * 2048, "text/plain"))],
        )
        assert res.status_code == 400
        assert "size" in res.json()["detail"].lower()


def test_folder_upload_blocks_cross_origin():
    with TestClient(app) as client:
        res = client.post(
            "/api/scans/folder",
            data={"folder_name": "evil", "paths": json.dumps(["a.ts"])},
            files=[("files", ("a.ts", b"const x = 1;", "text/plain"))],
            headers={"Origin": "https://evil.example"},
        )
        assert res.status_code == 403
