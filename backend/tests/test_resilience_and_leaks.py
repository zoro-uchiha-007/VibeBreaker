from __future__ import annotations

import io
import json
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks import dependencies as dep_mod
from app.checks import secrets as sec_mod
from app.checks.dependencies import DependenciesCheck
from app.checks.secrets import SecretsCheck
from app.config import settings
from app.core.registry import ScanContext
from app.core.safe_archive import UnsafeArchiveError, safe_extract_zip
from app.main import app


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VULN_DIR = REPO_ROOT / "demo-app" / "vulnerable"


def test_nonexistent_package_flagged_low_confidence_and_typosquat_detected(tmp_path: Path, monkeypatch):
    (tmp_path / "package.json").write_text(
        json.dumps({
            "name": "fake-app",
            "dependencies": {
                "definitely-not-real-vibebreaker-pkg-xyz": "1.0.0",
                "lodsh": "1.0.0",
            },
        }),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("reqeusts==2.32.0\n", encoding="utf-8")

    # Mock registry HTTP responses so the test is deterministic and fast
    class FakeResp:
        def __init__(self, status_code: int):
            self.status_code = status_code

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url: str):
            return FakeResp(404)

    monkeypatch.setattr(dep_mod.httpx, "Client", FakeClient)
    # Skip OSV-Scanner here to isolate registry + typosquat checks
    monkeypatch.setattr(dep_mod, "find_tool", lambda name: None)

    check = DependenciesCheck(check_registries=True)
    result = check.run(ScanContext(mode="zip", target_path=tmp_path))

    # osv-scanner mocked missing -> partial
    assert result.status == "partial"

    nonexistent = [f for f in result.findings if f.tool_used == "registry-check"]
    assert len(nonexistent) == 3
    # Private packages can return 404, so confidence must NOT be high
    for f in nonexistent:
        assert f.confidence == "low"

    typosquats = [f for f in result.findings if "typosquatted" in f.title.lower()]
    assert len(typosquats) == 2
    typo_titles = " ".join(f.title for f in typosquats)
    assert "lodsh" in typo_titles and "lodash" in typo_titles
    assert "reqeusts" in typo_titles and "requests" in typo_titles


def test_unreachable_registry_marks_check_partial(tmp_path: Path, monkeypatch):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "net-fail", "dependencies": {"lodash": "4.18.1"}}),
        encoding="utf-8",
    )

    class OfflineClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url: str):
            raise httpx.ConnectError("network unreachable")

    monkeypatch.setattr(dep_mod.httpx, "Client", OfflineClient)

    result = DependenciesCheck(check_registries=True).run(ScanContext(mode="zip", target_path=tmp_path))
    assert result.status == "partial"
    assert "incomplete" in result.note.lower()


def test_missing_scanner_tools_mark_checks_partial(tmp_path: Path, monkeypatch):
    (tmp_path / "config.ts").write_text("export const x = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests\n", encoding="utf-8")

    monkeypatch.setattr(sec_mod, "find_tool", lambda name: None)
    monkeypatch.setattr(dep_mod, "find_tool", lambda name: None)

    sec_res = SecretsCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert sec_res.status == "partial"
    assert "not found" in sec_res.note.lower()

    dep_res = DependenciesCheck(check_registries=False).run(ScanContext(mode="zip", target_path=tmp_path))
    assert dep_res.status == "partial"
    assert "not found" in dep_res.note.lower()


def test_scanner_timeout_does_not_crash_and_marks_partial(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.33.0\n", encoding="utf-8")

    def raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=1)

    monkeypatch.setattr(dep_mod.subprocess, "run", raise_timeout)
    monkeypatch.setattr(sec_mod.subprocess, "run", raise_timeout)

    dep_res = DependenciesCheck(check_registries=False).run(ScanContext(mode="zip", target_path=tmp_path))
    assert dep_res.status == "partial"
    assert "timed out" in dep_res.note.lower()

    sec_res = SecretsCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert sec_res.status == "partial"
    assert "timed out" in sec_res.note.lower()


def test_scanner_crash_nonzero_exit_marks_partial(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.33.0\n", encoding="utf-8")

    class FakeProc:
        returncode = 2
        stdout = "fatal internal error"
        stderr = "boom"

    monkeypatch.setattr(dep_mod.subprocess, "run", lambda *a, **kw: FakeProc())
    dep_res = DependenciesCheck(check_registries=False).run(ScanContext(mode="zip", target_path=tmp_path))
    assert dep_res.status == "partial"
    assert "exited with code 2" in dep_res.note.lower()


def test_zip_bomb_is_blocked(tmp_path: Path, monkeypatch):
    zpath = tmp_path / "bomb.zip"
    # Create a highly compressible 100 KB payload while setting max_extracted_bytes to 10 KB
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * (100 * 1024))

    monkeypatch.setattr(settings, "max_extracted_bytes", 10 * 1024)
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(UnsafeArchiveError, match="uncompressed"):
        safe_extract_zip(zpath, dest)


def test_registry_cap_over_40_packages_marks_check_partial(tmp_path: Path, monkeypatch):
    deps = {f"fake-pkg-{i}": "1.0.0" for i in range(43)}
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "big-app", "dependencies": deps}),
        encoding="utf-8",
    )

    class OkResp:
        status_code = 200

    class OkClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url: str):
            return OkResp()

    monkeypatch.setattr(dep_mod.httpx, "Client", OkClient)
    # Keep OSV-Scanner mocked ok? Just check note explicitly for cap message
    result = DependenciesCheck(check_registries=True).run(ScanContext(mode="zip", target_path=tmp_path))
    assert result.status == "partial"
    assert "3 additional package(s) were not checked" in result.note


def test_no_raw_secret_in_db_api_logs_or_ai_prompts(caplog, capsys):
    raw_secrets = [
        "ghp_VibeBreakDemo9k2M7pQ4xR8tW3zN6bC5vL1aF",
        "AKIA9Z4K7M2P8Q5R3T6V",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9EXAMPLEKEY",
    ]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in VULN_DIR.rglob("*"):
            if file.is_file():
                zf.write(file, file.relative_to(VULN_DIR).as_posix())

    with TestClient(app) as client:
        res = client.post(
            "/api/scans/code",
            files={"file": ("secret-leak-check.zip", buf.getvalue(), "application/zip")},
        )
        assert res.status_code == 200
        report = res.json()

        detail_res = client.get(f"/api/scans/{report['id']}")
        assert detail_res.status_code == 200
        detail_text = detail_res.text
        post_text = res.text

    # 1. Check API responses (POST and GET)
    for secret in raw_secrets:
        assert secret not in post_text, f"Raw secret leaked in POST response"
        assert secret not in detail_text, f"Raw secret leaked in GET response"

    # 2. Check AI fix prompts specifically
    for finding in report["findings"]:
        for secret in raw_secrets:
            assert secret not in finding["ai_prompt"], "Raw secret leaked in AI prompt"
            assert secret not in (finding.get("code_snippet") or ""), "Raw secret leaked in code snippet"

    # 3. Check captured logs / stdout / stderr
    captured = capsys.readouterr()
    log_text = caplog.text + captured.out + captured.err
    for secret in raw_secrets:
        assert secret not in log_text, "Raw secret leaked in logs or stdio"

    # 4. Check active SQLite test database rows directly
    from app.db import database as db_mod
    db_path = db_mod.engine.url.database
    assert db_path is not None and "test_vibebreaker.db" in db_path
    conn = sqlite3.connect(db_path)
    try:
        for table in ("scans", "findings", "audit_logs"):
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            blob = repr(rows)
            for secret in raw_secrets:
                assert secret not in blob, f"Raw secret leaked in DB table {table}"
    finally:
        conn.close()
