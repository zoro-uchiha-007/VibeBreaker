from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks import build_default_registry
from app.checks import dependencies as dep_mod
from app.checks.dependencies import DependenciesCheck
from app.checks.secrets import _confidence_for_gitleaks
from app.core.engine import run_scan_pipeline
from app.core.masking import mask_secret, mask_text_secrets
from app.core.registry import ScanContext
from app.core.scoring import calculate_score
from app.db.database import SessionLocal, init_db


def test_double_masking_is_fixed():
    assert mask_secret("MIIB...") == "MIIB****..."
    assert mask_secret("10a7...") == "10a7****..."
    assert mask_secret("REDACTED") == "****"
    assert mask_secret("****") == "****"
    assert "..." not in mask_secret("MIIB...").replace("****...", "")
    cleaned = mask_text_secrets("key: MIIB****...i...")
    assert "i..." not in cleaned


def test_generic_api_key_confidence_tiers_and_unverified():
    conf, unverified, reason = _confidence_for_gitleaks("generic-api-key", "token: abcdef123456", "abcdef123456")
    assert conf == "medium"
    assert unverified is True
    assert reason is None

    conf_pub, unverified_pub, reason_pub = _confidence_for_gitleaks(
        "generic-api-key", "key: MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...", "MIIBIjAN..."
    )
    assert conf_pub == "low"
    assert unverified_pub is True
    assert "public key" in (reason_pub or "").lower()

    conf_hash, unverified_hash, reason_hash = _confidence_for_gitleaks(
        "generic-api-key", "hashedToken: 10a7deadbeef...", "10a7deadbeef..."
    )
    assert conf_hash == "low"
    assert unverified_hash is True
    assert "hashed" in (reason_hash or "").lower()

    conf_spec, unverified_spec, _ = _confidence_for_gitleaks("github-pat", "ghp_xyz", "ghp_xyz")
    assert conf_spec == "high"
    assert unverified_spec is False


def test_osv_exit_128_marks_dependencies_partial(tmp_path: Path, monkeypatch):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "no-lockfile", "dependencies": {"lodash": "4.18.1"}}),
        encoding="utf-8",
    )

    class Proc128:
        returncode = 128
        stdout = ""
        stderr = "No package sources found"

    monkeypatch.setattr(dep_mod, "find_tool", lambda name: "osv-scanner")
    monkeypatch.setattr(dep_mod.subprocess, "run", lambda *a, **kw: Proc128())

    result = DependenciesCheck(check_registries=False).run(ScanContext(mode="zip", target_path=tmp_path))
    assert result.status == "partial"
    assert "could not check versions" in result.note.lower()


def test_empty_directory_never_scores_100(tmp_path: Path):
    from app.db import database as db_mod
    db_mod.init_db()
    db = db_mod.SessionLocal()
    try:
        scan = run_scan_pipeline(
            db=db,
            registry=build_default_registry(),
            mode="zip",
            target_label="empty.zip",
            context=ScanContext(mode="zip", target_path=tmp_path),
            client_ip="127.0.0.1",
        )
        assert scan.status == "failed"
        assert scan.files_scanned == 0
        assert scan.score is None
    finally:
        db.close()


def test_score_breakdown_includes_coverage_and_incomplete_label():
    score, breakdown = calculate_score(
        [],
        coverage={"ran": ["secrets"], "partial": [], "not_checked": ["dependencies"], "not_run": [], "error": []},
    )
    assert score == 100
    assert breakdown["coverage"]["not_checked"] == ["dependencies"]
    assert "incomplete coverage" in breakdown["score_label"].lower()


def test_truncated_or_skipped_files_mark_checks_partial_with_count(tmp_path: Path, monkeypatch):
    # 1. Client env check skips > 1 MB file -> SecretsCheck must be partial and state how many were skipped
    from app.checks.secrets import SecretsCheck
    from app.core import semgrep_runner

    (tmp_path / "big.ts").write_text("x" * 1_100_000, encoding="utf-8")
    (tmp_path / "small.ts").write_text("export const ok = 1;\n", encoding="utf-8")
    sec_res = SecretsCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert sec_res.status == "partial"
    assert "skipped 1 file(s)" in sec_res.note.lower()

    # 2. Semgrep paths.skipped -> must mark partial and state how many files were skipped
    class FakeSemgrepProc:
        returncode = 0
        stdout = json.dumps({
            "results": [],
            "errors": [],
            "paths": {
                "scanned": [str(tmp_path / "small.ts")],
                "skipped": [{"path": str(tmp_path / "big.ts"), "reason": "exceeded_size_limit"}],
            },
        })
        stderr = ""

    monkeypatch.setattr(semgrep_runner, "find_tool", lambda name: "semgrep")
    monkeypatch.setattr(semgrep_runner.subprocess, "run", lambda *a, **kw: FakeSemgrepProc())
    sg_res = semgrep_runner.run_semgrep_check(
        check_id="injection_xss",
        check_name="SQL Injection & XSS Patterns",
        rule_filename="injection_xss.yml",
        target_path=tmp_path,
        default_severity="high",
        default_confidence="high",
        explanation_fallback="expl",
        fix_fallback="fix",
    )
    assert sg_res.status == "partial"
    assert "skipped 1 file(s)" in sg_res.note.lower()

