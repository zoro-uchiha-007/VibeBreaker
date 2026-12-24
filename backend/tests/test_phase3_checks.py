from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks.auth_idor import AuthIdorCheck
from app.checks.client_trust import ClientTrustCheck
from app.checks.database_rules import DatabaseRulesCheck
from app.checks.injection_xss import InjectionXssCheck
from app.checks.rate_limiting import RateLimitingCheck
from app.checks.webhooks import WebhooksCheck
from app.core import semgrep_runner
from app.core.registry import ScanContext
from app.core.tools import find_tool


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VULN_DIR = REPO_ROOT / "demo-app" / "vulnerable"
FIXED_DIR = REPO_ROOT / "demo-app" / "fixed"


def test_semgrep_is_installed_locally():
    assert find_tool("semgrep") is not None, "Semgrep must be installed locally"


def test_database_rules_catches_vulnerable_and_passes_fixed():
    check = DatabaseRulesCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    titles = " | ".join(f.title.lower() for f in vuln_res.findings)
    assert "missing row level security" in titles  # orders table
    assert "permissive row level security" in titles  # profiles USING (true)
    assert "firebase" in titles  # firestore.rules allow read, write: if true

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_database_rules_reports_not_checked_when_no_sql_or_rules(tmp_path: Path):
    (tmp_path / "index.ts").write_text("export const hello = 'world';\n", encoding="utf-8")
    res = DatabaseRulesCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert res.status == "not_checked"
    assert res.findings == []


def test_auth_idor_catches_vulnerable_with_medium_or_low_confidence_and_passes_fixed():
    check = AuthIdorCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 1
    for f in vuln_res.findings:
        assert f.confidence in ("medium", "low")

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_client_trust_catches_vulnerable_with_medium_or_low_confidence_and_passes_fixed():
    check = ClientTrustCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 1
    for f in vuln_res.findings:
        assert f.confidence in ("medium", "low")

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_webhooks_catches_vulnerable_and_passes_fixed():
    check = WebhooksCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 1
    assert any("webhook" in f.title.lower() for f in vuln_res.findings)

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_injection_xss_catches_vulnerable_and_passes_fixed():
    check = InjectionXssCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    titles = " | ".join(f.title.lower() for f in vuln_res.findings)
    assert "sql injection" in titles
    assert "dangerouslysetinnerhtml" in titles
    assert "eval" in titles

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_rate_limiting_catches_vulnerable_with_medium_or_low_confidence_and_passes_fixed():
    check = RateLimitingCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 2  # /api/login and /api/chat
    for f in vuln_res.findings:
        assert f.confidence in ("medium", "low")

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_missing_semgrep_marks_checks_not_run(tmp_path: Path, monkeypatch):
    (tmp_path / "app.ts").write_text("eval('1+1');\n", encoding="utf-8")
    (tmp_path / "schema.sql").write_text("CREATE TABLE foo (id int);\n", encoding="utf-8")
    monkeypatch.setattr(semgrep_runner, "find_tool", lambda name: None)

    assert InjectionXssCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "not_run"
    assert AuthIdorCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "not_run"
    assert WebhooksCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "not_run"
    # database_rules still runs SQL missing-RLS gap check, so it is partial (not ran)
    assert DatabaseRulesCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "partial"


def test_unsupported_language_only_marks_not_checked(tmp_path: Path):
    (tmp_path / "MainActivity.java").write_text("public class MainActivity {}\n", encoding="utf-8")
    (tmp_path / "Helper.kt").write_text("class Helper\n", encoding="utf-8")

    for check in (AuthIdorCheck(), ClientTrustCheck(), WebhooksCheck(), InjectionXssCheck(), RateLimitingCheck()):
        res = check.run(ScanContext(mode="zip", target_path=tmp_path))
        assert res.status == "not_checked", f"{check.id} should be not_checked on Java/Kotlin-only project"
        assert res.files_analysed == 0
        assert "unsupported" in res.note.lower()


def test_mixed_supported_and_unsupported_language_marks_partial(tmp_path: Path):
    (tmp_path / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (tmp_path / "MainActivity.java").write_text("public class MainActivity {}\n", encoding="utf-8")

    res = InjectionXssCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert res.status == "partial"
    assert res.files_analysed == 1
    assert ".java" in res.note

