from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks.dependencies import DependenciesCheck
from app.checks.secrets import SecretsCheck
from app.core.registry import ScanContext
from app.core.tools import find_tool


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VULN_DIR = REPO_ROOT / "demo-app" / "vulnerable"
FIXED_DIR = REPO_ROOT / "demo-app" / "fixed"


def test_secrets_check_catches_vulnerable_and_masks():
    check = SecretsCheck()
    assert find_tool("gitleaks") is not None, "Gitleaks must be installed locally"

    result = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert result.status == "ran"
    assert len(result.findings) >= 2

    # Ensure raw fake secrets do not appear unmasked in snippets or prompts
    raw_gh = "ghp_VibeBreakDemo9k2M7pQ4xR8tW3zN6bC5vL1aF"
    raw_aws = "AKIA9Z4K7M2P8Q5R3T6V"
    for f in result.findings:
        assert raw_gh not in (f.code_snippet or "")
        assert raw_gh not in f.ai_prompt
        assert raw_aws not in (f.code_snippet or "")
        assert raw_aws not in f.ai_prompt

    titles = " ".join(f.title for f in result.findings)
    assert "NEXT_PUBLIC_STRIPE_SECRET_KEY" in titles


def test_secrets_check_passes_fixed():
    check = SecretsCheck()
    result = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert result.status == "ran"
    assert result.findings == []


def test_dependencies_check_catches_vulnerable():
    check = DependenciesCheck()
    assert find_tool("osv-scanner") is not None, "OSV-Scanner must be installed locally"

    result = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert result.status == "ran"
    tools_used = {f.tool_used for f in result.findings}
    assert "manifest-gap-check" in tools_used
    titles = " ".join(f.title for f in result.findings)
    assert "postinstall" in titles
    assert "debug" in titles
    assert "requests" in titles
    # OSV-Scanner should catch known CVEs in lodash@4.17.15 or flask==2.0.1 when network is available
    assert "osv-scanner" in tools_used


def test_dependencies_check_passes_fixed():
    check = DependenciesCheck()
    result = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert result.status == "ran"
    assert result.findings == []


def test_dependencies_check_not_checked_without_manifests(tmp_path: Path):
    (tmp_path / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    check = DependenciesCheck()
    result = check.run(ScanContext(mode="zip", target_path=tmp_path))
    assert result.status == "not_checked"
    assert result.findings == []
