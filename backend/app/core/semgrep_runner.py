from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

from app.config import settings
from app.core.masking import mask_text_secrets
from app.core.prompts import build_ai_fix_prompt
from app.core.registry import CheckResult, FindingDraft
from app.core.tools import find_tool


RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:24]


def run_semgrep_check(
    *,
    check_id: str,
    check_name: str,
    rule_filename: str,
    target_path: Path,
    default_severity: str,
    default_confidence: str,
    max_confidence: str | None = None,
    explanation_fallback: str,
    fix_fallback: str,
) -> CheckResult:
    """
    Run local Semgrep YAML rules offline (--metrics=off) against `target_path`.
    Never duplicates Semgrep rules in Python.
    Marks the check `not_run` if Semgrep is unavailable.
    """
    semgrep_bin = find_tool("semgrep")
    if not semgrep_bin:
        return CheckResult(
            check_id=check_id,
            check_name=check_name,
            status="not_run",
            tool_used="semgrep",
            note="Semgrep binary is not installed; check was not run.",
        )

    rule_path = RULES_DIR / rule_filename
    if not rule_path.is_file():
        return CheckResult(
            check_id=check_id,
            check_name=check_name,
            status="error",
            tool_used="semgrep",
            note=f"Local Semgrep rule file missing: {rule_filename}",
        )

    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["PYTHONUTF8"] = "1"

    cmd = [
        semgrep_bin,
        "scan",
        "--config", str(rule_path),
        "--json",
        "--no-git-ignore",
        "--metrics=off",
        "--quiet",
        str(target_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=settings.scan_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CheckResult(
            check_id=check_id,
            check_name=check_name,
            status="partial",
            tool_used="semgrep",
            note="Semgrep scan timed out.",
        )
    except OSError as exc:
        return CheckResult(
            check_id=check_id,
            check_name=check_name,
            status="error",
            tool_used="semgrep",
            note=f"Failed to execute Semgrep: {type(exc).__name__}.",
        )

    stdout = (proc.stdout or "").strip()
    if not stdout.startswith("{"):
        return CheckResult(
            check_id=check_id,
            check_name=check_name,
            status="partial",
            tool_used="semgrep",
            note=f"Semgrep exited with code {proc.returncode} and did not return JSON.",
        )

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return CheckResult(
            check_id=check_id,
            check_name=check_name,
            status="partial",
            tool_used="semgrep",
            note="Semgrep returned invalid JSON.",
        )

    findings: list[FindingDraft] = []
    seen: set[str] = set()

    for res in data.get("results") or []:
        rule_id = str(res.get("check_id") or rule_filename)
        short_rule = rule_id.split(".")[-1]
        raw_file = str(res.get("path") or "unknown")
        try:
            rel_file = str(Path(raw_file).resolve().relative_to(target_path.resolve())).replace("\\", "/")
        except ValueError:
            rel_file = raw_file.replace("\\", "/")
        start_line = (res.get("start") or {}).get("line") or 1
        location = f"{rel_file}:{start_line}"

        extra = res.get("extra") or {}
        meta = extra.get("metadata") or {}
        message = str(extra.get("message") or explanation_fallback).strip()
        sev = str(meta.get("vb_severity") or default_severity).lower()
        conf = str(meta.get("vb_confidence") or default_confidence).lower()
        title = str(meta.get("vb_title") or short_rule.replace("-", " ").title())
        suggested_fix = str(meta.get("vb_fix") or fix_fallback).strip()

        # Enforce heuristic confidence ceiling (medium or low)
        if max_confidence == "medium" and conf == "high":
            conf = "medium"
        elif max_confidence == "low":
            conf = "low"

        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = default_severity
        if conf not in ("high", "medium", "low"):
            conf = default_confidence

        raw_lines = str(extra.get("lines") or "").strip()
        snippet = mask_text_secrets(raw_lines[:300]) if raw_lines and raw_lines != "requires login" else None

        fp = _fingerprint(check_id, short_rule, location)
        if fp in seen:
            continue
        seen.add(fp)

        ai_prompt = build_ai_fix_prompt(
            title=title,
            severity=sev,
            location=location,
            explanation=message,
            suggested_fix=suggested_fix,
            code_snippet=snippet,
        )
        findings.append(
            FindingDraft(
                check_id=check_id,
                title=title,
                severity=sev,  # type: ignore[arg-type]
                confidence=conf,  # type: ignore[arg-type]
                tool_used="semgrep",
                location=location,
                code_snippet=snippet,
                explanation=message,
                suggested_fix=suggested_fix,
                ai_prompt=ai_prompt,
                fingerprint=fp,
                metadata={
                    "rule_id": short_rule,
                    "unverified": bool(meta.get("vb_heuristic", False)),
                },
            )
        )

    errors = data.get("errors") or []
    note = f"Semgrep completed with local rule set ({rule_filename})."
    status = "ran"
    if errors:
        status = "partial"
        note += f" ({len(errors)} parse/scanner warning(s) reported by Semgrep.)"

    return CheckResult(
        check_id=check_id,
        check_name=check_name,
        status=status,  # type: ignore[arg-type]
        tool_used="semgrep",
        note=note,
        findings=findings,
    )
