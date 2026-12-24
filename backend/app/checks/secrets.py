from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from app.config import settings
from app.core.masking import mask_secret, mask_text_secrets
from app.core.prompts import build_ai_fix_prompt
from app.core.registry import CheckBase, CheckResult, FindingDraft, ScanContext
from app.core.tools import find_tool


# Gap check: client-exposed env var NAMES (Gitleaks matches secret VALUES, not env var references).
CLIENT_EXPOSED_ENV_RE = re.compile(
    r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|API_KEY|ACCESS_KEY|TOKEN|PASSWORD|DATABASE_URL)[A-Z0-9_]*)\b"
)

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".pytest_cache"}
TEXT_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".env", ".json", ".yaml", ".yml", ".toml", ".py", ".html"}


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:24]


def _severity_for_gitleaks(rule_id: str) -> str:
    rid = rule_id.lower()
    high_impact = (
        "aws", "stripe", "openai", "anthropic", "private-key", "github",
        "gitlab", "supabase", "postgres", "mongodb", "sendgrid", "twilio",
        "gcp", "google-api", "slack", "jwt",
    )
    if any(k in rid for k in high_impact):
        return "critical"
    return "high"


PUBLIC_KEY_HINT_RE = re.compile(
    r"(?i)(BEGIN\s+(?:RSA\s+)?PUBLIC\s+KEY|ssh-(?:rsa|ed25519|ecdsa)|MIIB[A-Za-z0-9+/]|public[_-]?key)"
)
HASHED_VALUE_HINT_RE = re.compile(
    r"(?i)(hashed[_-]?token|hashed[_-]?key|hashed[_-]?secret|password[_-]?hash|digest|checksum|sha-?256|sha-?512|md5|fingerprint)"
)


def _confidence_for_gitleaks(rule_id: str, match_val: str, secret_val: str) -> tuple[str, bool, str | None]:
    """
    Returns (confidence, unverified, likely_non_secret_reason).
    - `generic-api-key` findings are always marked unverified (`medium` confidence by default).
    - Recognized public keys and hashed values are lowered to `low` confidence.
    - Never excludes .log or .txt files.
    """
    combined = f"{match_val} {secret_val}"
    if rule_id.lower() == "generic-api-key":
        if PUBLIC_KEY_HINT_RE.search(combined):
            return "low", True, "Looks like a public key rather than a private secret."
        if HASHED_VALUE_HINT_RE.search(combined):
            return "low", True, "Looks like a hashed or digest value rather than a plaintext secret."
        return "medium", True, None
    return "high", False, None


class SecretsCheck(CheckBase):
    id = "secrets"
    name = "Secrets & API Keys"
    mode = "code"
    description = "Runs Gitleaks for hardcoded secrets and checks for server-only secret env names exposed to frontend bundles."

    def run(self, context: ScanContext) -> CheckResult:
        if not context.target_path or not context.target_path.exists():
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_run",
                tool_used="none",
                note="No target directory provided.",
            )

        findings: list[FindingDraft] = []
        gitleaks_bin = find_tool("gitleaks")
        gitleaks_ran = False
        gitleaks_note = ""

        if not gitleaks_bin:
            gitleaks_note = "Gitleaks binary not found; hardcoded secret value scanning was not run."
        else:
            report_fd, report_path = tempfile.mkstemp(prefix="vb_gitleaks_", suffix=".json")
            os.close(report_fd)
            try:
                cmd = [
                    gitleaks_bin,
                    "dir",
                    str(context.target_path),
                    "--report-format", "json",
                    "--report-path", report_path,
                    "--no-banner",
                    "--exit-code", "0",
                    "--redact=85",
                ]
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=settings.scan_timeout_seconds,
                    check=False,
                )
                gitleaks_ran = True
                raw_json = Path(report_path).read_text(encoding="utf-8", errors="ignore").strip()
                if raw_json:
                    items = json.loads(raw_json)
                    if isinstance(items, list):
                        for item in items:
                            rule_id = str(item.get("RuleID") or "secret-detected")
                            desc = str(item.get("Description") or rule_id)
                            rel_file = str(item.get("File") or "unknown")
                            try:
                                rel_file = str(Path(rel_file).resolve().relative_to(context.target_path.resolve())).replace("\\", "/")
                            except ValueError:
                                rel_file = rel_file.replace("\\", "/")
                            line_num = item.get("StartLine") or 1
                            secret_val = str(item.get("Secret") or "")
                            match_val = str(item.get("Match") or "")
                            masked_secret = mask_secret(secret_val) if secret_val else "****"
                            snippet = mask_text_secrets(match_val, [secret_val] if secret_val else None).strip()
                            if not snippet:
                                snippet = f"{rule_id}: {masked_secret}"

                            severity = _severity_for_gitleaks(rule_id)
                            confidence, unverified, non_secret_reason = _confidence_for_gitleaks(
                                rule_id, match_val, secret_val
                            )
                            title = f"Exposed secret ({desc})"
                            if unverified:
                                title = f"Unverified potential secret ({desc})"
                            location = f"{rel_file}:{line_num}"
                            explanation = (
                                "A hardcoded credential or API key was found in your source code. "
                                "Anyone who views the repository or built frontend bundle can extract and abuse this key, "
                                "potentially racking up charges or accessing private data."
                            )
                            if non_secret_reason:
                                explanation += f" Note: {non_secret_reason}"
                            elif unverified:
                                explanation += (
                                    " Note: This came from a generic pattern match and has not been verified as an active credential."
                                )
                            suggested_fix = (
                                "1. Immediately revoke and rotate this key in the provider's dashboard.\n"
                                "2. Move the replacement key into a server-only environment variable (e.g., `.env.local`, never committed to git).\n"
                                "3. Ensure `.env` files are listed in `.gitignore` and scrub the key from git history if it was committed."
                            )
                            ai_prompt = build_ai_fix_prompt(
                                title=title,
                                severity=severity,
                                location=location,
                                explanation=explanation,
                                suggested_fix=suggested_fix,
                                code_snippet=snippet,
                                known_secrets=[secret_val] if secret_val else None,
                            )
                            meta = {
                                "rule_id": rule_id,
                                "masked_hint": masked_secret,
                                "unverified": unverified,
                            }
                            if non_secret_reason:
                                meta["likely_non_secret_reason"] = non_secret_reason
                            findings.append(
                                FindingDraft(
                                    check_id=self.id,
                                    title=title,
                                    severity=severity,  # type: ignore[arg-type]
                                    confidence=confidence,  # type: ignore[arg-type]
                                    tool_used="gitleaks",
                                    location=location,
                                    code_snippet=snippet,
                                    explanation=explanation,
                                    suggested_fix=suggested_fix,
                                    ai_prompt=ai_prompt,
                                    fingerprint=_fingerprint(self.id, "gitleaks", rule_id, location),
                                    metadata=meta,
                                )
                            )
                if proc.returncode not in (0, 1):
                    gitleaks_note = f"Gitleaks exited with code {proc.returncode}."
                else:
                    gitleaks_note = "Gitleaks secret scan completed."
            except subprocess.TimeoutExpired:
                gitleaks_note = "Gitleaks scan timed out."
            except (OSError, json.JSONDecodeError) as exc:
                gitleaks_note = f"Gitleaks error: {type(exc).__name__}."
            finally:
                try:
                    Path(report_path).unlink(missing_ok=True)
                except OSError:
                    pass

        # Gap check: server-only secret names exposed via frontend public env prefixes
        gap_findings, skipped_large = self._scan_client_exposed_env_names(context.target_path)
        findings.extend(gap_findings)

        if gitleaks_ran and skipped_large == 0:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="ran",
                tool_used="gitleaks + client-env-check",
                note=f"{gitleaks_note} Also checked for secret-named public frontend env variables.",
                findings=findings,
            )

        notes = [gitleaks_note]
        if skipped_large:
            notes.append(f"Client env check skipped {skipped_large} file(s) exceeding 1 MB.")
        if not gitleaks_ran:
            notes.append("Only public frontend env-var name gap check ran.")

        return CheckResult(
            check_id=self.id,
            check_name=self.name,
            status="partial",
            tool_used="gitleaks + client-env-check" if gitleaks_ran else "client-env-check",
            note=" ".join(n for n in notes if n),
            findings=findings,
        )

    def _scan_client_exposed_env_names(self, root: Path) -> tuple[list[FindingDraft], int]:
        results: list[FindingDraft] = []
        seen: set[str] = set()
        skipped_large = 0

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for filename in filenames:
                fpath = Path(dirpath) / filename
                if fpath.suffix.lower() not in TEXT_EXTS and not filename.startswith(".env"):
                    continue
                if fpath.stat().st_size > 1_000_000:
                    skipped_large += 1
                    continue
                try:
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

                rel = str(fpath.resolve().relative_to(root.resolve())).replace("\\", "/")
                for lineno, line in enumerate(content.splitlines(), start=1):
                    for match in CLIENT_EXPOSED_ENV_RE.finditer(line):
                        var_name = match.group(1)
                        # Allow intentionally public publishable keys
                        if "PUBLISHABLE" in var_name or "ANON_KEY" in var_name:
                            continue
                        fp = _fingerprint(self.id, "client_env", var_name, rel)
                        if fp in seen:
                            continue
                        seen.add(fp)
                        location = f"{rel}:{lineno}"
                        title = f"Secret-named variable exposed to frontend ({var_name})"
                        snippet = mask_text_secrets(line.strip()[:240])
                        explanation = (
                            f"Environment variables starting with a public frontend prefix (`NEXT_PUBLIC_`, `VITE_`, "
                            f"`REACT_APP_`, `PUBLIC_`) are bundled directly into browser JavaScript. "
                            f"Naming `{var_name}` with a public prefix risks exposing a private server credential to every visitor."
                        )
                        suggested_fix = (
                            f"Rename `{var_name}` to remove the public prefix (so it is only readable on the server), "
                            f"move the call that uses it into a server-side API route or Server Action, and rotate the credential if it was ever deployed."
                        )
                        results.append(
                            FindingDraft(
                                check_id=self.id,
                                title=title,
                                severity="high",
                                confidence="medium",
                                tool_used="client-env-check",
                                location=location,
                                code_snippet=snippet,
                                explanation=explanation,
                                suggested_fix=suggested_fix,
                                ai_prompt=build_ai_fix_prompt(
                                    title=title,
                                    severity="high",
                                    location=location,
                                    explanation=explanation,
                                    suggested_fix=suggested_fix,
                                    code_snippet=snippet,
                                ),
                                fingerprint=fp,
                                metadata={"env_var": var_name},
                            )
                        )
        return results, skipped_large
