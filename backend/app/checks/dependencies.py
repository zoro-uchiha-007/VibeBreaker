from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import quote

import httpx

from app.config import settings
from app.core.prompts import build_ai_fix_prompt
from app.core.registry import CheckBase, CheckResult, FindingDraft, ScanContext
from app.core.tools import find_tool


SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__"}
MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "go.mod",
    "Gemfile.lock",
    "Cargo.lock",
}

SUSPICIOUS_SCRIPT_RE = re.compile(
    r"(?i)(curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|powershell\s+-enc|invoke-webrequest|node\s+-e\s+.*http)"
)
UNPINNED_NPM_RE = re.compile(r"^(\*|latest|>=0|x|git\+http://|http://)")
REQ_PIN_RE = re.compile(r"^[A-Za-z0-9_.\-]+(?:\[[A-Za-z0-9_,.\-]+\])?\s*(==|===|~=|>=|<=|>|<|@)")
REQ_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]+)")

# Popular packages commonly targeted by typosquats / AI hallucinations
POPULAR_NPM_PACKAGES = {
    "react", "react-dom", "next", "express", "lodash", "axios", "typescript",
    "tailwindcss", "eslint", "prettier", "zod", "prisma", "mongoose", "dotenv",
    "jsonwebtoken", "bcrypt", "bcryptjs", "stripe", "openai", "supabase",
    "firebase", "chalk", "commander", "moment", "dayjs", "uuid", "cors",
    "helmet", "redis", "socket.io", "webpack", "vite", "jest", "vitest",
}

POPULAR_PYPI_PACKAGES = {
    "requests", "grequests", "flask", "django", "fastapi", "uvicorn", "sqlalchemy", "pydantic",
    "numpy", "pandas", "scipy", "pytest", "httpx", "boto3", "openai", "anthropic",
    "stripe", "cryptography", "pyjwt", "bcrypt", "pillow", "celery", "redis",
    "psycopg2", "python-dotenv", "beautifulsoup4", "scikit-learn", "torch",
    "tensorflow", "jinja2", "aiohttp", "click", "typer",
}

MAX_REGISTRY_CHECKS_PER_SCAN = 40
REGISTRY_TIMEOUT_SECONDS = 5.0


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:24]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _find_typosquat(name: str, ecosystem: str) -> str | None:
    """Return the popular package name if `name` looks like a likely typosquat."""
    lowered = name.lower().strip()
    if lowered.startswith("@") or len(lowered) < 4:
        return None
    popular = POPULAR_NPM_PACKAGES if ecosystem == "npm" else POPULAR_PYPI_PACKAGES
    if lowered in popular:
        return None

    for target in popular:
        if abs(len(lowered) - len(target)) > 2:
            continue
        dist = _levenshtein(lowered, target)
        # Distance 1 for >=4 chars, or distance 2 for >=7 chars
        if dist == 1 or (dist == 2 and len(target) >= 7):
            return target
    return None


def _severity_from_osv(vuln: dict) -> str:
    db_spec = vuln.get("database_specific") or {}
    sev = str(db_spec.get("severity") or "").upper()
    if sev in ("CRITICAL",):
        return "critical"
    if sev in ("HIGH",):
        return "high"
    if sev in ("MODERATE", "MEDIUM"):
        return "medium"
    if sev in ("LOW",):
        return "low"
    for entry in vuln.get("severity") or []:
        score_str = str(entry.get("score") or "")
        if "CVSS:" in score_str:
            return "high"
    return "medium"


class DependenciesCheck(CheckBase):
    id = "dependencies"
    name = "Vulnerable & Suspicious Dependencies"
    mode = "code"
    description = (
        "Runs OSV-Scanner for known CVEs, checks manifests for unpinned versions and suspicious scripts, "
        "and queries npm/PyPI read-only to detect nonexistent or typosquatted packages."
    )

    def __init__(self, check_registries: bool = True) -> None:
        self.check_registries = check_registries

    def run(self, context: ScanContext) -> CheckResult:
        if not context.target_path or not context.target_path.exists():
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_run",
                tool_used="none",
                note="No target directory provided.",
            )

        manifests = self._find_manifests(context.target_path)
        if not manifests:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_checked",
                tool_used="none",
                note="No dependency manifests or lockfiles found to inspect.",
            )

        findings: list[FindingDraft] = []
        notes: list[str] = []
        tools_used: list[str] = []
        is_partial = False

        # 1. OSV-Scanner for known CVEs
        osv_bin = find_tool("osv-scanner")
        if not osv_bin:
            is_partial = True
            notes.append("OSV-Scanner binary not found; known CVE lookup was not run.")
        else:
            try:
                cmd = [
                    osv_bin,
                    "scan",
                    "source",
                    "--recursive",
                    "--format", "json",
                    str(context.target_path),
                ]
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=settings.scan_timeout_seconds,
                    check=False,
                )
                stdout = (proc.stdout or "").strip()
                if stdout.startswith("{"):
                    data = json.loads(stdout)
                    findings.extend(self._parse_osv_results(data, context.target_path))
                    tools_used.append("osv-scanner")
                    notes.append("OSV-Scanner CVE check completed.")
                elif proc.returncode == 128:
                    is_partial = True
                    tools_used.append("osv-scanner")
                    notes.append("OSV-Scanner could not check versions (no supported lockfiles with pinned versions found).")
                else:
                    is_partial = True
                    notes.append(f"OSV-Scanner exited with code {proc.returncode}.")
            except subprocess.TimeoutExpired:
                is_partial = True
                notes.append("OSV-Scanner timed out.")
            except (OSError, json.JSONDecodeError) as exc:
                is_partial = True
                notes.append(f"OSV-Scanner error: {type(exc).__name__}.")

        # 2. Manifest gap checks (unpinned versions, suspicious install scripts, typosquats)
        gap_findings, declared_pkgs = self._check_manifest_gaps(context.target_path, manifests)
        findings.extend(gap_findings)
        tools_used.append("manifest-gap-check")

        # 3. Read-only registry existence checks (npm / PyPI) — never installs anything
        if self.check_registries and declared_pkgs:
            reg_findings, reg_unreachable, reg_checked, reg_skipped = self._check_registry_existence(declared_pkgs)
            findings.extend(reg_findings)
            if reg_checked:
                tools_used.append("registry-check")
            if reg_unreachable:
                is_partial = True
                notes.append(
                    f"Registry check incomplete: {reg_unreachable} package lookup(s) failed due to network error or timeout."
                )
            if reg_skipped:
                is_partial = True
                notes.append(
                    f"Registry check capped at {MAX_REGISTRY_CHECKS_PER_SCAN} unique packages: "
                    f"{reg_skipped} additional package(s) were not checked against npm/PyPI."
                )
            if reg_checked and not reg_unreachable and not reg_skipped:
                notes.append(f"Checked {reg_checked} package(s) against npm/PyPI registries (read-only).")

        status = "partial" if is_partial else "ran"
        return CheckResult(
            check_id=self.id,
            check_name=self.name,
            status=status,  # type: ignore[arg-type]
            tool_used=" + ".join(tools_used) if tools_used else "none",
            note=" ".join(notes),
            findings=findings,
        )

    def _find_manifests(self, root: Path) -> list[Path]:
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                if name in MANIFEST_NAMES:
                    found.append(Path(dirpath) / name)
        return found

    def _parse_osv_results(self, data: dict, root: Path) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        seen: set[str] = set()

        for res in data.get("results") or []:
            src = res.get("source") or {}
            src_path = str(src.get("path") or "unknown")
            try:
                src_path = str(Path(src_path).resolve().relative_to(root.resolve())).replace("\\", "/")
            except ValueError:
                src_path = src_path.replace("\\", "/")

            for pkg_entry in res.get("packages") or []:
                pkg = pkg_entry.get("package") or {}
                pkg_name = str(pkg.get("name") or "unknown")
                pkg_ver = str(pkg.get("version") or "unknown")
                ecosystem = str(pkg.get("ecosystem") or "")

                for vuln in pkg_entry.get("vulnerabilities") or []:
                    vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
                    fp = _fingerprint(self.id, "osv", pkg_name, pkg_ver, vuln_id, src_path)
                    if fp in seen:
                        continue
                    seen.add(fp)

                    summary = str(vuln.get("summary") or f"Known vulnerability in {pkg_name}")
                    severity = _severity_from_osv(vuln)
                    fixed_versions = self._extract_fixed_versions(vuln)
                    fix_hint = (
                        f"Upgrade `{pkg_name}` to version `{fixed_versions[0]}` or later."
                        if fixed_versions
                        else f"Upgrade `{pkg_name}` to a patched version or replace it with a maintained alternative."
                    )
                    title = f"Vulnerable dependency: {pkg_name}@{pkg_ver} ({vuln_id})"
                    explanation = (
                        f"The package `{pkg_name}` version `{pkg_ver}` ({ecosystem}) has a known security vulnerability "
                        f"({vuln_id}): {summary}"
                    )
                    snippet = f"{pkg_name}=={pkg_ver}  # {vuln_id}"
                    findings.append(
                        FindingDraft(
                            check_id=self.id,
                            title=title,
                            severity=severity,  # type: ignore[arg-type]
                            confidence="high",
                            tool_used="osv-scanner",
                            location=src_path,
                            code_snippet=snippet,
                            explanation=explanation,
                            suggested_fix=f"{fix_hint}\nRegenerate your lockfile and re-run the scan to confirm.",
                            ai_prompt=build_ai_fix_prompt(
                                title=title,
                                severity=severity,
                                location=src_path,
                                explanation=explanation,
                                suggested_fix=fix_hint,
                                code_snippet=snippet,
                            ),
                            fingerprint=fp,
                            metadata={"vuln_id": vuln_id, "package": pkg_name, "version": pkg_ver, "fixed_versions": fixed_versions},
                        )
                    )
        return findings

    def _extract_fixed_versions(self, vuln: dict) -> list[str]:
        fixed: list[str] = []
        for affected in vuln.get("affected") or []:
            for rng in affected.get("ranges") or []:
                for evt in rng.get("events") or []:
                    if "fixed" in evt:
                        fixed.append(str(evt["fixed"]))
        return fixed

    def _check_manifest_gaps(self, root: Path, manifests: list[Path]) -> tuple[list[FindingDraft], list[tuple[str, str, str]]]:
        findings: list[FindingDraft] = []
        declared_pkgs: list[tuple[str, str, str]] = []  # (ecosystem, name, rel_location)
        for mpath in manifests:
            rel = str(mpath.resolve().relative_to(root.resolve())).replace("\\", "/")
            if mpath.name == "package.json":
                f, pkgs = self._check_package_json(mpath, rel)
                findings.extend(f)
                declared_pkgs.extend(pkgs)
            elif mpath.name == "requirements.txt":
                f, pkgs = self._check_requirements_txt(mpath, rel)
                findings.extend(f)
                declared_pkgs.extend(pkgs)
        return findings, declared_pkgs

    def _make_typosquat_finding(self, pkg: str, similar_to: str, ecosystem: str, location: str) -> FindingDraft:
        title = f"Possible typosquatted package: {pkg} (similar to {similar_to})"
        explanation = (
            f"The {ecosystem} package `{pkg}` is very close in spelling to the popular package `{similar_to}`. "
            "Attackers and AI hallucinations frequently target near-miss package names to sneak in malicious code."
        )
        suggested_fix = (
            f"Double-check whether you meant `{similar_to}`. If so, replace `{pkg}` with `{similar_to}` and audit your lockfile. "
            f"If `{pkg}` is intentional, verify its repository URL, publisher, and download count."
        )
        snippet = f'"{pkg}"  // Did you mean "{similar_to}"?'
        return FindingDraft(
            check_id=self.id,
            title=title,
            severity="high",
            confidence="medium",
            tool_used="manifest-gap-check",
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
            fingerprint=_fingerprint(self.id, "typosquat", ecosystem, location, pkg),
            metadata={"package": pkg, "similar_to": similar_to, "ecosystem": ecosystem},
        )

    def _check_package_json(self, path: Path, rel: str) -> tuple[list[FindingDraft], list[tuple[str, str, str]]]:
        findings: list[FindingDraft] = []
        declared: list[tuple[str, str, str]] = []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            return findings, declared

        if not isinstance(data, dict):
            return findings, declared

        # 1. Suspicious lifecycle scripts
        scripts = data.get("scripts") or {}
        if isinstance(scripts, dict):
            for script_name, cmd in scripts.items():
                if not isinstance(cmd, str):
                    continue
                if SUSPICIOUS_SCRIPT_RE.search(cmd):
                    title = f"Suspicious npm script: {script_name}"
                    explanation = (
                        f"The `{script_name}` script downloads and executes remote code inline. "
                        "This is a common supply-chain risk when packages or scripts are copied from untrusted sources."
                    )
                    suggested_fix = (
                        "Remove the remote download-and-execute command. Install verified packages from npm with a committed lockfile instead."
                    )
                    findings.append(
                        FindingDraft(
                            check_id=self.id,
                            title=title,
                            severity="high",
                            confidence="medium",
                            tool_used="manifest-gap-check",
                            location=f"{rel}:scripts.{script_name}",
                            code_snippet=f'"{script_name}": "{cmd[:200]}"',
                            explanation=explanation,
                            suggested_fix=suggested_fix,
                            ai_prompt=build_ai_fix_prompt(
                                title=title,
                                severity="high",
                                location=f"{rel}:scripts.{script_name}",
                                explanation=explanation,
                                suggested_fix=suggested_fix,
                                code_snippet=f'"{script_name}": "{cmd[:200]}"',
                            ),
                            fingerprint=_fingerprint(self.id, "suspicious_script", rel, script_name),
                        )
                    )

        # 2. Unpinned / wildcard / insecure HTTP dependency specs + typosquat check
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section) or {}
            if not isinstance(deps, dict):
                continue
            for pkg, spec in deps.items():
                if not isinstance(spec, str):
                    continue
                loc = f"{rel}:{section}.{pkg}"
                if not pkg.startswith("@"):
                    declared.append(("npm", pkg, loc))
                else:
                    declared.append(("npm", pkg, loc))

                similar = _find_typosquat(pkg, "npm")
                if similar:
                    findings.append(self._make_typosquat_finding(pkg, similar, "npm", loc))

                if UNPINNED_NPM_RE.match(spec.strip()):
                    title = f"Unpinned or unsafe dependency specifier: {pkg}"
                    explanation = (
                        f"`{pkg}` uses `{spec}`, which allows arbitrary or unverified versions (or insecure HTTP) "
                        "to be installed on every build. That makes builds unpredictable and weakens supply-chain safety."
                    )
                    suggested_fix = (
                        f"Pin `{pkg}` to a specific HTTPS registry version (e.g., `\"^1.2.3\"`) and commit your lockfile."
                    )
                    findings.append(
                        FindingDraft(
                            check_id=self.id,
                            title=title,
                            severity="medium",
                            confidence="medium",
                            tool_used="manifest-gap-check",
                            location=loc,
                            code_snippet=f'"{pkg}": "{spec}"',
                            explanation=explanation,
                            suggested_fix=suggested_fix,
                            ai_prompt=build_ai_fix_prompt(
                                title=title,
                                severity="medium",
                                location=loc,
                                explanation=explanation,
                                suggested_fix=suggested_fix,
                                code_snippet=f'"{pkg}": "{spec}"',
                            ),
                            fingerprint=_fingerprint(self.id, "unpinned_npm", rel, pkg),
                        )
                    )
        return findings, declared

    def _check_requirements_txt(self, path: Path, rel: str) -> tuple[list[FindingDraft], list[tuple[str, str, str]]]:
        findings: list[FindingDraft] = []
        declared: list[tuple[str, str, str]] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return findings, declared

        for lineno, raw in enumerate(lines, start=1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            loc = f"{rel}:{lineno}"
            name_match = REQ_NAME_RE.match(line)
            if name_match:
                pkg_name = name_match.group(1)
                declared.append(("pypi", pkg_name, loc))
                similar = _find_typosquat(pkg_name, "pypi")
                if similar:
                    findings.append(self._make_typosquat_finding(pkg_name, similar, "PyPI", loc))

            if not REQ_PIN_RE.match(line):
                title = f"Unpinned Python dependency: {line}"
                explanation = (
                    f"`{line}` in `{rel}` has no version constraint. Reinstalling later may pull a breaking "
                    "or compromised release, and OSV-Scanner cannot match CVEs without a pinned version."
                )
                suggested_fix = f"Pin `{line}` to an exact version (e.g., `{line}==1.2.3`) or use a lockfile."
                findings.append(
                    FindingDraft(
                        check_id=self.id,
                        title=title,
                        severity="low",
                        confidence="medium",
                        tool_used="manifest-gap-check",
                        location=loc,
                        code_snippet=raw.strip()[:200],
                        explanation=explanation,
                        suggested_fix=suggested_fix,
                        ai_prompt=build_ai_fix_prompt(
                            title=title,
                            severity="low",
                            location=loc,
                            explanation=explanation,
                            suggested_fix=suggested_fix,
                            code_snippet=raw.strip()[:200],
                        ),
                        fingerprint=_fingerprint(self.id, "unpinned_pip", rel, line),
                    )
                )
        return findings, declared

    def _check_registry_existence(
        self,
        declared_pkgs: list[tuple[str, str, str]],
    ) -> tuple[list[FindingDraft], int, int, int]:
        """
        Read-only existence check against npm and PyPI JSON APIs.
        Never installs or executes anything.
        Missing packages receive LOW confidence because they may be private packages.
        Returns (findings, unreachable_count, checked_count, skipped_over_limit_count).
        """
        findings: list[FindingDraft] = []
        unique_pkgs: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        for ecosystem, pkg, location in declared_pkgs:
            key = (ecosystem, pkg.lower())
            if key in seen:
                continue
            seen.add(key)
            unique_pkgs.append((ecosystem, pkg, location))

        to_check = unique_pkgs[:MAX_REGISTRY_CHECKS_PER_SCAN]
        skipped_over_limit = max(0, len(unique_pkgs) - len(to_check))
        unreachable = 0
        checked = 0

        with httpx.Client(timeout=REGISTRY_TIMEOUT_SECONDS, follow_redirects=False) as client:
            for ecosystem, pkg, location in to_check:
                checked += 1

                if ecosystem == "npm":
                    url = f"https://registry.npmjs.org/{quote(pkg, safe='@')}"
                else:
                    url = f"https://pypi.org/pypi/{quote(pkg, safe='')}/json"

                try:
                    resp = client.get(url)
                except httpx.HTTPError:
                    unreachable += 1
                    continue

                if resp.status_code == 404:
                    title = f"Package not found on public {ecosystem.upper() if ecosystem == 'pypi' else ecosystem} registry: {pkg}"
                    explanation = (
                        f"`{pkg}` was not found on the public {ecosystem} registry. "
                        "This can happen if a package name was hallucinated by an AI tool, misspelled, or removed—opening the door "
                        "to dependency-confusion or slopsquatting attacks. (Note: if this is an intentional private package, this may be expected.)"
                    )
                    suggested_fix = (
                        f"Verify that `{pkg}` exists in your intended private registry or replace it with the real, verified public package name. "
                        "Never install unverified packages suggested by an AI tool without checking the registry first."
                    )
                    snippet = f"{ecosystem}: {pkg} -> HTTP 404"
                    findings.append(
                        FindingDraft(
                            check_id=self.id,
                            title=title,
                            severity="medium",
                            confidence="low",  # May be a private package
                            tool_used="registry-check",
                            location=location,
                            code_snippet=snippet,
                            explanation=explanation,
                            suggested_fix=suggested_fix,
                            ai_prompt=build_ai_fix_prompt(
                                title=title,
                                severity="medium",
                                location=location,
                                explanation=explanation,
                                suggested_fix=suggested_fix,
                                code_snippet=snippet,
                            ),
                            fingerprint=_fingerprint(self.id, "nonexistent", ecosystem, location, pkg),
                            metadata={"package": pkg, "ecosystem": ecosystem, "registry_status": 404},
                        )
                    )
                elif resp.status_code >= 500:
                    unreachable += 1

        return findings, unreachable, checked, skipped_over_limit
