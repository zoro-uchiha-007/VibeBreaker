from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

from app.checks.secrets import SecretsCheck
from app.core.prompts import build_ai_fix_prompt
from app.core.registry import CheckBase, CheckResult, FindingDraft, ScanContext
from app.core.safe_archive import cleanup_dir, make_scan_temp_dir
from app.core.ssrf import FetcherFunc, SSRFBlockedError, SafeHTTPResponse, safe_http_get


SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
ENV_CONTENT_RE = re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*.+")
MAX_JS_BUNDLES = 10
MAX_BUNDLE_BYTES = 2 * 1024 * 1024


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:24]


def _default_fetcher(url: str, headers: dict[str, str] | None, timeout: float, max_bytes: int) -> SafeHTTPResponse:
    return safe_http_get(url, headers=headers, timeout=timeout, max_bytes=max_bytes)


class LiveExposureAndBundlesCheck(CheckBase):
    id = "live_exposure"
    name = "Exposed .env/.git & JS Bundle Secrets"
    mode = "live"
    description = (
        "Non-destructive checks for exposed /.env and /.git/HEAD, plus fetching same-origin "
        "JavaScript bundles to scan for exposed secrets with Gitleaks."
    )

    def __init__(self, fetcher: FetcherFunc | None = None) -> None:
        self._fetcher = fetcher or _default_fetcher

    def run(self, context: ScanContext) -> CheckResult:
        if not context.target_url:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_run",
                tool_used="none",
                note="No target URL provided.",
            )

        parsed = urlparse(context.target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        findings: list[FindingDraft] = []
        notes: list[str] = []
        is_partial = False

        # 1. Exposed /.env (single non-destructive GET)
        env_url = f"{origin}/.env"
        try:
            env_resp = self._fetcher(env_url, None, 8.0, 65536)
            if env_resp.status_code == 200 and ENV_CONTENT_RE.search(env_resp.text):
                ctype = env_resp.headers.get("content-type", "").lower()
                if "text/html" not in ctype:
                    title = "Exposed .env file on live site"
                    explanation = (
                        "Your web server publicly serves `/.env`, which often contains database passwords, "
                        "API keys, and signing secrets. Anyone on the internet can download it."
                    )
                    fix = (
                        "Block dotfiles in your web server/CDN config, move `/.env` out of the public web root, "
                        "and immediately rotate every secret that was inside it."
                    )
                    findings.append(
                        FindingDraft(
                            check_id=self.id,
                            title=title,
                            severity="critical",
                            confidence="high",
                            tool_used="live-http",
                            location=env_url,
                            code_snippet="HTTP 200 — KEY=VALUE environment entries detected (content redacted)",
                            explanation=explanation,
                            suggested_fix=fix,
                            ai_prompt=build_ai_fix_prompt(
                                title=title,
                                severity="critical",
                                location=env_url,
                                explanation=explanation,
                                suggested_fix=fix,
                            ),
                            fingerprint=_fingerprint(self.id, "env", env_url),
                            metadata={"rule_id": "exposed-env"},
                        )
                    )
        except SSRFBlockedError as exc:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="error",
                tool_used="live-http",
                note=f"Blocked by SSRF protection: {exc}",
            )
        except Exception as exc:
            is_partial = True
            notes.append(f"/.env check failed: {type(exc).__name__}.")

        # 2. Exposed /.git/HEAD (single non-destructive GET)
        git_url = f"{origin}/.git/HEAD"
        try:
            git_resp = self._fetcher(git_url, None, 8.0, 4096)
            if git_resp.status_code == 200 and git_resp.text.lstrip().startswith("ref: refs/"):
                title = "Exposed .git repository metadata on live site"
                explanation = (
                    "Your web server exposes `/.git/HEAD`. Attackers can reconstruct your entire source code "
                    "and commit history—including previously deleted secrets."
                )
                fix = (
                    "Deny public access to `/.git` in your web server config (or deploy only build artifacts, "
                    "never the repository directory). Rotate secrets that were ever committed."
                )
                findings.append(
                    FindingDraft(
                        check_id=self.id,
                        title=title,
                        severity="critical",
                        confidence="high",
                        tool_used="live-http",
                        location=git_url,
                        code_snippet="HTTP 200 — ref: refs/...",
                        explanation=explanation,
                        suggested_fix=fix,
                        ai_prompt=build_ai_fix_prompt(
                            title=title,
                            severity="critical",
                            location=git_url,
                            explanation=explanation,
                            suggested_fix=fix,
                        ),
                        fingerprint=_fingerprint(self.id, "git", git_url),
                        metadata={"rule_id": "exposed-git"},
                    )
                )
        except Exception as exc:
            is_partial = True
            notes.append(f"/.git/HEAD check failed: {type(exc).__name__}.")

        # 3. Fetch same-origin JS bundles referenced by the page and scan with SecretsCheck (Gitleaks)
        bundles_scanned = 0
        try:
            page_resp = self._fetcher(context.target_url, None, 8.0, 512 * 1024)
            script_srcs = SCRIPT_SRC_RE.findall(page_resp.text)
            same_origin_urls: list[str] = []
            seen_urls: set[str] = set()
            for src in script_srcs:
                full = urljoin(page_resp.url, src)
                sp = urlparse(full)
                if f"{sp.scheme}://{sp.netloc}" != origin:
                    continue
                if full not in seen_urls:
                    seen_urls.add(full)
                    same_origin_urls.append(full)

            if len(same_origin_urls) > MAX_JS_BUNDLES:
                is_partial = True
                notes.append(
                    f"Capped JS bundle scan at {MAX_JS_BUNDLES} of {len(same_origin_urls)} same-origin scripts."
                )
                same_origin_urls = same_origin_urls[:MAX_JS_BUNDLES]

            if same_origin_urls:
                temp_dir = make_scan_temp_dir("vb_jsbundle_")
                url_by_file: dict[str, str] = {}
                try:
                    for idx, js_url in enumerate(same_origin_urls):
                        try:
                            js_resp = self._fetcher(js_url, None, 8.0, MAX_BUNDLE_BYTES)
                            if js_resp.status_code != 200 or not js_resp.body:
                                continue
                            safe_name = f"bundle_{idx}_{Path(urlparse(js_url).path).name or 'script.js'}"
                            safe_name = re.sub(r"[^A-Za-z0-9._\-]", "_", safe_name)
                            fpath = temp_dir / safe_name
                            fpath.write_bytes(js_resp.body)
                            url_by_file[safe_name] = js_url
                            bundles_scanned += 1
                        except Exception:
                            is_partial = True
                            notes.append(f"Could not fetch JS bundle: {js_url}")

                    if bundles_scanned > 0:
                        sec_res = SecretsCheck().run(ScanContext(mode="zip", target_path=temp_dir))
                        if sec_res.status != "ran":
                            is_partial = True
                            notes.append(f"JS bundle secret scan was {sec_res.status}: {sec_res.note}")
                        for f in sec_res.findings:
                            fname = f.location.split(":", 1)[0]
                            line_part = f.location.split(":", 1)[1] if ":" in f.location else "1"
                            bundle_url = url_by_file.get(fname, fname)
                            f.check_id = self.id
                            f.location = f"{bundle_url}:{line_part}"
                            f.fingerprint = _fingerprint(self.id, "js_bundle", bundle_url, line_part)
                            findings.append(f)
                finally:
                    cleanup_dir(temp_dir)
        except Exception as exc:
            is_partial = True
            notes.append(f"JS bundle discovery failed: {type(exc).__name__}.")

        summary_note = (
            f"Checked /.env, /.git/HEAD, and {bundles_scanned} same-origin JS bundle(s)."
        )
        if notes:
            summary_note += " " + " ".join(notes)

        return CheckResult(
            check_id=self.id,
            check_name=self.name,
            status="partial" if is_partial else "ran",
            tool_used="live-http + gitleaks",
            note=summary_note,
            findings=findings,
            files_analysed=bundles_scanned,
        )


class LiveHeadersCorsCheck(CheckBase):
    id = "live_headers_cors"
    name = "Security Headers & CORS"
    mode = "live"
    description = "Non-destructive check for permissive CORS headers and missing recommended HTTP security headers."

    def __init__(self, fetcher: FetcherFunc | None = None) -> None:
        self._fetcher = fetcher or _default_fetcher

    def run(self, context: ScanContext) -> CheckResult:
        if not context.target_url:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_run",
                tool_used="none",
                note="No target URL provided.",
            )

        probe_origin = "https://untrusted-probe.example"
        try:
            resp = self._fetcher(context.target_url, {"Origin": probe_origin}, 8.0, 262144)
        except SSRFBlockedError as exc:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="error",
                tool_used="live-http",
                note=f"Blocked by SSRF protection: {exc}",
            )
        except Exception as exc:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="error",
                tool_used="live-http",
                note=f"Failed to fetch target URL: {type(exc).__name__}.",
            )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        findings: list[FindingDraft] = []

        # 1. Permissive CORS
        acao = headers.get("access-control-allow-origin", "").strip()
        acac = headers.get("access-control-allow-credentials", "").strip().lower()
        if acao == probe_origin:
            sev = "high" if acac == "true" else "medium"
            title = "CORS reflects arbitrary Origin header"
            explanation = (
                f"When sent `Origin: {probe_origin}`, your server responded with "
                f"`Access-Control-Allow-Origin: {acao}`"
                + (" and `Access-Control-Allow-Credentials: true`." if acac == "true" else ".")
                + " Untrusted websites may be able to read responses from your app."
            )
            fix = "Replace reflected origin logic with an explicit allowlist of your own trusted frontend origins."
            findings.append(
                FindingDraft(
                    check_id=self.id,
                    title=title,
                    severity=sev,  # type: ignore[arg-type]
                    confidence="high",
                    tool_used="live-http",
                    location=resp.url,
                    code_snippet=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac or '(absent)'}",
                    explanation=explanation,
                    suggested_fix=fix,
                    ai_prompt=build_ai_fix_prompt(
                        title=title,
                        severity=sev,
                        location=resp.url,
                        explanation=explanation,
                        suggested_fix=fix,
                    ),
                    fingerprint=_fingerprint(self.id, "cors-reflect", resp.url),
                    metadata={"rule_id": "cors-reflected-origin"},
                )
            )
        elif acao == "*" and acac == "true":
            title = "Permissive wildcard CORS with credentials enabled"
            explanation = (
                "The server returns `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`, "
                "which is overly permissive and misconfigured."
            )
            fix = "Never combine wildcard `*` with credentials. Specify exact allowed origins instead."
            findings.append(
                FindingDraft(
                    check_id=self.id,
                    title=title,
                    severity="high",
                    confidence="high",
                    tool_used="live-http",
                    location=resp.url,
                    code_snippet=f"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
                    explanation=explanation,
                    suggested_fix=fix,
                    ai_prompt=build_ai_fix_prompt(
                        title=title,
                        severity="high",
                        location=resp.url,
                        explanation=explanation,
                        suggested_fix=fix,
                    ),
                    fingerprint=_fingerprint(self.id, "cors-wildcard-creds", resp.url),
                    metadata={"rule_id": "cors-wildcard-credentials"},
                )
            )

        # 2. Missing recommended security headers
        checks = [
            ("content-security-policy", "Missing Content-Security-Policy (CSP) header", "medium",
             "A CSP restricts which scripts and resources browsers may load, limiting the impact of XSS."),
            ("x-content-type-options", "Missing X-Content-Type-Options: nosniff header", "low",
             "Prevents browsers from MIME-sniffing responses into executable scripts."),
            ("x-frame-options", "Missing X-Frame-Options header", "low",
             "Helps protect against clickjacking by preventing other sites from embedding your app in an iframe."),
            ("referrer-policy", "Missing Referrer-Policy header", "low",
             "Controls how much URL path/query information leaks to external sites when users click links."),
        ]
        if urlparse(resp.url).scheme == "https":
            checks.append(
                ("strict-transport-security", "Missing Strict-Transport-Security (HSTS) header", "medium",
                 "Forces browsers to use HTTPS for future visits, reducing downgrade/interception risk.")
            )

        for hdr, title, sev, expl in checks:
            if hdr not in headers:
                fix = f"Set the `{hdr}` HTTP response header in your framework middleware, reverse proxy, or CDN config."
                findings.append(
                    FindingDraft(
                        check_id=self.id,
                        title=title,
                        severity=sev,  # type: ignore[arg-type]
                        confidence="high",
                        tool_used="live-http",
                        location=resp.url,
                        code_snippet=f"Header absent: {hdr}",
                        explanation=expl,
                        suggested_fix=fix,
                        ai_prompt=build_ai_fix_prompt(
                            title=title,
                            severity=sev,
                            location=resp.url,
                            explanation=expl,
                            suggested_fix=fix,
                        ),
                        fingerprint=_fingerprint(self.id, f"hdr-{hdr}", resp.url),
                        metadata={"rule_id": f"missing-{hdr}"},
                    )
                )

        return CheckResult(
            check_id=self.id,
            check_name=self.name,
            status="ran",
            tool_used="live-http",
            note=f"Inspected HTTP headers and CORS policy on {resp.url}.",
            findings=findings,
            files_analysed=1,
        )
