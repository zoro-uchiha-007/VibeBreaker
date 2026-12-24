from __future__ import annotations

from app.core.registry import CheckBase, CheckResult, ScanContext
from app.core.semgrep_runner import run_semgrep_check


class RateLimitingCheck(CheckBase):
    id = "rate_limiting"
    name = "Missing Rate Limiting"
    mode = "code"
    description = "Heuristic Semgrep check for login, auth, and paid AI endpoints lacking rate-limit middleware."

    def run(self, context: ScanContext) -> CheckResult:
        if not context.target_path or not context.target_path.exists():
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_run",
                tool_used="none",
                note="No target directory provided.",
            )
        return run_semgrep_check(
            check_id=self.id,
            check_name=self.name,
            rule_filename="rate_limiting.yml",
            target_path=context.target_path,
            default_severity="medium",
            default_confidence="medium",
            supported_exts={".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"},
            max_confidence="medium",
            explanation_fallback="This auth or paid AI endpoint may lack rate limiting.",
            fix_fallback="Add rate-limit middleware before login, signup, and paid AI API routes.",
        )
