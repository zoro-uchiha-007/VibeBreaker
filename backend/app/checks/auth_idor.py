from __future__ import annotations

from app.core.registry import CheckBase, CheckResult, ScanContext
from app.core.semgrep_runner import run_semgrep_check


class AuthIdorCheck(CheckBase):
    id = "auth_idor"
    name = "Missing Auth / Authz & IDOR"
    mode = "code"
    description = "Heuristic Semgrep check for state-changing API routes missing authentication or ownership checks (medium/low confidence)."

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
            rule_filename="auth_idor.yml",
            target_path=context.target_path,
            default_severity="high",
            default_confidence="medium",
            supported_exts={".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"},
            max_confidence="medium",
            explanation_fallback="This route may lack authentication or ownership checks (IDOR).",
            fix_fallback="Require authentication middleware and scope queries by the logged-in user ID.",
        )
