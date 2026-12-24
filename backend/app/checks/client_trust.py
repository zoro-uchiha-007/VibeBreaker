from __future__ import annotations

from app.core.registry import CheckBase, CheckResult, ScanContext
from app.core.semgrep_runner import run_semgrep_check


class ClientTrustCheck(CheckBase):
    id = "client_trust"
    name = "Client-Trusted Prices & Permissions"
    mode = "code"
    description = "Heuristic Semgrep check for backend handlers trusting prices, amounts, roles, or admin flags from request bodies."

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
            rule_filename="client_trust.yml",
            target_path=context.target_path,
            default_severity="high",
            default_confidence="medium",
            supported_exts={".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"},
            max_confidence="medium",
            explanation_fallback="This handler appears to trust sensitive price or permission fields from the client.",
            fix_fallback="Look up prices and assign user roles exclusively on the server.",
        )
