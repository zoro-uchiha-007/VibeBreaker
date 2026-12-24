from __future__ import annotations

from app.core.registry import CheckBase, CheckResult, ScanContext
from app.core.semgrep_runner import run_semgrep_check


class WebhooksCheck(CheckBase):
    id = "webhooks"
    name = "Unverified Payment Webhooks"
    mode = "code"
    description = "Semgrep check for Stripe/payment webhook handlers missing cryptographic signature verification."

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
            rule_filename="webhooks.yml",
            target_path=context.target_path,
            default_severity="critical",
            default_confidence="high",
            supported_exts={".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"},
            explanation_fallback="This webhook handler does not appear to verify the provider signature.",
            fix_fallback="Verify webhook signatures using the provider SDK (`constructEvent`) or constant-time HMAC.",
        )
