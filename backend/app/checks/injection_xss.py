from __future__ import annotations

from app.core.registry import CheckBase, CheckResult, ScanContext
from app.core.semgrep_runner import run_semgrep_check


class InjectionXssCheck(CheckBase):
    id = "injection_xss"
    name = "SQL Injection & XSS Patterns"
    mode = "code"
    description = "Semgrep check for SQL string interpolation, dangerouslySetInnerHTML, eval(), and new Function()."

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
            rule_filename="injection_xss.yml",
            target_path=context.target_path,
            default_severity="high",
            default_confidence="high",
            supported_exts={".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".java", ".kt", ".kts", ".go"},
            explanation_fallback="Unsafe SQL construction or HTML/code execution pattern detected.",
            fix_fallback="Use parameterized SQL queries and render untrusted content as plain text.",
        )
