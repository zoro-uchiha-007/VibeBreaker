"""
Standalone entrypoint executed INSIDE an isolated, non-root scanner container.

Security invariants:
- No database credentials, no app secrets, no API access.
- Scanned code is mounted read-only at /workspace (never executed).
- Runs checks with strict output JSON serialized to stdout.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from app.checks.auth_idor import AuthIdorCheck
from app.checks.client_trust import ClientTrustCheck
from app.checks.database_rules import DatabaseRulesCheck
from app.checks.dependencies import DependenciesCheck
from app.checks.injection_xss import InjectionXssCheck
from app.checks.rate_limiting import RateLimitingCheck
from app.checks.secrets import SecretsCheck
from app.checks.webhooks import WebhooksCheck
from app.core.masking import redact_secrets_in_text
from app.core.registry import ScanContext


CHECKS = [
    SecretsCheck(),
    DependenciesCheck(),
    DatabaseRulesCheck(),
    AuthIdorCheck(),
    ClientTrustCheck(),
    WebhooksCheck(),
    InjectionXssCheck(),
    RateLimitingCheck(),
]


def _serialize_finding(f) -> dict:
    return {
        "check_id": f.check_id,
        "title": redact_secrets_in_text(f.title),
        "severity": f.severity,
        "confidence": f.confidence,
        "tool_used": f.tool_used,
        "location": f.location,
        "code_snippet": redact_secrets_in_text(f.code_snippet) if f.code_snippet else None,
        "explanation": redact_secrets_in_text(f.explanation),
        "suggested_fix": redact_secrets_in_text(f.suggested_fix),
        "ai_prompt": redact_secrets_in_text(f.ai_prompt),
        "fingerprint": f.fingerprint,
        "metadata": f.metadata or {},
    }


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/workspace")
    mode = sys.argv[2] if len(sys.argv) > 2 else "zip"
    if not target.exists():
        print(json.dumps({"error": f"Target path not found: {target}"}))
        return 2

    ctx = ScanContext(mode=mode, target_path=target)
    results = []
    for chk in CHECKS:
        res = chk.run(ctx)
        results.append(
            {
                "check_id": res.check_id,
                "check_name": res.check_name,
                "status": res.status,
                "tool_used": res.tool_used,
                "note": res.note,
                "files_analysed": res.files_analysed,
                "findings": [_serialize_finding(f) for f in res.findings],
            }
        )

    print(json.dumps({"results": results}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
