from __future__ import annotations

from app.core.registry import CheckRegistry
from app.checks.secrets import SecretsCheck
from app.checks.dependencies import DependenciesCheck
from app.checks.database_rules import DatabaseRulesCheck
from app.checks.auth_idor import AuthIdorCheck
from app.checks.client_trust import ClientTrustCheck
from app.checks.webhooks import WebhooksCheck
from app.checks.injection_xss import InjectionXssCheck
from app.checks.rate_limiting import RateLimitingCheck
from app.checks.live_checks import LiveExposureAndBundlesCheck, LiveHeadersCorsCheck


def build_default_registry() -> CheckRegistry:
    registry = CheckRegistry()
    # Phase 1 checks
    registry.register(SecretsCheck())
    registry.register(DependenciesCheck())
    # Phase 3 checks (local Semgrep YAML rules)
    registry.register(DatabaseRulesCheck())
    registry.register(AuthIdorCheck())
    registry.register(ClientTrustCheck())
    registry.register(WebhooksCheck())
    registry.register(InjectionXssCheck())
    registry.register(RateLimitingCheck())
    # Phase 4 live checks (non-destructive, IP-pinned SSRF-safe)
    registry.register(LiveExposureAndBundlesCheck())
    registry.register(LiveHeadersCorsCheck())
    return registry
