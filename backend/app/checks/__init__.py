from __future__ import annotations

from app.core.registry import CheckRegistry
from app.checks.secrets import SecretsCheck
from app.checks.dependencies import DependenciesCheck


def build_default_registry() -> CheckRegistry:
    registry = CheckRegistry()
    # Phase 1 checks
    registry.register(SecretsCheck())
    registry.register(DependenciesCheck())
    return registry
