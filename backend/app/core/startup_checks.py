from __future__ import annotations

from urllib.parse import urlparse

from app.config import settings


_WEAK_DB_PASSWORDS = {
    "change-me-local-only",
    "changeme",
    "password",
    "postgres",
    "vibebreaker",
    "admin",
    "secret",
    "123456",
}


class StartupConfigError(RuntimeError):
    """Raised when unsafe configuration is detected at API or worker startup."""


def validate_startup_config(cfg=None) -> None:
    """
    Fail-closed startup validation.
    Refuses to boot when public/invite/queue security invariants are violated.
    """
    c = cfg or settings
    errors: list[str] = []

    if c.require_invite and not c.invite_code.strip():
        errors.append("VIBEBREAKER_REQUIRE_INVITE=true requires a non-empty VIBEBREAKER_INVITE_CODE.")

    if c.public_mode or c.worker_mode == "queue":
        if c.public_mode and not (c.sandbox_enabled and c.sandbox_required):
            errors.append(
                "public_mode=true requires VIBEBREAKER_SANDBOX_ENABLED=true and VIBEBREAKER_SANDBOX_REQUIRED=true."
            )
        if c.worker_mode == "queue" and not c.sandbox_required and not c.public_mode:
            # Fail closed unless operator explicitly opted out for local unit dev
            if not getattr(c, "sandbox_enabled", False):
                errors.append(
                    "worker_mode=queue requires VIBEBREAKER_SANDBOX_ENABLED=true and VIBEBREAKER_SANDBOX_REQUIRED=true."
                )

    if c.public_mode:
        if not c.cookie_secure:
            errors.append("public_mode=true requires VIBEBREAKER_COOKIE_SECURE=true.")
        if not c.cors_origins:
            errors.append("public_mode=true requires explicit VIBEBREAKER_CORS_ORIGINS.")
        for origin in c.cors_origins:
            o = origin.strip().lower()
            if o == "*" or "localhost" in o or "127.0.0.1" in o or not o.startswith("https://"):
                errors.append(f"public_mode=true rejects insecure or wildcard CORS origin: {origin}")

        # Refuse default/weak database password in public mode
        parsed = urlparse(c.database_url)
        if parsed.scheme.startswith("postgres"):
            pw = (parsed.password or "").strip().lower()
            if not pw or pw in _WEAK_DB_PASSWORDS:
                errors.append(
                    "public_mode=true refuses to start with an empty or default PostgreSQL password."
                )

    if errors:
        raise StartupConfigError("Refusing to start due to unsafe config:\n- " + "\n- ".join(errors))
