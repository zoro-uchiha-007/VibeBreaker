from __future__ import annotations

import re


def mask_secret(value: str) -> str:
    """
    Mask a secret value so only a short prefix/suffix hint remains.
    Avoids double-masking values already redacted by external scanners (e.g. Gitleaks `--redact`).
    """
    if not value:
        return "****"
    cleaned = value.strip()
    if cleaned.upper() == "REDACTED" or cleaned == "****":
        return "****"

    # Already redacted by Gitleaks `--redact=85` (e.g. "MIIB...", "10a7...", "REDACTED")
    if "..." in cleaned or "REDACTED" in cleaned.upper():
        head = cleaned.split("...", 1)[0].replace("REDACTED", "").strip()
        if not head:
            return "****"
        prefix = head[:4] if len(head) >= 4 else head
        return f"{prefix}****..."

    if len(cleaned) <= 8:
        return "****"

    # Preserve recognizable short prefix like sk-, ghp_, AKIA if present
    prefix_len = 4
    for sep in ("_", "-"):
        idx = cleaned.find(sep)
        if 1 <= idx <= 8:
            prefix_len = min(idx + 1, 8)
            break
    suffix = cleaned[-4:]
    return f"{cleaned[:prefix_len]}****...{suffix}"


def mask_text_secrets(text: str, known_secrets: list[str] | None = None) -> str:
    """Replace any known secret values and common high-risk token shapes inside text."""
    if not text:
        return ""
    masked = text
    if known_secrets:
        # Longest first so partial substrings don't break replacement
        for secret in sorted({s for s in known_secrets if s and len(s) >= 6}, key=len, reverse=True):
            masked = masked.replace(secret, mask_secret(secret))

    # Defensive redaction for common token prefixes even if not explicitly passed
    patterns = [
        r"(?i)(sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{12,})",
        r"(?i)(gh[pousr]_[A-Za-z0-9]{20,})",
        r"(AKIA[0-9A-Z]{12,})",
        r"(AIza[0-9A-Za-z_\-]{20,})",
        r"(xox[baprs]-[0-9A-Za-z\-]{12,})",
        r"(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
    ]
    for pattern in patterns:
        masked = re.sub(pattern, lambda m: mask_secret(m.group(1)), masked)

    # Collapse accidental duplicated ellipsis/redaction artifacts
    masked = re.sub(r"(\.\.\.){2,}", "...", masked)
    masked = re.sub(r"\*{4,}\.\.\.([A-Za-z0-9])?\.\.\.", "****...", masked)
    return masked
