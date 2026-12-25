from __future__ import annotations

import logging
import re

_REDACT_PATTERNS = [
    (re.compile(r"vb_session=[^;\s]+", re.I), "vb_session=[REDACTED]"),
    (re.compile(r"vb_invite=[^;\s]+", re.I), "vb_invite=[REDACTED]"),
    (re.compile(r"X-Invite-Code:\s*\S+", re.I), "X-Invite-Code: [REDACTED]"),
    (re.compile(r"Authorization:\s*Bearer\s+\S+", re.I), "Authorization: Bearer [REDACTED]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{12,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(sb_secret_[A-Za-z0-9_-]{12,})\b"), "[REDACTED_SB_SECRET]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
]


def redact_log_text(text: str) -> str:
    out = text
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    try:
        from app.config import settings
        inv = settings.invite_code.strip()
        if inv and len(inv) >= 4:
            out = out.replace(inv, "[REDACTED_INVITE]")
    except Exception:
        pass
    return out


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips common secrets/cookies before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            redacted = redact_log_text(msg)
            if redacted != msg:
                record.msg = redacted
                record.args = ()
        except Exception:
            pass
        return True


def install_log_redaction() -> None:
    flt = SecretRedactingFilter()
    root = logging.getLogger()
    root.addFilter(flt)
    for name in ("uvicorn", "uvicorn.access", "uvicorn.error", "vibebreaker"):
        logging.getLogger(name).addFilter(flt)
