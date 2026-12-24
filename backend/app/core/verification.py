from __future__ import annotations

import re
import secrets
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Callable
from urllib.parse import urlparse

from app.core.ssrf import SSRFBlockedError, safe_http_get


VERIFICATION_TTL_DAYS = 7
TXT_PREFIX = "vibebreaker-verify="
WELL_KNOWN_PATH = "/.well-known/vibebreaker-verify.txt"

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")

DnsTxtLookupFunc = Callable[[str], list[str]]
HttpTextGetFunc = Callable[[str], str]


def normalize_domain(raw: str) -> str:
    cleaned = raw.strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
    else:
        host = cleaned.split("/", 1)[0].split(":", 1)[0].strip()
    if not host:
        raise ValueError("Please enter a valid domain name (e.g., app.example.com).")
    if host.endswith("."):
        host = host[:-1]
    if not DOMAIN_RE.match(host) and host != "localhost":
        raise ValueError(f"Invalid domain name: {host}")
    return host


def generate_verification_token() -> str:
    return secrets.token_hex(16)


def make_dns_txt_instruction(domain: str, token: str) -> str:
    return f"Add a DNS TXT record on {domain} with value: {TXT_PREFIX}{token}"


def make_well_known_instruction(domain: str, token: str) -> str:
    return f"Host a plain-text file at https://{domain}{WELL_KNOWN_PATH} containing exactly: {token}"


def default_dns_txt_lookup(domain: str) -> list[str]:
    """Query DNS TXT records using nslookup (stdlib-free, cross-platform)."""
    try:
        proc = subprocess.run(
            ["nslookup", "-type=TXT", domain],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # Extract quoted strings returned by nslookup
    return re.findall(r'"([^"]+)"', output)


def default_well_known_fetch(url: str) -> str:
    resp = safe_http_get(url, timeout=8.0, max_bytes=4096)
    if resp.status_code != 200:
        raise ValueError(f"Verification file returned HTTP {resp.status_code}.")
    return resp.text


def check_domain_ownership(
    *,
    domain: str,
    method: str,
    token: str,
    dns_txt_lookup: DnsTxtLookupFunc = default_dns_txt_lookup,
    http_get_text: HttpTextGetFunc = default_well_known_fetch,
) -> tuple[bool, str]:
    expected_txt = f"{TXT_PREFIX}{token}"

    if method == "dns_txt":
        records = dns_txt_lookup(domain)
        if any(expected_txt in r.strip() for r in records):
            return True, f"Verified via DNS TXT record on {domain}."
        return False, f"DNS TXT record '{expected_txt}' was not found on {domain}."

    if method == "well_known":
        url = f"https://{domain}{WELL_KNOWN_PATH}"
        try:
            body = http_get_text(url)
        except SSRFBlockedError as exc:
            return False, f"Blocked by SSRF protection: {exc}"
        except Exception as exc:
            return False, f"Could not fetch {url}: {exc}"
        if token in body.strip():
            return True, f"Verified via {url}."
        return False, f"Token not found in {url}."

    return False, f"Unsupported verification method: {method}."


def verification_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=VERIFICATION_TTL_DAYS)
