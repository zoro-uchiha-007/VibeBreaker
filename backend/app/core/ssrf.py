from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlparse


ALLOWED_SCHEMES = {"http", "https"}
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap per fetched document/bundle
DEFAULT_TIMEOUT_SECONDS = 8.0


class SSRFBlockedError(ValueError):
    """Raised when a target URL or redirect resolves to a disallowed IP or scheme."""


@dataclass
class SafeHTTPResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="ignore")


# Explicit type for test-only injection (never enabled by an environment variable)
ResolverFunc = Callable[[str, int], list[str]]
FetcherFunc = Callable[[str, dict[str, str] | None, float, int], SafeHTTPResponse]


_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


def _normalize_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        # Unwrap RFC 6052 NAT64 well-known prefix (e.g. 64:ff9b::401d:1143 -> 64.29.17.67)
        # so public IPv4 destinations work on DNS64/NAT64 networks while private/loopback
        # wrapped IPv4 targets (e.g. 64:ff9b::127.0.0.1) remain strictly blocked.
        if addr in _NAT64_WELL_KNOWN_PREFIX:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def is_ip_blocked(ip_str: str) -> bool:
    """Block loopback, private RFC1918, link-local/metadata, multicast, reserved, and unspecified IPs."""
    try:
        addr = _normalize_ip(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ip = sockaddr[0]
            if ip not in ips:
                ips.append(ip)
    return ips


def validate_and_resolve_host(
    url: str,
    *,
    resolver: ResolverFunc = default_dns_resolver,
    allow_private_for_test: bool = False,
) -> tuple[str, str, int, str]:
    """
    Validate URL scheme and hostname, resolve DNS, reject any blocked IP,
    and return (scheme, hostname, port, pinned_ip).
    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Unsupported URL scheme: {scheme or 'none'}.")
    hostname = parsed.hostname
    if not hostname:
        raise SSRFBlockedError("URL is missing a hostname.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials are not allowed.")

    port = parsed.port or (443 if scheme == "https" else 80)

    # Reject literal blocked IPs immediately
    try:
        literal = _normalize_ip(hostname)
    except ValueError:
        literal = None

    if literal is not None:
        if not allow_private_for_test and is_ip_blocked(str(literal)):
            raise SSRFBlockedError(f"Blocked private or internal IP address: {hostname}")
        return scheme, hostname, port, str(literal)

    try:
        resolved_ips = resolver(hostname, port)
    except OSError as exc:
        raise SSRFBlockedError(f"Failed to resolve hostname '{hostname}': {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"Hostname '{hostname}' did not resolve to any IP address.")

    for ip in resolved_ips:
        if not allow_private_for_test and is_ip_blocked(ip):
            raise SSRFBlockedError(
                f"Hostname '{hostname}' resolved to blocked private/internal IP ({ip})."
            )

    return scheme, hostname, port, resolved_ips[0]


def _pinned_single_request(
    *,
    scheme: str,
    hostname: str,
    port: int,
    pinned_ip: str,
    path_and_query: str,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int,
) -> tuple[int, dict[str, str], bytes]:
    """
    Open a TCP socket directly to `pinned_ip` (never re-resolving DNS),
    preserving TLS SNI `server_hostname=hostname` and HTTP `Host` header.
    """
    host_header = hostname if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f"{hostname}:{port}"
    req_headers = {"Host": host_header, "User-Agent": "VibeBreaker-LiveScanner/0.1 (non-destructive)"}
    req_headers.update(headers)

    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)
        try:
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
        except Exception:
            raw_sock.close()
            raise
        conn = http.client.HTTPSConnection(hostname, port=port, timeout=timeout, context=ctx)
        conn.sock = tls_sock
    else:
        raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)
        conn = http.client.HTTPConnection(hostname, port=port, timeout=timeout)
        conn.sock = raw_sock

    try:
        conn.request("GET", path_and_query or "/", headers=req_headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                chunks.append(chunk[: max(0, max_bytes - (total - len(chunk)))])
                break
            chunks.append(chunk)
        return resp.status, resp_headers, b"".join(chunks)
    finally:
        conn.close()


def safe_http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    resolver: ResolverFunc = default_dns_resolver,
    _allow_private_for_test: bool = False,
) -> SafeHTTPResponse:
    """
    Perform a non-destructive GET request with DNS-rebinding-safe IP pinning.
    Re-validates and re-pins the target IP on every redirect hop.

    Note: `_allow_private_for_test` is an explicit Python parameter for unit tests only;
    it is NEVER read from an environment variable.
    """
    current_url = url
    extra_headers = dict(headers or {})

    for _ in range(max_redirects + 1):
        scheme, hostname, port, pinned_ip = validate_and_resolve_host(
            current_url,
            resolver=resolver,
            allow_private_for_test=_allow_private_for_test,
        )
        parsed = urlparse(current_url)
        path_and_query = parsed.path or "/"
        if parsed.query:
            path_and_query = f"{path_and_query}?{parsed.query}"

        status, resp_headers, body = _pinned_single_request(
            scheme=scheme,
            hostname=hostname,
            port=port,
            pinned_ip=pinned_ip,
            path_and_query=path_and_query,
            headers=extra_headers,
            timeout=timeout,
            max_bytes=max_bytes,
        )

        if status in (301, 302, 303, 307, 308):
            location = resp_headers.get("location")
            if not location:
                return SafeHTTPResponse(url=current_url, status_code=status, headers=resp_headers, body=body)
            current_url = urljoin(current_url, location)
            continue

        return SafeHTTPResponse(url=current_url, status_code=status, headers=resp_headers, body=body)

    raise SSRFBlockedError(f"Exceeded maximum redirect limit ({max_redirects}).")
