from __future__ import annotations

import inspect
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks.live_checks import LiveExposureAndBundlesCheck, LiveHeadersCorsCheck
from app.core import ssrf as ssrf_mod
from app.core.registry import ScanContext
from app.core.ssrf import SSRFBlockedError, is_ip_blocked, safe_http_get, validate_and_resolve_host
from app.core.verification import check_domain_ownership, normalize_domain
from app.main import app


def test_ssrf_blocks_private_loopback_metadata_and_mapped_ipv6():
    blocked = [
        "127.0.0.1",
        "127.0.0.2",
        "::1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",       # NAT64 wrapping 127.0.0.1
        "64:ff9b::a9fe:a9fe",    # NAT64 wrapping 169.254.169.254
        "64:ff9b::a00:1",        # NAT64 wrapping 10.0.0.1
        "224.0.0.1",
    ]
    for ip in blocked:
        assert is_ip_blocked(ip) is True, f"Expected {ip} to be blocked"

    assert is_ip_blocked("93.184.216.34") is False
    assert is_ip_blocked("1.1.1.1") is False
    assert is_ip_blocked("64:ff9b::401d:1143") is False  # NAT64 wrapping public 64.29.17.67

    for bad_url in (
        "http://127.0.0.1:8000/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/",
        "http://[::ffff:127.0.0.1]/",
        "file:///etc/passwd",
        "ftp://example.com/",
        "http://user:pass@example.com/",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_and_resolve_host(bad_url)


def test_ssrf_has_no_env_var_bypass():
    src = inspect.getsource(ssrf_mod)
    assert "os.environ" not in src
    assert "os.getenv" not in src


def test_ssrf_pins_validated_ip_and_blocks_redirect_to_private_ip(monkeypatch):
    # Prove connection targets exact pinned IP and preserves Host header (no DNS rebinding)
    seen_connects: list[tuple[str, int]] = []
    seen_hosts: list[str] = []

    class FakeResp:
        def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes):
            self.status = status
            self._headers = headers
            self._body = body
            self._sent = False

        def getheaders(self):
            return self._headers

        def read(self, n=-1):
            if self._sent:
                return b""
            self._sent = True
            return self._body

    def fake_create_connection(addr, timeout=None):
        seen_connects.append(addr)
        return object()

    class FakeHTTPConn:
        def __init__(self, host, port=80, timeout=None):
            self.sock = None

        def request(self, method, path, headers=None):
            seen_hosts.append((headers or {}).get("Host", ""))

        def getresponse(self):
            if len(seen_connects) == 1:
                # Redirect target attempts SSRF to cloud metadata IP!
                return FakeResp(302, [("Location", "http://169.254.169.254/latest/meta-data/")], b"")
            return FakeResp(200, [], b"ok")

        def close(self):
            pass

    monkeypatch.setattr(ssrf_mod.socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(ssrf_mod.http.client, "HTTPConnection", FakeHTTPConn)

    # First resolution returns a public IP (93.184.216.34); second call should never happen for hop 1
    def fake_resolver(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    with pytest.raises(SSRFBlockedError, match="169.254.169.254"):
        safe_http_get("http://public.example.com/start", resolver=fake_resolver)

    assert seen_connects == [("93.184.216.34", 80)]
    assert seen_hosts == ["public.example.com"]


def test_ownership_verification_dns_txt_and_well_known():
    assert normalize_domain("https://App.Example.com/path") == "app.example.com"
    tok = "deadbeef12345678"

    ok, _ = check_domain_ownership(
        domain="app.example.com",
        method="dns_txt",
        token=tok,
        dns_txt_lookup=lambda d: [f"vibebreaker-verify={tok}"],
    )
    assert ok is True

    bad, _ = check_domain_ownership(
        domain="app.example.com",
        method="dns_txt",
        token=tok,
        dns_txt_lookup=lambda d: ["v=spf1 ~all"],
    )
    assert bad is False

    ok_wk, _ = check_domain_ownership(
        domain="app.example.com",
        method="well_known",
        token=tok,
        http_get_text=lambda u: tok,
    )
    assert ok_wk is True


def test_live_scan_api_enforces_ownership_and_session_isolation():
    with TestClient(app) as client_a, TestClient(app) as client_b:
        # Unverified domain rejected with 403
        res_unv = client_a.post("/api/scans/live", json={"url": "https://unverified.example.com/"})
        assert res_unv.status_code == 403

        # Start verification for Browser A
        start = client_a.post(
            "/api/verify/start",
            json={"domain": "owned.example.com", "method": "dns_txt"},
        )
        assert start.status_code == 200
        vid = start.json()["id"]

        # Browser B cannot view or check Browser A's verification record (404)
        assert client_b.post(f"/api/verify/{vid}/check").status_code == 404
        assert all(v["id"] != vid for v in client_b.get("/api/verify").json())


def _start_demo_server(vulnerable: bool):
    fake_gh = "ghp_VibeBreakDemo9k2M7pQ4xR8tW3zN6bC5vL1aF"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            origin = self.headers.get("Origin", "")
            if self.path == "/.env":
                if vulnerable:
                    body = f"DATABASE_URL=postgres://fake\nGITHUB_TOKEN={fake_gh}\n".encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()
                return

            if self.path == "/.git/HEAD":
                if vulnerable:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"ref: refs/heads/main\n")
                else:
                    self.send_response(404)
                    self.end_headers()
                return

            if self.path == "/static/app.js":
                js = (
                    f'window.TOKEN = "{fake_gh}";\n' if vulnerable else 'console.log("clean bundle");\n'
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(js)
                return

            html = (
                b'<!doctype html><html><head>'
                b'<script src="/static/app.js"></script>'
                b'<script src="https://cdn.other-origin.example/lib.js"></script>'
                b'</head><body>Demo</body></html>'
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            if vulnerable:
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
            else:
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.end_headers()
            self.wfile.write(html)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_port, fake_gh


def test_live_checks_catch_vulnerable_demo_server_and_pass_fixed():
    vuln_srv, vuln_port, fake_gh = _start_demo_server(vulnerable=True)
    fixed_srv, fixed_port, _ = _start_demo_server(vulnerable=False)
    try:
        # Explicit Python test-only injection (never enabled by env var)
        def test_fetcher(url, headers, timeout, max_bytes):
            return safe_http_get(
                url,
                headers=headers,
                timeout=timeout,
                max_bytes=max_bytes,
                _allow_private_for_test=True,
            )

        vuln_url = f"http://127.0.0.1:{vuln_port}/"
        exp_vuln = LiveExposureAndBundlesCheck(fetcher=test_fetcher).run(
            ScanContext(mode="live", target_url=vuln_url)
        )
        assert exp_vuln.status == "ran"
        titles = " | ".join(f.title.lower() for f in exp_vuln.findings)
        assert ".env" in titles
        assert ".git" in titles
        # Same-origin JS bundle secret MUST be caught AND masked
        assert any("/static/app.js" in f.location for f in exp_vuln.findings)
        for f in exp_vuln.findings:
            assert fake_gh not in (f.code_snippet or "")
            assert fake_gh not in f.ai_prompt

        hdr_vuln = LiveHeadersCorsCheck(fetcher=test_fetcher).run(
            ScanContext(mode="live", target_url=vuln_url)
        )
        assert hdr_vuln.status == "ran"
        hdr_titles = " | ".join(f.title.lower() for f in hdr_vuln.findings)
        assert "cors" in hdr_titles
        assert "content-security-policy" in hdr_titles
        assert "x-content-type-options" in hdr_titles

        # Fixed demo server must have 0 findings across both live checks
        fixed_url = f"http://127.0.0.1:{fixed_port}/"
        exp_fixed = LiveExposureAndBundlesCheck(fetcher=test_fetcher).run(
            ScanContext(mode="live", target_url=fixed_url)
        )
        hdr_fixed = LiveHeadersCorsCheck(fetcher=test_fetcher).run(
            ScanContext(mode="live", target_url=fixed_url)
        )
        assert exp_fixed.findings == []
        assert hdr_fixed.findings == []
    finally:
        vuln_srv.shutdown()
        vuln_srv.server_close()
        fixed_srv.shutdown()
        fixed_srv.server_close()
