from __future__ import annotations

import io
import stat
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.core.safe_archive import UnsafeArchiveError, cleanup_dir, make_scan_temp_dir, safe_extract_zip
from app.core.ssrf import SSRFBlockedError, validate_and_resolve_host
from app.core.startup_checks import StartupConfigError, validate_startup_config


def _base_cfg(**overrides):
    defaults = dict(
        public_mode=True,
        worker_mode="queue",
        sandbox_enabled=True,
        sandbox_required=True,
        require_invite=True,
        invite_code="VeryStrongInviteCode-2026-Random",
        cookie_secure=True,
        cors_origins=["https://vibebreaker.example.com"],
        database_url="postgresql://vibebreaker:Str0ng-R4ndom-DB-Pass-9876@db:5432/vibebreaker",
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def test_startup_guard_accepts_safe_public_config():
    validate_startup_config(_base_cfg())


@pytest.mark.parametrize(
    "override,expected_msg",
    [
        ({"database_url": "postgresql://vibebreaker:change-me-local-only@db:5432/vibebreaker"}, "default PostgreSQL password"),
        ({"database_url": "postgresql://vibebreaker:password@db:5432/vibebreaker"}, "default PostgreSQL password"),
        ({"require_invite": True, "invite_code": ""}, "non-empty VIBEBREAKER_INVITE_CODE"),
        ({"sandbox_enabled": False}, "VIBEBREAKER_SANDBOX_ENABLED=true"),
        ({"sandbox_required": False}, "VIBEBREAKER_SANDBOX_REQUIRED=true"),
        ({"cookie_secure": False}, "VIBEBREAKER_COOKIE_SECURE=true"),
        ({"cors_origins": ["*"]}, "insecure or wildcard CORS"),
        ({"cors_origins": ["http://localhost:3000"]}, "insecure or wildcard CORS"),
        ({"worker_mode": "queue", "public_mode": False, "sandbox_enabled": False, "sandbox_required": False}, "worker_mode=queue requires"),
    ],
)
def test_startup_guard_refuses_unsafe_configs(override, expected_msg):
    with pytest.raises(StartupConfigError) as exc:
        validate_startup_config(_base_cfg(**override))
    assert expected_msg in str(exc.value)


def test_hostile_zip_symlink_null_byte_path_traversal_and_huge_stream(tmp_path: Path, monkeypatch):
    dest = tmp_path / "out"
    dest.mkdir()

    # 1. Symlink inside ZIP
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("link_to_etc")
        zi.create_system = 3  # UNIX
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(UnsafeArchiveError, match="symlink"):
        safe_extract_zip(sym_zip, dest)

    # 2. Null byte in filename (Python zipfile truncates at NUL on read/write; verify evil suffix is never created)
    null_zip = tmp_path / "null.zip"
    with zipfile.ZipFile(null_zip, "w") as zf:
        zf.writestr("safe_placeholder.txt", "bad")
    raw_bytes = null_zip.read_bytes().replace(b"safe_placeholder.txt", b"safe.txt\x00evil.exe   ")
    null_zip.write_bytes(raw_bytes)
    try:
        safe_extract_zip(null_zip, dest)
    except UnsafeArchiveError:
        pass
    assert not any("evil" in p.name for p in dest.rglob("*"))

    # 3. Windows absolute path traversal
    win_zip = tmp_path / "winabs.zip"
    with zipfile.ZipFile(win_zip, "w") as zf:
        zf.writestr("C:\\Windows\\System32\\cmd.exe", "bad")
    with pytest.raises(UnsafeArchiveError, match="absolute path"):
        safe_extract_zip(win_zip, dest)

    # 4. POSIX path traversal
    trav_zip = tmp_path / "trav.zip"
    with zipfile.ZipFile(trav_zip, "w") as zf:
        zf.writestr("../../outside.txt", "escape")
    with pytest.raises(UnsafeArchiveError, match="traversal"):
        safe_extract_zip(trav_zip, dest)

    # 5. Zip bomb / oversized uncompressed file
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", "0" * (2 * 1024 * 1024))
    monkeypatch.setattr(settings, "max_extracted_bytes", 100_000)
    with pytest.raises(UnsafeArchiveError, match="uncompressed size"):
        safe_extract_zip(bomb_zip, dest)


def test_ssrf_blocks_rebinding_nat64_private_and_metadata():
    for url in (
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[64:ff9b::7f00:1]/",
        "http://[64:ff9b::a9fe:a9fe]/",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_and_resolve_host(url)


def test_upload_cleanup_on_success_failure_and_crash():
    d = make_scan_temp_dir("vb_cleanup_")
    (d / "secret.env").write_text("DUMMY=1", encoding="utf-8")
    assert d.exists()

    # Simulate crash inside finally block
    try:
        raise RuntimeError("simulated worker crash")
    except RuntimeError:
        pass
    finally:
        cleanup_dir(d)
    assert not d.exists()
