from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

from app.config import settings


GITHUB_REPO_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?/?$"
)


class UnsafeArchiveError(ValueError):
    """Raised when an uploaded archive or repo URL fails safety validation."""


def make_scan_temp_dir(prefix: str = "vb_") -> Path:
    root = Path(settings.temp_dir)
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(root)))


def _handle_remove_readonly(func, path, exc_info):
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def cleanup_dir(path: Path | None) -> None:
    if path is None:
        return
    try:
        if path.exists():
            shutil.rmtree(path, onerror=_handle_remove_readonly)
    except OSError:
        pass


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> Path:
    """
    Safely extract a ZIP file with zip-slip, symlink, file-count, and zip-bomb protections.
    Never executes any contents.
    """
    if not zip_path.exists():
        raise UnsafeArchiveError("Uploaded ZIP file not found.")

    if zip_path.stat().st_size > settings.max_zip_bytes:
        raise UnsafeArchiveError(
            f"ZIP exceeds maximum allowed compressed size ({settings.max_zip_bytes // (1024 * 1024)} MB)."
        )

    dest_resolved = dest_dir.resolve()
    total_uncompressed = 0
    file_count = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_extracted_files:
                raise UnsafeArchiveError(
                    f"ZIP contains too many entries (limit: {settings.max_extracted_files})."
                )

            for info in infos:
                # Block symlinks (POSIX mode bits stored in upper 16 bits of external_attr)
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise UnsafeArchiveError(f"ZIP contains disallowed symlink: {info.filename}")

                # Normalize & prevent zip-slip (path traversal) and null bytes
                if "\x00" in info.filename:
                    raise UnsafeArchiveError(f"ZIP contains null byte in filename: {info.filename!r}")
                member_name = info.filename.replace("\\", "/")
                if member_name.startswith("/") or re.match(r"^[A-Za-z]:", member_name):
                    raise UnsafeArchiveError(f"ZIP contains absolute path: {info.filename}")

                target = (dest_resolved / member_name).resolve()
                if dest_resolved != target and dest_resolved not in target.parents:
                    raise UnsafeArchiveError(f"ZIP path traversal blocked: {info.filename}")

                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > settings.max_extracted_files:
                    raise UnsafeArchiveError("ZIP file count limit exceeded.")

                total_uncompressed += info.file_size
                if total_uncompressed > settings.max_extracted_bytes:
                    raise UnsafeArchiveError(
                        f"ZIP exceeds maximum uncompressed size ({settings.max_extracted_bytes // (1024 * 1024)} MB)."
                    )

                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    copied = 0
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > settings.max_extracted_bytes:
                            raise UnsafeArchiveError("ZIP stream exceeded uncompressed size limit.")
                        dst.write(chunk)
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError("Invalid or corrupted ZIP archive.") from exc

    return dest_resolved


def validate_github_url(url: str) -> str:
    """Validate that a GitHub URL points strictly to a public https://github.com/owner/repo."""
    cleaned = url.strip()
    match = GITHUB_REPO_RE.match(cleaned)
    if not match:
        raise UnsafeArchiveError(
            "Only public GitHub repository URLs in the form https://github.com/<owner>/<repo> are supported."
        )
    owner, repo = match.group(1), match.group(2)
    if ".." in owner or ".." in repo:
        raise UnsafeArchiveError("Invalid repository path.")
    return f"https://github.com/{owner}/{repo}.git"


def safe_clone_github_repo(url: str, dest_dir: Path) -> Path:
    """
    Shallow-clone a public GitHub repository with hooks disabled and no submodules.
    Never executes any code from the repository.
    """
    canonical_url = validate_github_url(url)
    target = dest_dir / "repo"

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"

    null_hooks = "NUL" if os.name == "nt" else "/dev/null"

    cmd = [
        "git",
        "-c", f"core.hooksPath={null_hooks}",
        "-c", "core.symlinks=false",
        "-c", "protocol.file.allow=never",
        "clone",
        "--depth", "1",
        "--single-branch",
        "--no-recurse-submodules",
        canonical_url,
        str(target),
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=settings.scan_timeout_seconds,
            check=False,
        )
    except FileNotFoundError as exc:
        raise UnsafeArchiveError("git is not installed on the server.") from exc
    except subprocess.TimeoutExpired as exc:
        raise UnsafeArchiveError("Cloning repository timed out.") from exc

    if proc.returncode != 0:
        raise UnsafeArchiveError(
            "Failed to clone public repository. Confirm the URL exists and is publicly accessible."
        )
    return target
