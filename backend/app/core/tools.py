from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def find_tool(name: str) -> str | None:
    """
    Locate an external scanner binary (gitleaks, osv-scanner, semgrep).
    Checks PATH first, then the current Python venv Scripts folder,
    then common Windows winget install locations so newly installed tools
    are found without restarting the shell.
    """
    found = shutil.which(name)
    if found:
        return found

    exe_name = f"{name}.exe" if os.name == "nt" else name

    # Check active Python environment Scripts/bin directory (for semgrep)
    venv_dir = Path(sys.executable).resolve().parent
    candidate = venv_dir / exe_name
    if candidate.is_file():
        return str(candidate)

    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        if local_app_data:
            winget_links = Path(local_app_data) / "Microsoft" / "WinGet" / "Links" / exe_name
            if winget_links.is_file():
                return str(winget_links)
            winget_pkgs = Path(local_app_data) / "Microsoft" / "WinGet" / "Packages"
            if winget_pkgs.is_dir():
                for match in winget_pkgs.glob(f"**/{exe_name}"):
                    if match.is_file():
                        return str(match)

    return None
