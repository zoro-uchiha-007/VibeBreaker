from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_bulk_dismiss_and_scan_compare_diff_with_session_isolation():
    z1 = _make_zip({
        "src/client.ts": (
            "export const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n"
            "export const b = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n"
        ),
    })
    z2 = _make_zip({
        "src/client.ts": (
            "export const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n"
            "export const c = process.env.VITE_DATABASE_URL;\n"
        ),
    })

    with TestClient(app) as client_a, TestClient(app) as client_b:
        r1 = client_a.post("/api/scans/code", files={"file": ("v1.zip", z1, "application/zip")}).json()
        r2 = client_a.post("/api/scans/code", files={"file": ("v2.zip", z2, "application/zip")}).json()

        # Compare v2 against v1: a=remaining, b=fixed, c=new
        diff_res = client_a.get(f"/api/scans/{r2['id']}/compare?previous_id={r1['id']}")
        assert diff_res.status_code == 200
        diff = diff_res.json()
        assert diff["fixed_count"] == 1
        assert diff["new_count"] == 1
        assert diff["remaining_count"] == 1

        # Cross-session compare must return 404
        assert client_b.get(f"/api/scans/{r2['id']}/compare?previous_id={r1['id']}").status_code == 404

        # Bulk dismiss all active findings in v1
        ids = [f["id"] for f in r1["findings"]]
        assert len(ids) == 2
        bulk_res = client_a.post(
            f"/api/scans/{r1['id']}/findings/dismiss-bulk",
            json={"finding_ids": ids, "reason": "Bulk reviewed test fixture"},
        )
        assert bulk_res.status_code == 200
        updated = bulk_res.json()
        assert updated["dismissed_count"] == 2
        assert updated["adjusted_score"] == 100
        assert all(f["dismissed"] is True for f in updated["findings"])

        # Cross-session bulk dismiss must return 404
        assert client_b.post(
            f"/api/scans/{r1['id']}/findings/dismiss-bulk",
            json={"finding_ids": ids, "reason": "Tamper attempt"},
        ).status_code == 404
