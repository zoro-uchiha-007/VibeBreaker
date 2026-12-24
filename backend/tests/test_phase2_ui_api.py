from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VULN_DIR = REPO_ROOT / "demo-app" / "vulnerable"
FRONTEND_SRC = REPO_ROOT / "frontend" / "src"


def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_dismiss_and_restore_finding_updates_adjusted_score():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in VULN_DIR.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(VULN_DIR).as_posix())

    with TestClient(app) as client:
        res = client.post(
            "/api/scans/code",
            files={"file": ("dismiss-test.zip", buf.getvalue(), "application/zip")},
        )
        assert res.status_code == 200
        report = res.json()
        orig_score = report["score"]
        assert orig_score is not None
        assert report["adjusted_score"] == orig_score
        assert report["dismissed_count"] == 0

        target = report["findings"][0]
        dis_res = client.post(
            f"/api/scans/{report['id']}/findings/{target['id']}/dismiss",
            json={"reason": "Reviewed manually: test fixture"},
        )
        assert dis_res.status_code == 200
        updated = dis_res.json()
        assert updated["score"] == orig_score
        assert updated["dismissed_count"] == 1
        assert updated["adjusted_score"] >= orig_score

        dismissed_item = next(f for f in updated["findings"] if f["id"] == target["id"])
        assert dismissed_item["dismissed"] is True
        assert dismissed_item["dismissal_reason"] == "Reviewed manually: test fixture"

        # Verify scan history exposes coverage and adjusted_score
        hist = client.get("/api/scans").json()
        row = next(s for s in hist if s["id"] == report["id"])
        assert row["coverage"] is not None
        assert row["dismissed_count"] == 1
        assert row["adjusted_score"] == updated["adjusted_score"]

        # Restore finding -> adjusted_score returns to original score
        res_restore = client.post(f"/api/scans/{report['id']}/findings/{target['id']}/restore")
        assert res_restore.status_code == 200
        restored = res_restore.json()
        assert restored["dismissed_count"] == 0
        assert restored["adjusted_score"] == orig_score


def test_html_and_script_tags_in_scanned_snippet_stay_plain_text():
    xss_line = (
        "const x = \"<script>alert('xss')</script><img src=x onerror=alert(1)>\" + "
        "process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;"
    )
    payload = _zip_bytes({"xss_sample.ts": xss_line})

    with TestClient(app) as client:
        res = client.post(
            "/api/scans/code",
            files={"file": ("xss-snippet.zip", payload, "application/zip")},
        )
        assert res.status_code == 200
        report = res.json()
        assert len(report["findings"]) >= 1
        finding = next(f for f in report["findings"] if "NEXT_PUBLIC_STRIPE_SECRET_KEY" in f["title"])
        assert "<script>alert('xss')</script>" in (finding["code_snippet"] or "")

    # Ensure frontend source never renders scanned content with dangerous HTML sinks
    for tsx in FRONTEND_SRC.rglob("*"):
        if tsx.suffix in {".ts", ".tsx", ".js", ".jsx"}:
            text = tsx.read_text(encoding="utf-8")
            assert "dangerouslySetInnerHTML" not in text, f"Forbidden sink in {tsx}"
            assert ".innerHTML" not in text, f"Forbidden sink in {tsx}"
