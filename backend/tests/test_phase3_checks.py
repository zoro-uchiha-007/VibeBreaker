from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks.auth_idor import AuthIdorCheck
from app.checks.client_trust import ClientTrustCheck
from app.checks.database_rules import DatabaseRulesCheck
from app.checks.injection_xss import InjectionXssCheck
from app.checks.rate_limiting import RateLimitingCheck
from app.checks.webhooks import WebhooksCheck
from app.core import semgrep_runner
from app.core.registry import ScanContext
from app.core.tools import find_tool


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VULN_DIR = REPO_ROOT / "demo-app" / "vulnerable"
FIXED_DIR = REPO_ROOT / "demo-app" / "fixed"


def test_semgrep_is_installed_locally():
    assert find_tool("semgrep") is not None, "Semgrep must be installed locally"


def test_database_rules_catches_vulnerable_and_passes_fixed():
    check = DatabaseRulesCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    titles = " | ".join(f.title.lower() for f in vuln_res.findings)
    assert "missing row level security" in titles  # orders table
    assert "permissive row level security" in titles  # profiles USING (true)
    assert "firebase" in titles  # firestore.rules allow read, write: if true

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_database_rules_reports_not_checked_when_no_sql_or_rules(tmp_path: Path):
    (tmp_path / "index.ts").write_text("export const hello = 'world';\n", encoding="utf-8")
    res = DatabaseRulesCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert res.status == "not_checked"
    assert res.findings == []


def test_auth_idor_catches_vulnerable_with_medium_or_low_confidence_and_passes_fixed():
    check = AuthIdorCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 1
    for f in vuln_res.findings:
        assert f.confidence in ("medium", "low")

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_client_trust_catches_vulnerable_with_medium_or_low_confidence_and_passes_fixed():
    check = ClientTrustCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 1
    for f in vuln_res.findings:
        assert f.confidence in ("medium", "low")

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_webhooks_catches_vulnerable_and_passes_fixed():
    check = WebhooksCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 1
    assert any("webhook" in f.title.lower() for f in vuln_res.findings)

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_injection_xss_catches_vulnerable_and_passes_fixed():
    check = InjectionXssCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    titles = " | ".join(f.title.lower() for f in vuln_res.findings)
    assert "sql injection" in titles
    assert "dangerouslysetinnerhtml" in titles
    assert "eval" in titles

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_rate_limiting_catches_vulnerable_with_medium_or_low_confidence_and_passes_fixed():
    check = RateLimitingCheck()
    vuln_res = check.run(ScanContext(mode="zip", target_path=VULN_DIR))
    assert vuln_res.status == "ran"
    assert len(vuln_res.findings) >= 2  # /api/login and /api/chat
    for f in vuln_res.findings:
        assert f.confidence in ("medium", "low")

    fixed_res = check.run(ScanContext(mode="zip", target_path=FIXED_DIR))
    assert fixed_res.status == "ran"
    assert fixed_res.findings == []


def test_missing_semgrep_marks_checks_not_run(tmp_path: Path, monkeypatch):
    (tmp_path / "app.ts").write_text("eval('1+1');\n", encoding="utf-8")
    (tmp_path / "schema.sql").write_text("CREATE TABLE foo (id int);\n", encoding="utf-8")
    monkeypatch.setattr(semgrep_runner, "find_tool", lambda name: None)

    assert InjectionXssCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "not_run"
    assert AuthIdorCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "not_run"
    assert WebhooksCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "not_run"
    # database_rules still runs SQL missing-RLS gap check, so it is partial (not ran)
    assert DatabaseRulesCheck().run(ScanContext(mode="zip", target_path=tmp_path)).status == "partial"


def test_unsupported_language_only_marks_not_checked(tmp_path: Path):
    (tmp_path / "app.rb").write_text("puts 'hello'\n", encoding="utf-8")
    (tmp_path / "lib.rs").write_text("fn main() {}\n", encoding="utf-8")

    for check in (AuthIdorCheck(), ClientTrustCheck(), WebhooksCheck(), InjectionXssCheck(), RateLimitingCheck()):
        res = check.run(ScanContext(mode="zip", target_path=tmp_path))
        assert res.status == "not_checked", f"{check.id} should be not_checked on Ruby/Rust-only project"
        assert res.files_analysed == 0
        assert "unsupported" in res.note.lower()


def test_mixed_supported_and_unsupported_language_marks_partial(tmp_path: Path):
    (tmp_path / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (tmp_path / "app.rb").write_text("puts 'hello'\n", encoding="utf-8")

    res = InjectionXssCheck().run(ScanContext(mode="zip", target_path=tmp_path))
    assert res.status == "partial"
    assert res.files_analysed == 1
    assert ".rb" in res.note


def test_client_trust_aliased_body_vulnerable_and_safe(tmp_path: Path):
    vuln = tmp_path / "vuln"
    safe = tmp_path / "safe"
    vuln.mkdir()
    safe.mkdir()

    (vuln / "billing.js").write_text(
        "router.post('/subscribe', async (req, res) => {\n"
        "  const payload = req.body;\n"
        "  await chargeCard(payload.total);\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    (safe / "billing.js").write_text(
        "router.post('/subscribe', async (req, res) => {\n"
        "  const payload = req.body;\n"
        "  const plan = await db.plan.findUnique({ where: { id: payload.planId } });\n"
        "  await chargeCard(plan.totalCents);\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )

    vuln_res = ClientTrustCheck().run(ScanContext(mode="zip", target_path=vuln))
    assert len(vuln_res.findings) >= 1
    assert all(f.confidence in ("medium", "low") for f in vuln_res.findings)

    safe_res = ClientTrustCheck().run(ScanContext(mode="zip", target_path=safe))
    assert safe_res.findings == []


def test_webhooks_alt_handler_names_vulnerable_and_safe(tmp_path: Path):
    vuln = tmp_path / "vuln"
    safe = tmp_path / "safe"
    vuln.mkdir()
    safe.mkdir()

    (vuln / "hook.js").write_text(
        "router.post('/hooks/lemon-squeezy-webhook', async (request, response) => {\n"
        "  await activatePlan(request.body.userId);\n"
        "  response.send('ok');\n"
        "});\n",
        encoding="utf-8",
    )
    (safe / "hook.js").write_text(
        "router.post('/hooks/lemon-squeezy-webhook', async (request, response) => {\n"
        "  const ok = crypto.timingSafeEqual(expectedSig, actualSig);\n"
        "  if (!ok) return response.status(401).end();\n"
        "  response.send('ok');\n"
        "});\n",
        encoding="utf-8",
    )

    vuln_res = WebhooksCheck().run(ScanContext(mode="zip", target_path=vuln))
    assert len(vuln_res.findings) == 1

    safe_res = WebhooksCheck().run(ScanContext(mode="zip", target_path=safe))
    assert safe_res.findings == []


def test_injection_xss_python_format_sql_vulnerable_and_safe(tmp_path: Path):
    vuln = tmp_path / "vuln"
    safe = tmp_path / "safe"
    vuln.mkdir()
    safe.mkdir()

    (vuln / "repo.py").write_text(
        "def remove_record(cur, record_id):\n"
        "    cur.execute(\"DELETE FROM records WHERE id = '{}'\".format(record_id))\n",
        encoding="utf-8",
    )
    (safe / "repo.py").write_text(
        "def remove_record(cur, record_id):\n"
        "    cur.execute(\"DELETE FROM records WHERE id = ?\", (record_id,))\n",
        encoding="utf-8",
    )

    vuln_res = InjectionXssCheck().run(ScanContext(mode="zip", target_path=vuln))
    assert len(vuln_res.findings) >= 1
    assert any("sql injection" in f.title.lower() for f in vuln_res.findings)

    safe_res = InjectionXssCheck().run(ScanContext(mode="zip", target_path=safe))
    assert safe_res.findings == []


def test_java_kotlin_go_injection_rules_vulnerable_and_safe(tmp_path: Path):
    vuln = tmp_path / "vuln"
    safe = tmp_path / "safe"
    vuln.mkdir()
    safe.mkdir()

    (vuln / "Db.java").write_text(
        "class Db { void q(String id) { db.rawQuery(\"SELECT * FROM users WHERE id = \" + id, null); web.getSettings().setJavaScriptEnabled(true); } }\n",
        encoding="utf-8",
    )
    (vuln / "repo.go").write_text(
        "package main\nfunc get(db DB, id string) { db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id)) }\n",
        encoding="utf-8",
    )

    (safe / "Db.java").write_text(
        "class Db { void q(String id) { db.rawQuery(\"SELECT * FROM users WHERE id = ?\", new String[]{id}); web.getSettings().setJavaScriptEnabled(false); } }\n",
        encoding="utf-8",
    )
    (safe / "repo.go").write_text(
        "package main\nfunc get(db DB, id string) { db.Query(\"SELECT * FROM users WHERE id = $1\", id) }\n",
        encoding="utf-8",
    )

    vuln_res = InjectionXssCheck().run(ScanContext(mode="zip", target_path=vuln))
    assert vuln_res.status == "ran"
    titles = " | ".join(f.title.lower() for f in vuln_res.findings)
    assert "java/kotlin" in titles
    assert "webview" in titles
    assert "go" in titles

    safe_res = InjectionXssCheck().run(ScanContext(mode="zip", target_path=safe))
    assert safe_res.findings == []


