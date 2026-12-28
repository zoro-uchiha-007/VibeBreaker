from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checks.auth_idor import AuthIdorCheck
from app.checks.dependencies import _find_typosquat
from app.checks.injection_xss import InjectionXssCheck
from app.checks.rate_limiting import RateLimitingCheck
from app.core.registry import ScanContext


def test_grequests_not_flagged_as_typosquat():
    assert _find_typosquat("grequests", "pypi") is None
    # True typosquat still caught
    assert _find_typosquat("reqeusts", "pypi") == "requests"


def test_express_handler_sequelize_and_flask_rules():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        (root / "vuln.js").write_text(
            "\n".join([
                "app.post('/api/admin/users', userController.create);",
                "app.post('/api/login', authController.login);",
                "sequelize.query('SELECT * FROM Users WHERE name = ' + req.body.name);",
            ]),
            encoding="utf-8",
        )
        (root / "safe.js").write_text(
            "\n".join([
                "app.post('/api/admin/users', requireAuth, userController.create);",
                "app.post('/api/login', loginLimiter, authController.login);",
                "sequelize.query('SELECT * FROM Users WHERE name = :n', { replacements: { n: req.body.name } });",
            ]),
            encoding="utf-8",
        )
        (root / "vuln_flask.py").write_text(
            "\n".join([
                "@app.route('/api/admin/users', methods=['GET'])",
                "def list_users():",
                "    cur.execute('SELECT * FROM users WHERE name = %s' % name)",
                "    return 'ok'",
                "",
                "@app.route('/api/login', methods=['POST'])",
                "def login():",
                "    return 'ok'",
            ]),
            encoding="utf-8",
        )
        (root / "safe_flask.py").write_text(
            "\n".join([
                "@app.route('/api/admin/users', methods=['GET'])",
                "@login_required",
                "def list_users():",
                "    cur.execute('SELECT * FROM users WHERE name = %s', (name,))",
                "    return 'ok'",
                "",
                "@app.route('/api/login', methods=['POST'])",
                "@limiter.limit('5 per minute')",
                "def login():",
                "    return 'ok'",
            ]),
            encoding="utf-8",
        )

        ctx = ScanContext(mode="zip", target_path=root)
        auth_res = AuthIdorCheck().run(ctx)
        rl_res = RateLimitingCheck().run(ctx)
        inj_res = InjectionXssCheck().run(ctx)

        assert any("vuln.js" in f.location for f in auth_res.findings)
        assert not any("safe.js" in f.location for f in auth_res.findings)
        assert any("vuln_flask.py" in f.location for f in auth_res.findings)
        assert not any("safe_flask.py" in f.location for f in auth_res.findings)

        assert any("vuln.js" in f.location for f in rl_res.findings)
        assert not any("safe.js" in f.location for f in rl_res.findings)
        assert any("vuln_flask.py" in f.location for f in rl_res.findings)
        assert not any("safe_flask.py" in f.location for f in rl_res.findings)

        assert any("vuln.js" in f.location for f in inj_res.findings)
        assert not any("safe.js" in f.location for f in inj_res.findings)
        assert any("vuln_flask.py" in f.location for f in inj_res.findings)
        assert not any("safe_flask.py" in f.location for f in inj_res.findings)
