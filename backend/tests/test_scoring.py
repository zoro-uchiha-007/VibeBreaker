from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.scoring import CATEGORY_CAPS, CRITICAL_SCORE_CAP, ScoreItem, calculate_score


def test_empty_findings_returns_100_with_disclaimer():
    score, breakdown = calculate_score([])
    assert score == 100
    assert breakdown["total_applied_deduction"] == 0
    assert breakdown["critical_cap_applied"] is False
    assert "100% secure" in breakdown["disclaimer"].lower()


def test_severity_and_confidence_matrix():
    score, breakdown = calculate_score([
        ScoreItem(check_id="rate_limiting", severity="medium", confidence="medium"),  # 5 pts
        ScoreItem(check_id="rate_limiting", severity="low", confidence="low"),        # 1 pt
    ])
    assert score == 94
    assert breakdown["total_applied_deduction"] == 6


def test_per_category_cap_is_enforced():
    # 10 high/high findings in rate_limiting = 150 raw, must be capped at 15
    items = [ScoreItem(check_id="rate_limiting", severity="high", confidence="high") for _ in range(10)]
    score, breakdown = calculate_score(items)
    cap = CATEGORY_CAPS["rate_limiting"]
    assert cap == 15
    assert score == 100 - cap
    cat = breakdown["categories"][0]
    assert cat["raw_deduction"] == 150
    assert cat["applied_deduction"] == cap
    assert cat["was_capped"] is True


def test_secrets_category_cap():
    # 4 critical/high secrets = 100 raw, capped at 45 (and overall ceiling 59)
    items = [ScoreItem(check_id="secrets", severity="critical", confidence="high") for _ in range(4)]
    score, breakdown = calculate_score(items)
    assert breakdown["categories"][0]["applied_deduction"] == 45
    assert score == 55  # 100 - 45 = 55 <= 59


def test_critical_finding_caps_overall_score_at_59():
    # Single critical/low finding deducts 12 pts (100 - 12 = 88), but ceiling must cap at 59
    score, breakdown = calculate_score([
        ScoreItem(check_id="secrets", severity="critical", confidence="low"),
    ])
    assert breakdown["pre_ceiling_score"] == 88
    assert breakdown["critical_cap_applied"] is True
    assert score == CRITICAL_SCORE_CAP


def test_multiple_categories_clamp_at_zero():
    items = (
        [ScoreItem(check_id="secrets", severity="critical", confidence="high") for _ in range(5)]      # 45
        + [ScoreItem(check_id="injection_xss", severity="critical", confidence="high") for _ in range(5)] # 35
        + [ScoreItem(check_id="dependencies", severity="high", confidence="high") for _ in range(5)]     # 30
    )
    score, breakdown = calculate_score(items)
    assert breakdown["total_applied_deduction"] == 110
    assert score == 0
