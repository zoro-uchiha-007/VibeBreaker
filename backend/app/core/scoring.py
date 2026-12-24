from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable


# Base deduction per finding weighted by (severity, confidence)
DEDUCTION_MATRIX: dict[str, dict[str, int]] = {
    "critical": {"high": 25, "medium": 18, "low": 12},
    "high": {"high": 15, "medium": 10, "low": 6},
    "medium": {"high": 7, "medium": 5, "low": 3},
    "low": {"high": 3, "medium": 2, "low": 1},
    "info": {"high": 0, "medium": 0, "low": 0},
}

# Exact maximum deduction allowed per check category
CATEGORY_CAPS: dict[str, int] = {
    "secrets": 45,
    "dependencies": 30,
    "database_rules": 35,
    "auth_idor": 30,
    "client_trust": 25,
    "webhooks": 25,
    "injection_xss": 35,
    "rate_limiting": 15,
    "live_exposure": 35,
    "live_headers_cors": 15,
}

DEFAULT_CATEGORY_CAP = 25
CRITICAL_SCORE_CAP = 59


@dataclass(frozen=True)
class ScoreItem:
    check_id: str
    severity: str
    confidence: str


def calculate_score(
    findings: Iterable[ScoreItem],
    *,
    coverage: dict | None = None,
) -> tuple[int, dict]:
    """
    Calculate a transparent 0-100 security score with per-category caps
    and a critical-finding overall ceiling.

    Returns (score, breakdown_dict).
    """
    raw_by_category: dict[str, int] = defaultdict(int)
    counts_by_category: dict[str, int] = defaultdict(int)
    severity_counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    has_critical = False

    for f in findings:
        sev = f.severity.lower()
        conf = f.confidence.lower()
        if sev not in DEDUCTION_MATRIX:
            sev = "info"
        if conf not in ("high", "medium", "low"):
            conf = "low"
        if sev == "critical":
            has_critical = True
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        pts = DEDUCTION_MATRIX[sev][conf]
        raw_by_category[f.check_id] += pts
        counts_by_category[f.check_id] += 1

    categories_detail = []
    total_capped_deduction = 0
    for cat in sorted(raw_by_category.keys()):
        raw = raw_by_category[cat]
        cap = CATEGORY_CAPS.get(cat, DEFAULT_CATEGORY_CAP)
        applied = min(raw, cap)
        total_capped_deduction += applied
        categories_detail.append({
            "category": cat,
            "finding_count": counts_by_category[cat],
            "raw_deduction": raw,
            "cap": cap,
            "applied_deduction": applied,
            "was_capped": raw > cap,
        })

    base_score = 100
    pre_ceiling_score = max(0, base_score - total_capped_deduction)
    critical_cap_applied = has_critical and pre_ceiling_score > CRITICAL_SCORE_CAP
    final_score = min(pre_ceiling_score, CRITICAL_SCORE_CAP) if has_critical else pre_ceiling_score
    final_score = max(0, min(100, final_score))

    cov = coverage or {"ran": [], "partial": [], "not_checked": [], "not_run": [], "error": []}
    has_incomplete = bool(
        cov.get("partial") or cov.get("not_checked") or cov.get("not_run") or cov.get("error")
    )
    if has_incomplete:
        score_label = "Incomplete coverage — review partial and not-run checks next to the score"
    elif final_score == 100:
        score_label = "No issues detected by the checks that ran"
    elif has_critical:
        score_label = "Critical findings present (score capped at 59)"
    else:
        score_label = "Issues detected by automated checks"

    breakdown = {
        "base_score": base_score,
        "deduction_matrix": DEDUCTION_MATRIX,
        "category_caps": CATEGORY_CAPS,
        "categories": categories_detail,
        "total_applied_deduction": total_capped_deduction,
        "pre_ceiling_score": pre_ceiling_score,
        "has_critical_finding": has_critical,
        "critical_score_cap": CRITICAL_SCORE_CAP,
        "critical_cap_applied": critical_cap_applied,
        "final_score": final_score,
        "score_label": score_label,
        "coverage": cov,
        "severity_counts": severity_counts,
        "disclaimer": (
            "No app should ever be considered 100% secure based on automated checks alone. "
            "Review which checks ran, were partial, or were not checked."
        ),
    }
    return final_score, breakdown
