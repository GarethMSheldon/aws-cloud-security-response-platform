"""Severity and customer-impact scoring.

The score starts from the source severity (0-10), adds weighted bonuses for
investigation signals, multiplies by the account criticality, and caps at 10.
See docs/SEVERITY_MODEL.md for the full rationale.
"""
from __future__ import annotations

from typing import Any

CRITICALITY_MULTIPLIER: dict[str, float] = {
    "low": 0.8,
    "medium": 1.0,
    "high": 1.2,
    "critical": 1.4,
}


def band(score: float) -> str:
    if score >= 8:
        return "CRITICAL"
    if score >= 6:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "INFORMATIONAL"


def _signal_rules(inv: dict[str, Any]) -> list[tuple[str, bool, float]]:
    return [
        ("privilege_escalation", inv.get("privilege_escalation_count", 0) > 0, 2.0),
        ("new_source_ip", bool(inv.get("new_source_ips")), 1.5),
        ("console_login_without_mfa", inv.get("console_logins_without_mfa", 0) > 0, 1.0),
        ("access_denied_spike", inv.get("access_denied_count", 0) >= 5, 1.0),
        ("multiple_source_ips", inv.get("distinct_source_ip_count", 0) >= 3, 0.5),
        ("resource_blast_radius", len(inv.get("affected_resources", [])) >= 5, 1.0),
    ]


def impact(criticality: str, inv: dict[str, Any]) -> dict[str, Any]:
    accounts = inv.get("affected_accounts", [])
    resources = inv.get("affected_resources", [])
    if criticality in {"high", "critical"} or len(resources) >= 10:
        level = "HIGH"
    elif len(resources) >= 3 or len(accounts) > 1:
        level = "MEDIUM"
    else:
        level = "LOW"
    return {
        "level": level,
        "affected_account_count": len(accounts),
        "affected_resource_count": len(resources),
    }


def score(finding: dict[str, Any], inv: dict[str, Any], criticality: str) -> dict[str, Any]:
    base = float(finding.get("severity_raw", 0.0))
    adjustments = []
    bonus = 0.0
    for name, hit, weight in _signal_rules(inv):
        if hit:
            bonus += weight
            adjustments.append({"signal": name, "weight": weight})

    multiplier = CRITICALITY_MULTIPLIER.get(criticality.lower(), 1.0)
    raw = min(10.0, (base + bonus) * multiplier)
    return {
        "score": round(raw, 2),
        "label": band(raw),
        "base": base,
        "bonus": round(bonus, 2),
        "criticality": criticality,
        "multiplier": multiplier,
        "adjustments": adjustments,
        "customer_impact": impact(criticality, inv),
    }
