"""Decide which containment actions apply to a finding.

Planning is pure and side-effect free. The contain handler decides whether the
plan is executed or only recorded (DRY_RUN).
"""
from __future__ import annotations

from typing import Any

from common.models import SEVERITY_ORDER


def principal_from_arn(arn: str | None) -> tuple[str | None, str | None]:
    """Return ("user"|"role", name) for an IAM ARN, or (None, None) for anything else."""
    if not arn or ":iam::" not in arn:
        return None, None
    resource = arn.split(":", 5)[5]
    kind, _, rest = resource.partition("/")
    if kind not in {"user", "role"} or not rest:
        return None, None
    return kind, rest.rsplit("/", 1)[-1]


def plan(
    finding: dict[str, Any],
    severity_label: str,
    protected: frozenset[str] | set[str],
    min_severity: str,
) -> list[dict[str, Any]]:
    if SEVERITY_ORDER.get(severity_label, 0) < SEVERITY_ORDER.get(min_severity, 3):
        return []

    kind, name = principal_from_arn(finding.get("principal_arn"))
    if kind is None or name is None:
        return []

    if name in protected:
        return [{"action": "SKIP", "principal": name, "reason": "protected principal"}]

    if kind == "user":
        return [
            {"action": "DEACTIVATE_ACCESS_KEYS", "principal_type": "user", "principal": name},
            {"action": "QUARANTINE_USER", "principal_type": "user", "principal": name},
        ]

    return [{"action": "REVOKE_ROLE_SESSIONS", "principal_type": "role", "principal": name}]
