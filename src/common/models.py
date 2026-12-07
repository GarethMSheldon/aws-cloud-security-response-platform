"""Shared data models."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass
class Finding:
    """A normalised security finding, independent of its source service."""

    finding_id: str
    source: str  # guardduty | securityhub | cloudtrail
    finding_type: str
    title: str
    account_id: str
    region: str
    severity_raw: float  # always 0-10
    principal_arn: str | None = None
    principal_name: str | None = None
    resource_arns: list[str] = field(default_factory=list)
    first_seen: str = ""
    raw_ref: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
