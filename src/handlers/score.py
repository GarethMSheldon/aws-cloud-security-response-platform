"""Calculate severity and customer impact from the finding and its investigation."""
from __future__ import annotations

from typing import Any

from common import config
from common.severity import score


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    finding = event["finding"]
    criticality = config.ACCOUNT_CRITICALITY.get(
        finding["account_id"], config.DEFAULT_CRITICALITY
    )
    return score(finding, event.get("investigation", {}), criticality)
