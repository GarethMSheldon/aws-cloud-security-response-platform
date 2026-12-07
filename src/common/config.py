"""Runtime configuration, read from Lambda environment variables.

Every value has a safe default. In particular DRY_RUN defaults to true so that
no containment action can execute unless an operator explicitly turns it off.
"""
from __future__ import annotations

import json
import logging
import os


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes"}


TABLE_NAME: str = os.environ.get("FINDINGS_TABLE", "")
EVIDENCE_BUCKET: str = os.environ.get("EVIDENCE_BUCKET", "")
STATE_MACHINE_ARN: str = os.environ.get("STATE_MACHINE_ARN", "")
SNS_TOPIC_ARN: str = os.environ.get("SNS_TOPIC_ARN", "")
DRY_RUN: bool = _bool("DRY_RUN", True)
LOOKBACK_HOURS: int = int(os.environ.get("LOOKBACK_HOURS", "24"))
AUTO_CONTAIN_MIN_SEVERITY: str = os.environ.get("AUTO_CONTAIN_MIN_SEVERITY", "HIGH")
PROTECTED_PRINCIPALS: frozenset[str] = frozenset(
    json.loads(os.environ.get("PROTECTED_PRINCIPALS", "[]"))
)
ACCOUNT_CRITICALITY: dict[str, str] = json.loads(os.environ.get("ACCOUNT_CRITICALITY", "{}"))
DEFAULT_CRITICALITY: str = os.environ.get("DEFAULT_CRITICALITY", "medium")


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
    return logger
