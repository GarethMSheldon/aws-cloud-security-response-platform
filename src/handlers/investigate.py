"""Gather CloudTrail activity for the affected principal and compare it with its baseline."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3

from common import config
from common.investigation import summarize

cloudtrail = boto3.client("cloudtrail")
s3 = boto3.client("s3")
log = config.get_logger(__name__)

MAX_EVENTS = 500


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    finding = event["finding"]
    name = finding.get("principal_name")
    events = _lookup_events(name) if name else []
    baseline = _load_baseline(name) if name else {}
    result = summarize(events, finding, baseline)
    log.info("investigated principal=%s events=%d", name, len(events))
    return result


def _lookup_events(username: str) -> list[dict[str, Any]]:
    end = datetime.now(UTC)
    start = end - timedelta(hours=config.LOOKBACK_HOURS)
    paginator = cloudtrail.get_paginator("lookup_events")
    events: list[dict[str, Any]] = []
    pages = paginator.paginate(
        LookupAttributes=[{"AttributeKey": "Username", "AttributeValue": username}],
        StartTime=start,
        EndTime=end,
        PaginationConfig={"MaxItems": MAX_EVENTS, "PageSize": 50},
    )
    for page in pages:
        for item in page.get("Events", []):
            events.append(json.loads(item["CloudTrailEvent"]))
    return events


def _load_baseline(username: str) -> dict[str, Any]:
    try:
        obj = s3.get_object(Bucket=config.EVIDENCE_BUCKET, Key=f"baselines/{username}.json")
    except s3.exceptions.NoSuchKey:
        return {}
    return json.loads(obj["Body"].read())
