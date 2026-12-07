"""Entry point for EventBridge. Normalises events, stores evidence, and starts the workflow.

Idempotency: the findings table uses a conditional write, and the Step Functions
execution name is derived from the finding ID, so replayed events never run twice.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import boto3

from common import config
from common.normalize import normalize

s3 = boto3.client("s3")
sfn = boto3.client("stepfunctions")
dynamodb = boto3.resource("dynamodb")
log = config.get_logger(__name__)


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    findings = normalize(event)
    table = dynamodb.Table(config.TABLE_NAME)
    started: list[str] = []
    duplicates: list[str] = []

    for finding in findings:
        now = datetime.now(UTC)
        raw_key = f"raw/{now:%Y/%m/%d}/{finding.finding_id}.json"
        s3.put_object(
            Bucket=config.EVIDENCE_BUCKET,
            Key=raw_key,
            Body=json.dumps(event, default=str).encode(),
            ContentType="application/json",
        )
        finding.raw_ref = f"s3://{config.EVIDENCE_BUCKET}/{raw_key}"

        item = json.loads(
            json.dumps({"status": "NEW", "received_at": now.isoformat(), **finding.to_dict()}),
            parse_float=Decimal,
        )
        try:
            table.put_item(Item=item, ConditionExpression="attribute_not_exists(finding_id)")
        except table.meta.client.exceptions.ConditionalCheckFailedException:
            duplicates.append(finding.finding_id)
            continue

        execution_name = hashlib.sha256(finding.finding_id.encode()).hexdigest()[:80]
        try:
            sfn.start_execution(
                stateMachineArn=config.STATE_MACHINE_ARN,
                name=execution_name,
                input=json.dumps({"finding": finding.to_dict()}),
            )
            started.append(finding.finding_id)
        except sfn.exceptions.ExecutionAlreadyExists:
            duplicates.append(finding.finding_id)

    log.info("ingested=%d duplicates=%d", len(started), len(duplicates))
    return {"started": started, "duplicates": duplicates}
