"""Write the incident report to S3, update the findings table, and notify subscribers."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import boto3

from common import config
from common.report import build_report

s3 = boto3.client("s3")
sns = boto3.client("sns")
table = boto3.resource("dynamodb").Table(config.TABLE_NAME)
log = config.get_logger(__name__)


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    finding = event["finding"]
    markdown, document = build_report(event)

    prefix = f"reports/{finding['finding_id']}"
    md_key = f"{prefix}/incident-report.md"
    s3.put_object(
        Bucket=config.EVIDENCE_BUCKET, Key=md_key,
        Body=markdown.encode(), ContentType="text/markdown",
    )
    s3.put_object(
        Bucket=config.EVIDENCE_BUCKET, Key=f"{prefix}/incident-report.json",
        Body=json.dumps(document, default=str).encode(), ContentType="application/json",
    )

    actions = document["containment"].get("actions", [])
    executed = [a for a in actions if a.get("status") == "EXECUTED"]
    status = "CONTAINED" if executed else "TRIAGED"
    sev = event.get("severity", {})

    table.update_item(
        Key={"finding_id": finding["finding_id"]},
        UpdateExpression=(
            "SET #st = :st, severity_label = :lbl, severity_score = :sc, "
            "report_key = :rk, updated_at = :ts"
        ),
        ExpressionAttributeNames={"#st": "status"},
        ExpressionAttributeValues={
            ":st": status,
            ":lbl": sev.get("label", "UNKNOWN"),
            ":sc": Decimal(str(sev.get("score", 0))),
            ":rk": md_key,
            ":ts": datetime.now(UTC).isoformat(),
        },
    )

    subject = f"[{sev.get('label', 'UNKNOWN')}] {finding['finding_type']}"[:100]
    sns.publish(
        TopicArn=config.SNS_TOPIC_ARN,
        Subject=subject,
        Message=(
            f"Status: {status}\n"
            f"Finding: {finding['finding_id']}\n"
            f"Report: s3://{config.EVIDENCE_BUCKET}/{md_key}"
        ),
    )
    log.info("report written status=%s", status)
    return {"status": status, "report_key": md_key}
