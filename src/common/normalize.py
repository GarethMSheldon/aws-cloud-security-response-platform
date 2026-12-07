"""Convert GuardDuty, Security Hub and CloudTrail (via EventBridge) events into Finding objects.

This module is pure Python with no AWS calls so it can be unit tested directly.
"""
from __future__ import annotations

import hashlib
from typing import Any

from common.models import Finding

# CloudTrail IAM API calls that matter for credential and privilege abuse.
RISKY_IAM_EVENTS: frozenset[str] = frozenset(
    {
        "CreateAccessKey",
        "UpdateAccessKey",
        "CreateUser",
        "CreateLoginProfile",
        "UpdateLoginProfile",
        "AttachUserPolicy",
        "PutUserPolicy",
        "AddUserToGroup",
        "AttachRolePolicy",
        "PutRolePolicy",
        "UpdateAssumeRolePolicy",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "DeactivateMFADevice",
        "DeleteVirtualMFADevice",
    }
)

# Base severity (0-10) assigned to a CloudTrail IAM event before enrichment.
CLOUDTRAIL_BASE_SEVERITY: dict[str, float] = {
    "CreateUser": 4.0,
    "AddUserToGroup": 4.5,
    "AttachUserPolicy": 5.5,
    "AttachRolePolicy": 5.0,
    "UpdateAccessKey": 5.0,
    "CreateAccessKey": 6.0,
    "PutUserPolicy": 6.0,
    "PutRolePolicy": 6.0,
    "CreateLoginProfile": 6.5,
    "UpdateLoginProfile": 6.5,
    "CreatePolicyVersion": 6.5,
    "SetDefaultPolicyVersion": 6.5,
    "UpdateAssumeRolePolicy": 7.0,
    "DeactivateMFADevice": 7.0,
    "DeleteVirtualMFADevice": 7.0,
}
DEFAULT_CLOUDTRAIL_BASE_SEVERITY = 4.0


def _stable_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def normalize(event: dict[str, Any]) -> list[Finding]:
    """Return zero or more normalised findings for one EventBridge event."""
    source = event.get("source", "")
    detail = event.get("detail", {})

    if source == "aws.guardduty":
        return [_from_guardduty(detail)]

    if source == "aws.securityhub":
        return [_from_securityhub(f) for f in detail.get("findings", [])]

    if source == "aws.iam" and event.get("detail-type") == "AWS API Call via CloudTrail":
        if detail.get("eventName") in RISKY_IAM_EVENTS:
            return [_from_cloudtrail(detail)]
        return []

    raise ValueError(f"unsupported event source: {source!r}")


def _from_guardduty(d: dict[str, Any]) -> Finding:
    resource = d.get("resource", {})
    key_details = resource.get("accessKeyDetails") or {}
    user_name = key_details.get("userName")
    principal_arn = None
    if user_name and key_details.get("userType") == "IAMUser":
        principal_arn = f"arn:aws:iam::{d['accountId']}:user/{user_name}"

    instance_id = (resource.get("instanceDetails") or {}).get("instanceId")
    return Finding(
        finding_id=d["id"],
        source="guardduty",
        finding_type=d["type"],
        title=d.get("title", ""),
        account_id=d["accountId"],
        region=d["region"],
        severity_raw=float(d.get("severity", 0)),
        principal_arn=principal_arn,
        principal_name=user_name,
        resource_arns=[instance_id] if instance_id else [],
        first_seen=(d.get("service") or {}).get("eventFirstSeen", ""),
    )


def _from_securityhub(f: dict[str, Any]) -> Finding:
    types = f.get("Types", [])
    resources = f.get("Resources", [])
    principal_arn = None
    for res in resources:
        if res.get("Type") == "AwsIamUser":
            principal_arn = res.get("Id")
            break
    principal_name = principal_arn.rsplit("/", 1)[-1] if principal_arn else None
    normalized = float((f.get("Severity") or {}).get("Normalized", 0))  # 0-100 in Security Hub
    return Finding(
        finding_id=f["Id"],
        source="securityhub",
        finding_type=types[0] if types else "unknown",
        title=f.get("Title", ""),
        account_id=f["AwsAccountId"],
        region=f.get("Region", ""),
        severity_raw=round(normalized / 10.0, 2),
        principal_arn=principal_arn,
        principal_name=principal_name,
        resource_arns=[r["Id"] for r in resources if r.get("Id")],
        first_seen=f.get("FirstObservedAt", ""),
    )


def _from_cloudtrail(d: dict[str, Any]) -> Finding:
    identity = d.get("userIdentity", {})
    arn = identity.get("arn") or (identity.get("sessionContext") or {}).get(
        "sessionIssuer", {}
    ).get("arn")
    name = identity.get("userName") or (arn.rsplit("/", 1)[-1] if arn else None)
    event_name = d["eventName"]
    return Finding(
        finding_id=_stable_id(d.get("eventID", ""), event_name),
        source="cloudtrail",
        finding_type=f"IAM:{event_name}",
        title=f"Risky IAM API call: {event_name}",
        account_id=d["recipientAccountId"],
        region=d.get("awsRegion", ""),
        severity_raw=CLOUDTRAIL_BASE_SEVERITY.get(event_name, DEFAULT_CLOUDTRAIL_BASE_SEVERITY),
        principal_arn=arn,
        principal_name=name,
        resource_arns=[r["ARN"] for r in d.get("resources", []) if r.get("ARN")],
        first_seen=d.get("eventTime", ""),
    )
