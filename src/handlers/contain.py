"""Execute containment actions. Respects DRY_RUN and protected principals.

Actions:
  DEACTIVATE_ACCESS_KEYS  set every active access key on a user to Inactive
  QUARANTINE_USER         attach an inline deny-all policy to a user
  REVOKE_ROLE_SESSIONS    deny all sessions issued before now on a role
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import boto3

from common import config
from common.containment import plan

iam = boto3.client("iam")
log = config.get_logger(__name__)

QUARANTINE_POLICY_NAME = "csr-quarantine-deny-all"
REVOKE_POLICY_NAME = "csr-revoke-sessions"


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    finding = event["finding"]
    label = event.get("severity", {}).get("label", "INFORMATIONAL")
    actions = plan(finding, label, config.PROTECTED_PRINCIPALS, config.AUTO_CONTAIN_MIN_SEVERITY)

    results: list[dict[str, Any]] = []
    for action in actions:
        if action["action"] == "SKIP":
            results.append({**action, "status": "SKIPPED"})
            continue
        if config.DRY_RUN:
            results.append({**action, "status": "PLANNED_DRY_RUN"})
            continue
        try:
            detail = _execute(action)
            results.append({**action, "status": "EXECUTED", "detail": detail})
        except Exception as exc:  # noqa: BLE001 - recorded, workflow continues to report
            log.exception("containment action failed: %s", action)
            results.append({**action, "status": "FAILED", "error": str(exc)})

    return {"dry_run": config.DRY_RUN, "actions": results}


def _execute(action: dict[str, Any]) -> dict[str, Any]:
    name = action["principal"]
    kind = action["action"]

    if kind == "DEACTIVATE_ACCESS_KEYS":
        deactivated = []
        for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            if key["Status"] == "Active":
                iam.update_access_key(
                    UserName=name, AccessKeyId=key["AccessKeyId"], Status="Inactive"
                )
                deactivated.append(key["AccessKeyId"])
        return {"deactivated_key_ids": deactivated}

    if kind == "QUARANTINE_USER":
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "CsrQuarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}
            ],
        }
        iam.put_user_policy(
            UserName=name, PolicyName=QUARANTINE_POLICY_NAME, PolicyDocument=json.dumps(policy)
        )
        return {"policy": QUARANTINE_POLICY_NAME}

    if kind == "REVOKE_ROLE_SESSIONS":
        cutoff = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "CsrRevokeOlderSessions",
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff}},
                }
            ],
        }
        iam.put_role_policy(
            RoleName=name, PolicyName=REVOKE_POLICY_NAME, PolicyDocument=json.dumps(policy)
        )
        return {"policy": REVOKE_POLICY_NAME, "cutoff": cutoff}

    raise ValueError(f"unknown containment action: {kind}")
