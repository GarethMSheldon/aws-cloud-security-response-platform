"""Summarise CloudTrail activity for a principal into investigation signals.

Pure function: the handler fetches events and baselines, this module interprets them.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

PRIVILEGE_ESCALATION_EVENTS: frozenset[str] = frozenset(
    {
        "CreateAccessKey",
        "CreateLoginProfile",
        "UpdateLoginProfile",
        "CreateUser",
        "AddUserToGroup",
        "AttachUserPolicy",
        "PutUserPolicy",
        "AttachRolePolicy",
        "PutRolePolicy",
        "UpdateAssumeRolePolicy",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
    }
)
DENIED_CODES: frozenset[str] = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
)
AWS_SERVICE_SUFFIX = ".amazonaws.com"


def summarize(
    events: list[dict[str, Any]],
    finding: dict[str, Any],
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    baseline = baseline or {}
    known_ips = set(baseline.get("known_source_ips", []))

    source_ips: set[str] = set()
    regions: set[str] = set()
    accounts: set[str] = {finding["account_id"]}
    resources: set[str] = set(finding.get("resource_arns", []))
    names: Counter[str] = Counter()
    denied = 0
    priv_count = 0
    priv_events: set[str] = set()
    console_no_mfa = 0

    for event in events:
        name = event.get("eventName", "")
        names[name] += 1

        ip = event.get("sourceIPAddress")
        if ip and not ip.endswith(AWS_SERVICE_SUFFIX):
            source_ips.add(ip)

        if region := event.get("awsRegion"):
            regions.add(region)
        if account := event.get("recipientAccountId"):
            accounts.add(account)
        if event.get("errorCode") in DENIED_CODES:
            denied += 1
        if name in PRIVILEGE_ESCALATION_EVENTS:
            priv_count += 1
            priv_events.add(name)
        if name == "ConsoleLogin":
            additional = event.get("additionalEventData") or {}
            if additional.get("MFAUsed") != "Yes":
                console_no_mfa += 1
        for res in event.get("resources") or []:
            if arn := res.get("ARN"):
                resources.add(arn)

    # Without a baseline we make no claim that an IP is "new".
    new_ips = sorted(source_ips - known_ips) if known_ips else []

    return {
        "event_count": len(events),
        "distinct_source_ip_count": len(source_ips),
        "source_ips": sorted(source_ips),
        "new_source_ips": new_ips,
        "regions": sorted(regions),
        "top_event_names": names.most_common(10),
        "access_denied_count": denied,
        "privilege_escalation_count": priv_count,
        "privilege_escalation_events": sorted(priv_events),
        "console_logins_without_mfa": console_no_mfa,
        "affected_accounts": sorted(accounts),
        "affected_resources": sorted(resources),
        "baseline_available": bool(known_ips),
    }
