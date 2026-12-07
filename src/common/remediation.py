"""Rule-based remediation recommendations derived from findings and investigation signals."""
from __future__ import annotations

from typing import Any

POLICY_EVENTS = frozenset(
    {"AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "PutRolePolicy",
     "CreatePolicyVersion", "SetDefaultPolicyVersion"}
)


def recommend(finding: dict[str, Any], inv: dict[str, Any]) -> list[str]:
    recs: list[str] = []
    ftype = finding.get("finding_type", "")
    events = set(inv.get("privilege_escalation_events", []))

    if "CreateAccessKey" in events or "Credential" in ftype or "Exfiltration" in ftype:
        recs.append(
            "Deactivate and then delete the affected access keys, confirm no new keys were "
            "created during the investigation window, and rotate any secret the principal "
            "could read."
        )
    if events & POLICY_EVENTS:
        recs.append(
            "Review every policy attached or written in the investigation window and remove "
            "anything beyond least privilege. Consider a permissions boundary for the principal."
        )
    if "UpdateAssumeRolePolicy" in events:
        recs.append(
            "Review the role trust policy change immediately. A widened trust policy can grant "
            "access to principals outside the account."
        )
    if events & {"DeactivateMFADevice", "DeleteVirtualMFADevice"}:
        recs.append("Re-enrol MFA for the principal and confirm the MFA change was authorised.")
    if inv.get("console_logins_without_mfa"):
        recs.append(
            "Require MFA for console sign-in with an SCP or an identity policy condition on "
            "aws:MultiFactorAuthPresent."
        )
    if inv.get("new_source_ips"):
        recs.append(
            "Confirm each new source IP with the owner of the principal. Treat unrecognised "
            "addresses as a probable credential compromise."
        )
    if inv.get("access_denied_count", 0) >= 5:
        recs.append(
            "The access-denied burst suggests enumeration. Review the List and Describe calls "
            "and consider blocking the source at the network layer."
        )
    if len(inv.get("affected_resources", [])) >= 5:
        recs.append(
            "The blast radius is wide. Work through the affected-resources list and validate "
            "each resource individually."
        )
    recs.append(
        "Verify the containment outcome in the console, confirm no active access keys remain, "
        "and record the timeline in the incident record."
    )
    return recs
