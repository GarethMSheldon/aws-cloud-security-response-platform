"""Build the human-readable incident report (Markdown) and its machine-readable twin (JSON)."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from common.remediation import recommend


def build_report(event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    finding = event["finding"]
    inv = event.get("investigation", {})
    sev = event.get("severity", {})
    cont = event.get("containment", {})
    actions = cont.get("actions", [])
    recs = recommend(finding, inv)
    impact = sev.get("customer_impact", {})
    title = finding.get("title") or finding["finding_type"]

    lines = [
        f"# Incident report: {title}",
        "",
        f"Finding ID: `{finding['finding_id']}`  ",
        f"Source: {finding['source']}  ",
        f"Finding type: `{finding['finding_type']}`  ",
        f"Account: `{finding['account_id']}`  Region: `{finding.get('region', '')}`  ",
        f"Principal: `{finding.get('principal_arn') or 'n/a'}`",
        "",
        "## Severity and customer impact",
        "",
        f"Severity **{sev.get('label', 'UNKNOWN')}** with score "
        f"{sev.get('score', 'n/a')} out of 10.",
        f"Customer impact **{impact.get('level', 'UNKNOWN')}** across "
        f"{impact.get('affected_account_count', 0)} account(s) and "
        f"{impact.get('affected_resource_count', 0)} resource(s).",
        "",
        "## Investigation summary",
        "",
        f"- CloudTrail events reviewed: {inv.get('event_count', 0)}",
        f"- Distinct source IPs: {inv.get('distinct_source_ip_count', 0)}",
        f"- New source IPs versus baseline: {', '.join(inv.get('new_source_ips', [])) or 'none'}",
        f"- Privilege-escalation events: {inv.get('privilege_escalation_count', 0)}",
        f"- Access-denied responses: {inv.get('access_denied_count', 0)}",
        f"- Console logins without MFA: {inv.get('console_logins_without_mfa', 0)}",
        f"- Regions observed: {', '.join(inv.get('regions', [])) or 'none'}",
        "",
        "## Containment",
        "",
    ]
    if actions:
        for action in actions:
            lines.append(
                f"- `{action['action']}` on `{action.get('principal', 'n/a')}`: "
                f"{action.get('status', 'UNKNOWN')}"
            )
    else:
        lines.append("No containment was required for this finding at its severity.")
    lines += ["", "## Remediation recommendations", ""]
    lines += [f"{i}. {rec}" for i, rec in enumerate(recs, start=1)]
    lines.append("")

    document = {
        "finding": finding,
        "investigation": inv,
        "severity": sev,
        "containment": cont,
        "recommendations": recs,
        "generated_at": datetime.now(UTC).isoformat(),
    }
    return "\n".join(lines) + "\n", document
