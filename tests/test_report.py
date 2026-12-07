from common.report import build_report


def test_report_contains_sections_and_recommendations():
    event = {
        "finding": {
            "finding_id": "abc",
            "source": "cloudtrail",
            "finding_type": "IAM:CreateAccessKey",
            "title": "Risky IAM API call",
            "account_id": "111122223333",
            "principal_arn": "arn:aws:iam::111122223333:user/build-bot",
        },
        "investigation": {"privilege_escalation_events": ["CreateAccessKey"]},
        "severity": {"label": "HIGH", "score": 6.5, "customer_impact": {"level": "MEDIUM"}},
        "containment": {
            "actions": [
                {"action": "QUARANTINE_USER", "principal": "build-bot", "status": "PLANNED_DRY_RUN"}
            ]
        },
    }
    markdown, document = build_report(event)
    assert markdown.startswith("# Incident report:")
    assert "## Remediation recommendations" in markdown
    assert "PLANNED_DRY_RUN" in markdown
    assert document["recommendations"]
