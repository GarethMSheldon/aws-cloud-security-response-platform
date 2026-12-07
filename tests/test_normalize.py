import json
from pathlib import Path

import pytest

from common.normalize import normalize

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def load(name: str) -> dict:
    return json.loads((SAMPLES / name).read_text())


def test_risky_cloudtrail_event_is_normalised():
    [finding] = normalize(load("cloudtrail_create_access_key.json"))
    assert finding.source == "cloudtrail"
    assert finding.finding_type == "IAM:CreateAccessKey"
    assert finding.principal_name == "build-bot"
    assert finding.principal_arn == "arn:aws:iam::111122223333:user/build-bot"
    assert finding.severity_raw == 6.0


def test_benign_iam_event_is_ignored():
    event = load("cloudtrail_create_access_key.json")
    event["detail"]["eventName"] = "ListUsers"
    assert normalize(event) == []


def test_guardduty_finding_builds_principal_arn():
    [finding] = normalize(load("guardduty_credential_exfiltration.json"))
    assert finding.principal_arn == "arn:aws:iam::111122223333:user/deploy-ci"
    assert finding.severity_raw == 8.0


def test_securityhub_severity_is_scaled_and_principal_extracted():
    [finding] = normalize(load("securityhub_iam_finding.json"))
    assert finding.severity_raw == 7.0
    assert finding.principal_arn == "arn:aws:iam::111122223333:user/legacy-admin"


def test_unknown_source_is_rejected():
    with pytest.raises(ValueError):
        normalize({"source": "aws.unknown", "detail": {}})
