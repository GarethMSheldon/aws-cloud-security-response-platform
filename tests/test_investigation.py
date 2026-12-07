from common.investigation import summarize

FINDING = {"account_id": "111122223333", "resource_arns": []}


def ev(name, **extra):
    return {
        "eventName": name,
        "sourceIPAddress": "198.51.100.7",
        "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333",
        **extra,
    }


def test_counts_privilege_escalation_and_denials():
    events = [
        ev("CreateAccessKey"),
        ev("ListBuckets", errorCode="AccessDenied"),
        ev("ListUsers", sourceIPAddress="ec2.amazonaws.com"),
    ]
    inv = summarize(events, FINDING, {})
    assert inv["privilege_escalation_count"] == 1
    assert inv["access_denied_count"] == 1
    assert inv["distinct_source_ip_count"] == 1  # AWS service IP is excluded


def test_new_ips_require_a_baseline():
    events = [ev("ListBuckets", sourceIPAddress="203.0.113.9")]
    assert summarize(events, FINDING, {})["new_source_ips"] == []
    baseline = {"known_source_ips": ["198.51.100.7"]}
    assert summarize(events, FINDING, baseline)["new_source_ips"] == ["203.0.113.9"]


def test_console_login_without_mfa_is_counted():
    events = [ev("ConsoleLogin", additionalEventData={"MFAUsed": "No"})]
    assert summarize(events, FINDING, {})["console_logins_without_mfa"] == 1
