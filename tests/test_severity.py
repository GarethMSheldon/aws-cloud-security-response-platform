from common.severity import band, score


def test_band_boundaries():
    assert band(8) == "CRITICAL"
    assert band(7.99) == "HIGH"
    assert band(6) == "HIGH"
    assert band(4) == "MEDIUM"
    assert band(1) == "LOW"
    assert band(0.5) == "INFORMATIONAL"


def test_all_signals_are_capped_at_ten():
    inv = {
        "privilege_escalation_count": 3,
        "new_source_ips": ["198.51.100.1"],
        "console_logins_without_mfa": 1,
        "access_denied_count": 9,
        "distinct_source_ip_count": 4,
        "affected_resources": ["arn"] * 6,
        "affected_accounts": ["111122223333"],
    }
    result = score({"severity_raw": 8.0}, inv, "critical")
    assert result["score"] == 10.0
    assert result["label"] == "CRITICAL"
    assert len(result["adjustments"]) == 6


def test_criticality_scales_the_base_score():
    low = score({"severity_raw": 5.0}, {}, "low")["score"]
    high = score({"severity_raw": 5.0}, {}, "high")["score"]
    assert low < 5.0 < high


def test_customer_impact_reflects_criticality():
    result = score({"severity_raw": 3.0}, {"affected_accounts": ["1"]}, "critical")
    assert result["customer_impact"]["level"] == "HIGH"
