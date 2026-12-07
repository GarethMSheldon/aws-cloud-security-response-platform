from common.containment import plan, principal_from_arn

USER = {"principal_arn": "arn:aws:iam::111122223333:user/build-bot"}
ROLE = {"principal_arn": "arn:aws:iam::111122223333:role/ci-runner"}


def test_below_threshold_plans_nothing():
    assert plan(USER, "MEDIUM", set(), "HIGH") == []


def test_high_severity_user_is_deactivated_and_quarantined():
    actions = [a["action"] for a in plan(USER, "HIGH", set(), "HIGH")]
    assert actions == ["DEACTIVATE_ACCESS_KEYS", "QUARANTINE_USER"]


def test_protected_principal_is_skipped_not_touched():
    result = plan(USER, "CRITICAL", {"build-bot"}, "HIGH")
    assert result == [{"action": "SKIP", "principal": "build-bot", "reason": "protected principal"}]


def test_role_sessions_are_revoked_instead_of_quarantine():
    actions = [a["action"] for a in plan(ROLE, "HIGH", set(), "HIGH")]
    assert actions == ["REVOKE_ROLE_SESSIONS"]


def test_root_account_is_never_a_containment_target():
    root = {"principal_arn": "arn:aws:iam::111122223333:root"}
    assert plan(root, "CRITICAL", set(), "HIGH") == []


def test_principal_parsing_handles_paths():
    assert principal_from_arn("arn:aws:iam::1:user/team/alice") == ("user", "alice")
    assert principal_from_arn(None) == (None, None)
