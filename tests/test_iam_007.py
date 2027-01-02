from flawless.models.finding import Severity
from flawless.models.snapshot import EnvironmentSnapshot, IAMUser
from flawless.rules.aws.iam_007 import IAM007Rule


def test_known_bad_console_user_without_mfa() -> None:
    user = IAMUser(
        name="alice",
        arn="arn:aws:iam::123456789012:user/alice",
        password_enabled=True,
        mfa_enabled=False,
    )

    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM007Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-007"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].resource.id == "alice"


def test_known_good_mfa_enabled_or_no_console_password() -> None:

    u1 = IAMUser(
        name="u1",
        password_enabled=True,
        mfa_enabled=True,
    )

    u2 = IAMUser(
        name="u2",
        password_enabled=False,
        mfa_enabled=False,
    )

    snapshot = EnvironmentSnapshot(users=(u1, u2))

    findings = IAM007Rule().check(snapshot)

    assert findings == []


def test_unknown_fields_skipped() -> None:

    u1 = IAMUser(
        name="u1",
        password_enabled=None,
        mfa_enabled=False,
    )

    u2 = IAMUser(
        name="u2",
        password_enabled=True,
        mfa_enabled=None,
    )

    snapshot = EnvironmentSnapshot(users=(u1, u2))

    findings = IAM007Rule().check(snapshot)

    assert findings == []
