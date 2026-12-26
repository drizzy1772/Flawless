from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMUser
from flawless.rules.aws.iam_002 import IAM002Rule


def test_known_bad_service_wildcard() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM002Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-002"
    assert findings[0].severity == Severity.HIGH


def test_known_bad_critical_service_wildcard() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM002Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-002"
    assert findings[0].severity == Severity.CRITICAL


def test_known_good_scoped_and_deny() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*",
                },
                {"Effect": "Deny", "Action": "s3:*", "Resource": "*"},
            ],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM002Rule().check(snapshot)

    assert findings == []


def test_skips_full_wildcard_covered_by_iam_001() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {"Effect": "Allow", "Action": ["*", "s3:*"], "Resource": "*"},
            ],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM002Rule().check(snapshot)

    assert findings == []
