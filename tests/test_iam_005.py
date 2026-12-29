from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMRole
from flawless.rules.aws.iam_005 import IAM005Rule


def test_known_bad_wildcard_no_condition_is_critical() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam::123456789012:role/open-role",
        trust_policy=doc,
    )

    snapshot = EnvironmentSnapshot(roles=(role,))

    findings = IAM005Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-005"
    assert findings[0].severity == Severity.CRITICAL


def test_known_bad_wildcard_with_non_restricting_condition_is_high() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": "*",
                    "Condition": {"Bool": {"aws:SecureTransport": "true"}},
                }
            ],
        }
    )

    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam::123456789012:role/open-role",
        trust_policy=doc,
    )

    snapshot = EnvironmentSnapshot(roles=(role,))

    findings = IAM005Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-005"
    assert findings[0].severity == Severity.HIGH


def test_known_good_wildcard_with_restricting_condition() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123456"}},
                    "Principal": "*",
                }
            ],
        }
    )

    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam::123456789012:role/open-role",
        trust_policy=doc,
    )

    snapshot = EnvironmentSnapshot(roles=(role,))

    findings = IAM005Rule().check(snapshot)

    assert findings == []


def test_known_good_specific_principal_and_none_trust_policy() -> None:
    trust_doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "sts:AssumeRole",
                }
            ]
        }
    )

    role1 = IAMRole(
        name="role1",
        arn="arn:aws:iam::123456789012:role/role1",
        trust_policy=trust_doc,
    )

    role2 = IAMRole(
        name="role2",
        arn="arn:aws:iam::123456789012:role/role2",
        trust_policy=None,
    )

    snapshot = EnvironmentSnapshot(roles=(role1, role2))

    assert IAM005Rule().check(snapshot) == []
