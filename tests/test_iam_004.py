from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMUser
from flawless.rules.aws.iam_004 import IAM004Rule


def test_known_bad_exact_and_wildcard_privesc() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iam:CreateAccessKey", "iam:Attach*Policy"],
                    "Resource": "*",
                }
            ],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )

    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM004Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-004"
    assert findings[0].evidence["matched_actions"] == [
        "iam:AttachGroupPolicy",
        "iam:AttachRolePolicy",
        "iam:AttachUserPolicy",
        "iam:CreateAccessKey",
    ]


def test_mitigation_passrole_with_passedtoservice_exempt() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
            ],
            "Condition": {
                "StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}
            },
        }
    )

    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )

    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM004Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-004"
    assert findings[0].severity == Severity.HIGH


def test_known_bad_passrole_without_condition() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
            ],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))

    findings = IAM004Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-004"
    assert findings[0].severity == Severity.HIGH


def test_known_good_scoped_and_skipped_rules() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "iam:CreateAccessKey",
                    "Resource": "arn:aws:iam::123456789012:user/bob",
                },
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:CreateAccessKey", "Resource": "*"},
            ],
        }
    )
    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))

    assert IAM004Rule().check(snapshot) == []
