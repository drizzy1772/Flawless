from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMRole
from flawless.rules.aws.iam_006 import IAM006Rule


def test_known_bad_cross_account_without_condition() -> None:
    trust_doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": [
                            "arn:aws:iam::999988887777:root",
                            "999988887777",
                        ]
                    },
                    "Action": "sts:AssumeRole",
                }
            ]
        }
    )

    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam:123456789012:role/open-role",
        trust_policy=trust_doc,
    )

    snapshot = EnvironmentSnapshot(account_id="111122223333", roles=(role,))

    findings = IAM006Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-006"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].evidence["external_accounts"] == ["999988887777"]


def test_known_good_cross_account_with_external_id_or_mfa_or_org() -> None:
    trust_doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": [
                            "arn:aws:iam::999988887777:root",
                            "999988887777",
                        ]
                    },
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "secret123"}},
                }
            ]
        }
    )

    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam:123456789012:role/open-role",
        trust_policy=trust_doc,
    )

    snapshot = EnvironmentSnapshot(account_id="111122223333", roles=(role,))

    findings = IAM006Rule().check(snapshot)

    assert findings == []


def test_known_good_same_account_and_wildcard_skipped() -> None:
    trust_doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": [
                            "arn:aws:iam::111122223333:root",
                            "*",
                        ]
                    },
                    "Action": "sts:AssumeRole",
                }
            ]
        }
    )

    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam:111122223333:role/open-role",
        trust_policy=trust_doc,
    )

    snapshot = EnvironmentSnapshot(account_id="111122223333", roles=(role,))

    findings = IAM006Rule().check(snapshot)

    assert findings == []


def test_unknown_account_id_skipped() -> None:
    trust_doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": [
                            "arn:aws:iam::999988887777:root",
                            "999988887777",
                        ]
                    },
                    "Action": "sts:AssumeRole",
                }
            ]
        }
    )

    role = IAMRole(
        name="open-role",
        arn="arn:aws:iam:123456789012:role/open-role",
        trust_policy=trust_doc,
    )

    snapshot = EnvironmentSnapshot(account_id=None, roles=(role,))

    assert IAM006Rule().check(snapshot) == []
