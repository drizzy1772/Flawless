from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMPolicy, IAMRole, IAMUser
from flawless.rules.aws.iam_001 import IAM001Rule


def test_known_bad_wildcard() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        }
    )

    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )

    snapshot = EnvironmentSnapshot(
        users=(user,),
    )

    findings = IAM001Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-001"
    assert findings[0].severity == Severity.CRITICAL


def test_known_bad_administrator_access() -> None:
    policy = IAMPolicy(
        arn="arn:aws:iam::aws:policy/AdministratorAccess",
        aws_managed=True,
        name="AdministratorAccess",
        document=PolicyDocument.from_dict(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                    }
                ],
            }
        ),
    )
    role = IAMRole(
        name="test-role",
        attached_policy_arns=("arn:aws:iam::aws:policy/AdministratorAccess",),
    )

    snapshot = EnvironmentSnapshot(roles=(role,), policies=(policy,))

    findings = IAM001Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-001"
    assert findings[0].severity == Severity.CRITICAL


def test_known_good_scoped_and_deny() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*",
                },
                {
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                },
            ],
        }
    )

    user = IAMUser(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        inline_policies=(doc,),
    )
    snapshot = EnvironmentSnapshot(users=(user,))
    findings = IAM001Rule().check(snapshot)

    assert findings == []


def test_mitigation_conditioned_downgrades_to_high() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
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

    findings = IAM001Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].evidence["conditioned"] is True
    condition_keys = findings[0].evidence["condition_keys"]
    assert isinstance(condition_keys, list)
    assert "aws:multifactorauthpresent" in condition_keys
