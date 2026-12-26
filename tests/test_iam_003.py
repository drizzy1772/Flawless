import pytest

from flawless.models.common import ResourceType
from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMPolicy, IAMRole, IAMUser
from flawless.rules.aws.iam_003 import IAM003Rule

EXCLUDED_RESOURCE = "arn:aws:s3:::excluded/*"


@pytest.mark.parametrize(
    ("statement", "expected_evidence"),
    [
        (
            {"NotAction": "iam:*", "Resource": "*"},
            {"not_actions": ["iam:*"]},
        ),
        (
            {"Action": "*", "NotResource": EXCLUDED_RESOURCE},
            {"actions": ["*"], "not_resources": [EXCLUDED_RESOURCE]},
        ),
        (
            {"Action": ["s3:GetObject", "s3:*"], "NotResource": EXCLUDED_RESOURCE},
            {
                "actions": ["s3:GetObject", "s3:*"],
                "not_resources": [EXCLUDED_RESOURCE],
            },
        ),
    ],
)
def test_known_bad(
    statement: dict[str, object], expected_evidence: dict[str, object]
) -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                {"Effect": "Allow", **statement},
            ]
        }
    )
    policy = IAMPolicy("arn:aws:iam::123456789012:policy/broad", "broad", doc)
    snapshot = EnvironmentSnapshot(
        users=(IAMUser(name="user", inline_policies=(doc,)),),
        roles=(IAMRole(name="role", attached_policy_arns=(policy.arn,)),),
        policies=(policy,),
    )

    findings = IAM003Rule().check(snapshot)

    assert len(findings) == 2
    for finding, resource_id, resource_type, policy_name in (
        (findings[0], "user", ResourceType.IAM_USER, "inline-1"),
        (findings[1], "role", ResourceType.IAM_ROLE, "broad"),
    ):
        assert finding.rule_id == "IAM-003"
        assert finding.severity == Severity.HIGH
        assert finding.resource.id == resource_id
        assert finding.resource.type == resource_type
        assert finding.source == snapshot.source
        assert finding.evidence == {
            "policy_name": policy_name,
            "statement_index": 1,
            **expected_evidence,
        }
        assert finding.discriminator == f"{policy_name}:1"


@pytest.mark.parametrize(
    "statement",
    [
        {"Action": "s3:GetObject", "NotResource": EXCLUDED_RESOURCE},
        {"Action": "s3:*", "Resource": "*"},
    ],
)
def test_known_good(statement: dict[str, object]) -> None:
    doc = PolicyDocument.from_dict({"Statement": [{"Effect": "Allow", **statement}]})
    snapshot = EnvironmentSnapshot(
        users=(IAMUser(name="user", inline_policies=(doc,)),),
    )

    assert IAM003Rule().check(snapshot) == []


@pytest.mark.parametrize(
    "statement",
    [
        {"NotAction": "iam:*", "Resource": "*"},
        {"Action": "*", "NotResource": EXCLUDED_RESOURCE},
    ],
)
def test_mitigation(statement: dict[str, object]) -> None:
    doc = PolicyDocument.from_dict({"Statement": [{"Effect": "Deny", **statement}]})
    snapshot = EnvironmentSnapshot(
        roles=(IAMRole(name="role", inline_policies=(doc,)),),
    )

    assert IAM003Rule().check(snapshot) == []
