from flawless.models.finding import Severity
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, S3Bucket
from flawless.rules.aws.s3_001 import S3001Rule


def test_known_bad_public_write_is_critical() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "*",
                },
            ],
        }
    )
    bucket = S3Bucket(name="test-name", policy=doc, public_access_blocked=False)

    snapshot = EnvironmentSnapshot(buckets=(bucket,))

    findings = S3001Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "S3-001"
    assert findings[0].severity == Severity.CRITICAL


def test_known_bad_public_read_is_high() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["s3:GetObject"],
                    "Resource": "*",
                },
            ],
        }
    )
    bucket1 = S3Bucket(name="public-read-0", policy=doc, public_access_blocked=None)
    bucket2 = S3Bucket(name="public-read-1", policy=doc, public_access_blocked=None)
    findings = S3001Rule().check(EnvironmentSnapshot(buckets=(bucket1, bucket2)))

    assert len(findings) == 2
    for f in findings:
        assert f.rule_id == "S3-001"
        assert f.severity == Severity.HIGH


def test_known_good_restricted_condition() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["s3:GetObject"],
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-123"}},
                },
            ],
        }
    )
    bucket = S3Bucket(name="vpc-restricted", policy=doc, public_access_blocked=False)
    assert S3001Rule().check(EnvironmentSnapshot(buckets=(bucket,))) == []


def test_known_good_public_access_blocked_true() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "*",
                },
            ],
        }
    )
    bucket = S3Bucket(
        name="blocked-public-write", policy=doc, public_access_blocked=True
    )
    assert S3001Rule().check(EnvironmentSnapshot(buckets=(bucket,))) == []


def test_known_good_non_public_and_deny() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": ["s3:GetObject"],
                    "Resource": "*",
                },
            ],
        }
    )
    bucket = S3Bucket(name="private-and-deny", policy=doc, public_access_blocked=False)
    assert S3001Rule().check(EnvironmentSnapshot(buckets=(bucket,))) == []
