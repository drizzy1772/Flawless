from datetime import datetime, timezone

from flawless.models.common import ResourceRef, ResourceType, SnapshotSource
from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import (
    AccessKey,
    EnvironmentSnapshot,
    IAMPolicy,
    IAMRole,
    IAMUser,
    IngressRule,
    Link,
    RDSInstance,
    S3Bucket,
    SecurityGroup,
    SqlMigration,
)


def test_empty_snapshot_roundtrip() -> None:
    snap = EnvironmentSnapshot()
    assert EnvironmentSnapshot.from_dict(snap.to_dict()) == snap


def test_full_snapshot_roundtrip() -> None:
    date = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)

    policy_doc = PolicyDocument.from_dict(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}
            ],
        }
    )

    snap = EnvironmentSnapshot(
        schema_version="1",
        source=SnapshotSource.LIVE,
        account_id="123456789012",
        region="us-east-1",
        collected_at=date,
        endpoint_url="http://localhost:4566",
        users=(
            IAMUser(
                name="test-user",
                arn="arn:aws:iam::123456789012:user/test-user",
                password_enabled=True,
                mfa_enabled=False,
                access_keys=(
                    AccessKey(
                        id="AKIA0000000000000001",
                        status="Active",
                        created_at=date,
                        last_used_at=date,
                    ),
                ),
                attached_policy_arns=("arn:aws:iam::123456789012:policy/test",),
                inline_policies=(policy_doc,),
                groups=("admins",),
            ),
        ),
        roles=(
            IAMRole(
                name="test_role",
                arn="arn:aws:iam::123456789012:role/test-role",
                trust_policy=policy_doc,
                attached_policy_arns=("arn:aws:iam::123456789012:policy/test",),
                inline_policies=(policy_doc,),
                permissions_boundary_arn="arn:aws:iam::123456789012:policy/boundary",
                created_at=date,
                last_used_at=date,
                service_linked=True,
            ),
        ),
        policies=(
            IAMPolicy(
                arn="arn:aws:iam::123456789012:policy/test",
                name="test-policy",
                document=policy_doc,
                aws_managed=True,
            ),
        ),
        buckets=(
            S3Bucket(
                name="test-bucket",
                policy=policy_doc,
                public_access_blocked=True,
            ),
        ),
        security_groups=(
            SecurityGroup(
                id="sg-0123456789abcdef0",
                name="test-sg",
                vpc_id="vpc-0123456789abcdef0",
                ingress_rules=(
                    IngressRule(
                        protocol="tcp",
                        from_port=443,
                        to_port=443,
                        ipv4_cidrs=("0.0.0.0/0",),
                        ipv6_cidrs=("::/0",),
                        source_sg_ids=("sg-0fedcba9876543210",),
                    ),
                ),
            ),
        ),
        rds_instances=(
            RDSInstance(
                identifier="test-db",
                arn="arn:aws:rds:us-east-1:123456789012:db:test-db",
                engine="postgres",
                port=5432,
                publicly_accessible=False,
                storage_encrypted=True,
                iam_auth_enabled=True,
                security_group_ids=("sg-0123456789abcdef0",),
            ),
        ),
        links=(
            Link(
                source=ResourceRef(ResourceType.IAM_ROLE, "test-role"),
                target=ResourceRef(ResourceType.S3_BUCKET, "test-bucket"),
                kind="can_connect",
                origin="discovered",
                note="Role can access bucket",
            ),
        ),
        sql_migrations=(
            SqlMigration(
                id="001_init",
                version="1",
                name="init",
                checksum="sha256:abc123",
                sql="CREATE TABLE users (id INT PRIMARY KEY);",
                dialect="postgres",
                transactional=True,
                database=None,
            ),
        ),
        sql_baseline="CREATE TABLE schema_migrations (version TEXT PRIMARY KEY);",
        sql_table_hints={"users": {"est_rows": 1000}},
        metadata={"env": "staging", "version": 1},
    )

    assert EnvironmentSnapshot.from_dict(snap.to_dict()) == snap


def test_unknown_fields_stay_none() -> None:
    snap = EnvironmentSnapshot.from_dict(
        {
            "users": [{"name": "test-user"}],
            "buckets": [{"name": "test-bucket"}],
            "security_groups": [
                {
                    "id": "sg-0123456789abcdef0",
                    "ingress_rules": [
                        {
                            "protocol": "tcp",
                            "from_port": True,
                            "to_port": False,
                        }
                    ],
                }
            ],
            "rds_instances": [{"identifier": "test-db", "port": True}],
            "sql_migrations": [{"id": "001_init", "version": "1"}],
        }
    )

    assert snap.users[0].password_enabled is None
    assert snap.users[0].mfa_enabled is None
    assert snap.buckets[0].public_access_blocked is None
    assert snap.security_groups[0].ingress_rules[0].from_port is None
    assert snap.security_groups[0].ingress_rules[0].to_port is None
    assert snap.rds_instances[0].port is None
    assert snap.sql_migrations[0].transactional is None
