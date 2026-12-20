


from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime
from flawless.models.policy import PolicyDocument
from dataclasses import field
from flawless.models.common import ResourceRef, SnapshotSource


@dataclass(frozen=True)
class AccessKey:
    id: str
    status: str
    created_at: datetime | None = None
    last_used_at: datetime | None = None


@dataclass(frozen=True)
class IAMUser:
    name: str
    arn: str | None = None
    password_enabled: bool | None = None
    mfa_enabled: bool | None = None
    access_keys: tuple[AccessKey, ...] = ()
    attached_policy_arns: tuple[str, ...] = ()
    inline_policies: tuple[PolicyDocument, ...] = ()
    groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class IAMRole:
    name: str
    arn: str | None = None
    trust_policy: PolicyDocument | None = None
    attached_policy_arns: tuple[str, ...] = ()
    inline_policies: tuple[PolicyDocument, ...] = ()
    permissions_boundary_arn: str | None = None
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    service_linked: bool = False

@dataclass(frozen=True)
class IAMPolicy:
    arn: str
    name: str
    document: PolicyDocument
    aws_managed: bool = False


@dataclass(frozen=True)
class S3Bucket:
    name: str
    policy: PolicyDocument | None = None
    public_access_blocked: bool | None = None



@dataclass(frozen=True)
class IngressRule:
    protocol: str
    from_port: int | None = None
    to_port: int | None = None
    ipv4_cidrs: tuple[str, ...] = ()
    ipv6_cidrs: tuple[str, ...] = ()
    source_sg_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class SecurityGroup:
    id: str
    name: str = ""
    vpc_id: str | None = None
    ingress_rules: tuple[IngressRule, ...] = ()

@dataclass(frozen=True)
class RDSInstance:
    identifier: str
    arn: str | None = None
    engine: str = ""
    port: int | None = None
    publicly_accessible: bool | None = None
    storage_encrypted: bool | None = None
    iam_auth_enabled: bool | None = None
    security_group_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Link:
    source: ResourceRef
    target: ResourceRef
    kind: str
    origin: str = "declared"
    note: str = ""

@dataclass(frozen=True)
class SqlMigration:
    id: str
    version: str
    name: str = ""
    checksum: str = ""
    sql: str = ""
    dialect: str = "postgres"
    transactional: bool | None = None
    database: ResourceRef | None = None

@dataclass(frozen=True)
class EnvironmentSnapshot:
    schema_version: str = "1"
    source: SnapshotSource = SnapshotSource.STATIC
    account_id: str | None = None
    region: str | None = None
    collected_at: datetime | None = None
    endpoint_url: str | None = None
    users: tuple[IAMUser, ...] = ()
    roles: tuple[IAMRole, ...] = ()
    policies: tuple[IAMPolicy, ...] = ()
    buckets: tuple[S3Bucket, ...] = ()
    security_groups: tuple[SecurityGroup, ...] = ()
    rds_instances: tuple[RDSInstance, ...] = ()
    links: tuple[Link, ...] = ()
    sql_migrations: tuple[SqlMigration, ...] = ()
    sql_baseline: str | None = None
    sql_table_hints: dict[str, dict[str, object]] = field(default_factory=dict)
    metadata: dict[str, object] = field(default_factory=dict)