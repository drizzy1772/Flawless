from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime

from flawless.models.common import ResourceRef, SnapshotSource, serialize_value, parse_datetime
from flawless.models.policy import PolicyDocument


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

    def to_dict(self) -> dict[str, object]:
        return {f.name: serialize_value(getattr(self, f.name)) for f in fields(self)}

def _parse_access_key(raw: dict[str, object]) -> AccessKey:
    id = str(raw["id"])
    status = str(raw["status"])
    created = raw.get("created_at")
    last_used = raw.get("last_used_at")


    created_at = None
    if isinstance(created, (str, datetime)):
        created_at = parse_datetime(created)

    last_used_at = None
    if isinstance(last_used, (str, datetime)):
        last_used_at = parse_datetime(last_used)

    return AccessKey(id=id, status=status, created_at=created_at, last_used_at=last_used_at)

def _parse_ingress_rule(raw: dict[str, object]) -> IngressRule:
    protocol = str(raw["protocol"])

    from_p = raw.get("from_port")
    to_p = raw.get("to_port")
    v4 = raw.get("ipv4_cidrs")
    v6 = raw.get("ipv6_cidrs")
    source_sg = raw.get("source_sg_ids")

    from_port: int | None = None
    if isinstance(from_p, int):
        from_port = from_p

    to_port: int | None = None
    if isinstance(to_p, int):
        to_port = to_p

    if isinstance(v4, (list, tuple)):
        ipv4_cidrs = tuple(str(x) for x in v4)
    else:
        ipv4_cidrs = ()

    if isinstance(v6, (list, tuple)):
        ipv6_cidrs = tuple(str(x) for x in v6)
    else:
        ipv6_cidrs = ()

    if isinstance(source_sg, (list, tuple)):
        source_sg_ids = tuple(str(x) for x in source_sg)
    else:
        source_sg_ids = ()

    

    return IngressRule(
        protocol=protocol,
        from_port=from_port,
        to_port=to_port,
        ipv4_cidrs=ipv4_cidrs,
        ipv6_cidrs=ipv6_cidrs,
        source_sg_ids=source_sg_ids
    )