from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime

from flawless.models.common import (
    ResourceRef,
    SnapshotSource,
    parse_datetime,
    serialize_value,
)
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
        return {
            f.name: serialize_value(getattr(self, f.name))
            for f in fields(self)
            if getattr(self, f.name) is not None
        }

    @classmethod
    def from_dict(cls, raw: dict[str, object]) -> EnvironmentSnapshot:
        schema_version = str(raw.get("schema_version", "1"))
        source = SnapshotSource(str(raw.get("source", SnapshotSource.STATIC.value)))

        raw_account_id = raw.get("account_id")
        raw_region = raw.get("region")
        raw_collected_at = raw.get("collected_at")
        raw_endpoint_url = raw.get("endpoint_url")
        raw_sql_baseline = raw.get("sql_baseline")
        raw_users = raw.get("users")
        raw_roles = raw.get("roles")
        raw_policies = raw.get("policies")
        raw_buckets = raw.get("buckets")
        raw_security_groups = raw.get("security_groups")
        raw_rds_instances = raw.get("rds_instances")
        raw_links = raw.get("links")
        raw_sql_migrations = raw.get("sql_migrations")
        raw_hints = raw.get("sql_table_hints")
        raw_meta = raw.get("metadata")

        account_id: str | None = None
        if isinstance(raw_account_id, str):
            account_id = raw_account_id

        region: str | None = None
        if isinstance(raw_region, str):
            region = raw_region

        collected_at: datetime | None = None
        if isinstance(raw_collected_at, (str, datetime)):
            collected_at = parse_datetime(raw_collected_at)

        endpoint_url: str | None = None
        if isinstance(raw_endpoint_url, str):
            endpoint_url = raw_endpoint_url

        sql_baseline: str | None = None
        if isinstance(raw_sql_baseline, str):
            sql_baseline = raw_sql_baseline

        if isinstance(raw_users, (list, tuple)):
            users = tuple(
                _parse_user(item) for item in raw_users if isinstance(item, dict)
            )
        else:
            users = ()

        if isinstance(raw_roles, (list, tuple)):
            roles = tuple(
                _parse_role(item) for item in raw_roles if isinstance(item, dict)
            )
        else:
            roles = ()

        if isinstance(raw_policies, (list, tuple)):
            policies = tuple(
                _parse_policy(item) for item in raw_policies if isinstance(item, dict)
            )
        else:
            policies = ()

        if isinstance(raw_buckets, (list, tuple)):
            buckets = tuple(
                _parse_bucket(item) for item in raw_buckets if isinstance(item, dict)
            )
        else:
            buckets = ()

        if isinstance(raw_security_groups, (list, tuple)):
            security_groups = tuple(
                _parse_security_group(item)
                for item in raw_security_groups
                if isinstance(item, dict)
            )
        else:
            security_groups = ()

        if isinstance(raw_rds_instances, (list, tuple)):
            rds_instances = tuple(
                _parse_rds_instance(item)
                for item in raw_rds_instances
                if isinstance(item, dict)
            )
        else:
            rds_instances = ()

        if isinstance(raw_links, (list, tuple)):
            links = tuple(
                _parse_link(item) for item in raw_links if isinstance(item, dict)
            )
        else:
            links = ()

        if isinstance(raw_sql_migrations, (list, tuple)):
            sql_migrations = tuple(
                _parse_sql_migration(item)
                for item in raw_sql_migrations
                if isinstance(item, dict)
            )
        else:
            sql_migrations = ()

        sql_table_hints: dict[str, dict[str, object]] = {}
        if isinstance(raw_hints, dict):
            for k, v in raw_hints.items():
                if isinstance(v, dict):
                    sql_table_hints[str(k)] = dict(v)

        metadata: dict[str, object] = {}
        if isinstance(raw_meta, dict):
            metadata = dict(raw_meta)

        return cls(
            schema_version=schema_version,
            source=source,
            account_id=account_id,
            region=region,
            collected_at=collected_at,
            endpoint_url=endpoint_url,
            users=users,
            roles=roles,
            policies=policies,
            buckets=buckets,
            security_groups=security_groups,
            rds_instances=rds_instances,
            links=links,
            sql_migrations=sql_migrations,
            sql_baseline=sql_baseline,
            sql_table_hints=sql_table_hints,
            metadata=metadata,
        )


def _parse_access_key(raw: dict[str, object]) -> AccessKey:
    id = str(raw["id"])
    status = str(raw["status"])
    created = raw.get("created_at")
    last_used = raw.get("last_used_at")

    created_at: datetime | None = None
    if isinstance(created, (str, datetime)):
        created_at = parse_datetime(created)

    last_used_at: datetime | None = None
    if isinstance(last_used, (str, datetime)):
        last_used_at = parse_datetime(last_used)

    return AccessKey(
        id=id,
        status=status,
        created_at=created_at,
        last_used_at=last_used_at,
    )


def _parse_ingress_rule(raw: dict[str, object]) -> IngressRule:
    protocol = str(raw["protocol"])

    from_p = raw.get("from_port")
    to_p = raw.get("to_port")
    v4 = raw.get("ipv4_cidrs")
    v6 = raw.get("ipv6_cidrs")
    source_sg = raw.get("source_sg_ids")

    from_port: int | None = None
    if isinstance(from_p, int) and not isinstance(from_p, bool):
        from_port = from_p

    to_port: int | None = None
    if isinstance(to_p, int) and not isinstance(to_p, bool):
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
        source_sg_ids=source_sg_ids,
    )


def _parse_user(raw: dict[str, object]) -> IAMUser:
    name = str(raw["name"])

    raw_arn = raw.get("arn")
    raw_password_enabled = raw.get("password_enabled")
    raw_mfa_enabled = raw.get("mfa_enabled")
    raw_access_keys = raw.get("access_keys")
    raw_attached_policy_arns = raw.get("attached_policy_arns")
    raw_inline_policies = raw.get("inline_policies")
    raw_groups = raw.get("groups")

    arn: str | None = None
    if isinstance(raw_arn, str):
        arn = raw_arn

    password_enabled: bool | None = None
    if isinstance(raw_password_enabled, bool):
        password_enabled = raw_password_enabled

    mfa_enabled: bool | None = None
    if isinstance(raw_mfa_enabled, bool):
        mfa_enabled = raw_mfa_enabled

    if isinstance(raw_access_keys, (list, tuple)):
        access_keys = tuple(
            _parse_access_key(k) for k in raw_access_keys if isinstance(k, dict)
        )
    else:
        access_keys = ()

    if isinstance(raw_attached_policy_arns, (list, tuple)):
        attached_policy_arns = tuple(str(x) for x in raw_attached_policy_arns)
    else:
        attached_policy_arns = ()

    if isinstance(raw_inline_policies, (list, tuple)):
        inline_policies = tuple(PolicyDocument.from_raw(p) for p in raw_inline_policies)
    else:
        inline_policies = ()

    if isinstance(raw_groups, (list, tuple)):
        groups = tuple(str(x) for x in raw_groups)
    else:
        groups = ()

    return IAMUser(
        name=name,
        arn=arn,
        password_enabled=password_enabled,
        mfa_enabled=mfa_enabled,
        access_keys=access_keys,
        attached_policy_arns=attached_policy_arns,
        inline_policies=inline_policies,
        groups=groups,
    )


def _parse_role(raw: dict[str, object]) -> IAMRole:
    name = str(raw["name"])

    raw_arn = raw.get("arn")
    raw_trust_policy = raw.get("trust_policy")
    raw_attached_policy_arns = raw.get("attached_policy_arns")
    raw_inline_policies = raw.get("inline_policies")
    raw_permissions_boundary_arn = raw.get("permissions_boundary_arn")
    created = raw.get("created_at")
    last_used = raw.get("last_used_at")
    service_linked = bool(raw.get("service_linked", False))

    arn: str | None = None
    if isinstance(raw_arn, str):
        arn = raw_arn

    trust_policy: PolicyDocument | None = None
    if raw_trust_policy is not None:
        trust_policy = PolicyDocument.from_raw(raw_trust_policy)

    if isinstance(raw_attached_policy_arns, (list, tuple)):
        attached_policy_arns = tuple(str(x) for x in raw_attached_policy_arns)
    else:
        attached_policy_arns = ()

    if isinstance(raw_inline_policies, (list, tuple)):
        inline_policies = tuple(PolicyDocument.from_raw(p) for p in raw_inline_policies)
    else:
        inline_policies = ()

    permissions_boundary_arn: str | None = None
    if isinstance(raw_permissions_boundary_arn, str):
        permissions_boundary_arn = raw_permissions_boundary_arn

    created_at: datetime | None = None
    if isinstance(created, (str, datetime)):
        created_at = parse_datetime(created)

    last_used_at: datetime | None = None
    if isinstance(last_used, (str, datetime)):
        last_used_at = parse_datetime(last_used)

    return IAMRole(
        name=name,
        arn=arn,
        trust_policy=trust_policy,
        attached_policy_arns=attached_policy_arns,
        inline_policies=inline_policies,
        permissions_boundary_arn=permissions_boundary_arn,
        created_at=created_at,
        last_used_at=last_used_at,
        service_linked=service_linked,
    )


def _parse_policy(raw: dict[str, object]) -> IAMPolicy:
    arn = str(raw["arn"])
    name = str(raw["name"])
    document = PolicyDocument.from_raw(raw["document"])
    aws_managed = bool(raw.get("aws_managed", False))

    return IAMPolicy(
        arn=arn,
        name=name,
        document=document,
        aws_managed=aws_managed,
    )


def _parse_bucket(raw: dict[str, object]) -> S3Bucket:
    name = str(raw["name"])

    raw_policy = raw.get("policy")
    raw_public_access_blocked = raw.get("public_access_blocked")

    policy: PolicyDocument | None = None
    if raw_policy is not None:
        policy = PolicyDocument.from_raw(raw_policy)

    public_access_blocked: bool | None = None
    if isinstance(raw_public_access_blocked, bool):
        public_access_blocked = raw_public_access_blocked

    return S3Bucket(
        name=name,
        policy=policy,
        public_access_blocked=public_access_blocked,
    )


def _parse_security_group(raw: dict[str, object]) -> SecurityGroup:
    id = str(raw["id"])
    name = str(raw.get("name", ""))

    raw_vpc_id = raw.get("vpc_id")
    raw_ingress_rules = raw.get("ingress_rules")

    vpc_id: str | None = None
    if isinstance(raw_vpc_id, str):
        vpc_id = raw_vpc_id

    if isinstance(raw_ingress_rules, (list, tuple)):
        ingress_rules = tuple(
            _parse_ingress_rule(r) for r in raw_ingress_rules if isinstance(r, dict)
        )
    else:
        ingress_rules = ()

    return SecurityGroup(
        id=id,
        name=name,
        vpc_id=vpc_id,
        ingress_rules=ingress_rules,
    )


def _parse_rds_instance(raw: dict[str, object]) -> RDSInstance:
    identifier = str(raw["identifier"])
    engine = str(raw.get("engine", ""))

    raw_arn = raw.get("arn")
    raw_port = raw.get("port")
    raw_publicly_accessible = raw.get("publicly_accessible")
    raw_storage_encrypted = raw.get("storage_encrypted")
    raw_iam_auth_enabled = raw.get("iam_auth_enabled")
    raw_security_group_ids = raw.get("security_group_ids")

    arn: str | None = None
    if isinstance(raw_arn, str):
        arn = raw_arn

    port: int | None = None
    if isinstance(raw_port, int) and not isinstance(raw_port, bool):
        port = raw_port

    publicly_accessible: bool | None = None
    if isinstance(raw_publicly_accessible, bool):
        publicly_accessible = raw_publicly_accessible

    storage_encrypted: bool | None = None
    if isinstance(raw_storage_encrypted, bool):
        storage_encrypted = raw_storage_encrypted

    iam_auth_enabled: bool | None = None
    if isinstance(raw_iam_auth_enabled, bool):
        iam_auth_enabled = raw_iam_auth_enabled

    if isinstance(raw_security_group_ids, (list, tuple)):
        security_group_ids = tuple(str(x) for x in raw_security_group_ids)
    else:
        security_group_ids = ()

    return RDSInstance(
        identifier=identifier,
        arn=arn,
        engine=engine,
        port=port,
        publicly_accessible=publicly_accessible,
        storage_encrypted=storage_encrypted,
        iam_auth_enabled=iam_auth_enabled,
        security_group_ids=security_group_ids,
    )


def _parse_link(raw: dict[str, object]) -> Link:
    source = ResourceRef.parse(str(raw["source"]))
    target = ResourceRef.parse(str(raw["target"]))
    kind = str(raw["kind"])
    origin = str(raw.get("origin", "declared"))
    note = str(raw.get("note", ""))

    return Link(
        source=source,
        target=target,
        kind=kind,
        origin=origin,
        note=note,
    )


def _parse_sql_migration(raw: dict[str, object]) -> SqlMigration:
    id = str(raw["id"])
    version = str(raw["version"])
    name = str(raw.get("name", ""))
    checksum = str(raw.get("checksum", ""))
    sql = str(raw.get("sql", ""))
    dialect = str(raw.get("dialect", "postgres"))

    raw_transactional = raw.get("transactional")
    raw_database = raw.get("database")

    transactional: bool | None = None
    if isinstance(raw_transactional, bool):
        transactional = raw_transactional

    database: ResourceRef | None = None
    if raw_database is not None:
        database = ResourceRef.parse(str(raw_database))

    return SqlMigration(
        id=id,
        version=version,
        name=name,
        checksum=checksum,
        sql=sql,
        dialect=dialect,
        transactional=transactional,
        database=database,
    )
