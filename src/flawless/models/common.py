import dataclasses
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class ResourceType(str, Enum):
    IAM_USER = "iam_user"
    IAM_GROUP = "iam_group"
    IAM_ROLE = "iam_role"
    IAM_POLICY = "iam_policy"
    S3_BUCKET = "s3_bucket"
    SECURITY_GROUP = "security_group"
    ACCOUNT = "account"

    def __str__(self) -> str:
        return self.value


_ALIASES: dict[str, ResourceType] = {
    "role": ResourceType.IAM_ROLE,
    "iam_user": ResourceType.IAM_USER,
    "iam_group": ResourceType.IAM_GROUP,
    "iam_role": ResourceType.IAM_ROLE,
    "policy": ResourceType.IAM_POLICY,
    "iam_policy": ResourceType.IAM_POLICY,
    "user": ResourceType.IAM_USER,
    "group": ResourceType.IAM_GROUP,
    "bucket": ResourceType.S3_BUCKET,
    "s3": ResourceType.S3_BUCKET,
    "s3_bucket": ResourceType.S3_BUCKET,
    "sg": ResourceType.SECURITY_GROUP,
    "security_group": ResourceType.SECURITY_GROUP,
    "account": ResourceType.ACCOUNT,
}


class SnapshotSource(str, Enum):
    STATIC = "static"
    LIVE = "live"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class ResourceRef:
    type: ResourceType
    id: str
    arn: str | None = None

    def __post_init__(self) -> None:
        if not self.id or not self.id.strip():
            raise ValueError("id cannot be empty or contain whitespace.")

    @classmethod
    def parse(cls, raw: str) -> "ResourceRef":
        if ":" not in raw:
            raise ValueError(f"Invalid ResourceRef {raw!r}: expected '<type>:<id>'")

        prefix, _, resource_id = raw.partition(":")
        normalized_prefix = prefix.strip().lower()

        if not resource_id.strip():
            raise ValueError("id cannot be empty")
        rtype = _ALIASES.get(normalized_prefix)
        if rtype is None:
            raise ValueError("Unknown resource type")
        return cls(type=rtype, id=resource_id)

    def __str__(self) -> str:
        return f"{self.type.value}:{self.id}"


def parse_datetime(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        stripped = value.strip()
        if stripped.endswith(("Z", "z")):
            stripped = stripped[:-1] + "+00:00"
        dt = datetime.fromisoformat(stripped)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def format_datetime(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def serialize_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value

    if isinstance(value, datetime):
        return format_datetime(value)

    if isinstance(value, ResourceRef):
        return str(value)

    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: serialize_value(getattr(value, f.name))
            for f in dataclasses.fields(value)
            if getattr(value, f.name) is not None
        }

    if isinstance(value, dict):
        return {str(k): serialize_value(v) for k, v in value.items() if v is not None}

    if isinstance(value, (list, tuple, set)):
        return [serialize_value(item) for item in value]
    return value
