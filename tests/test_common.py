from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from flawless.models.common import (
    ResourceRef,
    ResourceType,
    SnapshotSource,
    format_datetime,
    parse_datetime,
    serialize_value,
)


def test_resource_ref() -> None:
    a = ResourceRef.parse("role:app")
    b = ResourceRef.parse("iam_role:app")
    assert a == b
    assert a.type == ResourceType.IAM_ROLE
    assert a.id == "app"
    ref = ResourceRef.parse("policy:arn:aws:iam::123:policy/x")
    assert ref.id == "arn:aws:iam::123:policy/x"


def test_round_trip() -> None:
    ref = ResourceRef.parse("role:app")
    s = str(ref)
    ref2 = ResourceRef.parse(s)
    assert ref == ref2


def test_hashable() -> None:
    ref1 = ResourceRef.parse("role:app")
    ref2 = ResourceRef.parse("iam_role:app")

    assert ref1 is not ref2
    assert ref1 == ref2
    assert hash(ref1) == hash(ref2)

    s = {ref1, ref2}
    assert len(s) == 1

    d: dict[ResourceRef, str] = {ref1: "violated"}
    assert d[ref2] == "violated"


@pytest.mark.parametrize(
    "raw",
    [
        "app",
        "role",
        "role:",
        "role:   ",
        ":app",
        "",
        "unknown:app",
    ],
)
def test_negative_parse(raw: str) -> None:
    with pytest.raises(ValueError):
        ResourceRef.parse(raw)


def test_post_invalid_id() -> None:
    with pytest.raises(ValueError):
        ResourceRef(ResourceType.IAM_ROLE, "    ")


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "    ",
    ],
)
def test_parse_datetime_none(value: datetime | str | None) -> None:
    assert parse_datetime(value) is None


@pytest.mark.parametrize(
    "value",
    [
        "2026-01-01T12:00:00Z",
        "2026-01-01T14:00:00+02:00",
        "2026-01-01T12:00:00",
        datetime(2026, 1, 1, 12, 0),
    ],
)
def test_parse_datetime(value: datetime | str) -> None:
    assert parse_datetime(value) == datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def test_format_datetime() -> None:
    dt_utc = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    dt_double = datetime(2026, 1, 1, 14, 0, tzinfo=timezone(timedelta(hours=2)))
    dt_naive = datetime(2026, 1, 1, 0, 0)

    assert format_datetime(None) is None
    assert format_datetime(dt_utc) == "2026-01-01T00:00:00Z"
    assert format_datetime(dt_double) == "2026-01-01T12:00:00Z"
    assert format_datetime(dt_naive) == "2026-01-01T00:00:00Z"


@dataclass
class Payload:
    name: str
    level: SnapshotSource
    ref: ResourceRef | None
    created: datetime | None
    tags: dict[str, Any]
    items: list[str]
    count: int
    is_public: bool


def test_serialize_value() -> None:
    item = Payload(
        name="test",
        level=SnapshotSource.STATIC,
        ref=ResourceRef.parse("iam_role:app"),
        created=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
        tags={"env": "prod", "skip": None},
        items=["a", "b"],
        count=0,
        is_public=False,
    )

    result = serialize_value(item)

    assert result["name"] == "test"
    assert result["ref"] == "iam_role:app"
    assert result["created"] == "2026-01-01T00:00:00Z"
    assert result["tags"]["env"] == "prod"
    assert "skip" not in result["tags"]
    assert result["items"] == ["a", "b"]
    assert result["count"] == 0
    assert result["is_public"] is False
