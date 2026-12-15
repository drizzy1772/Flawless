from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class PolicyParseError(Exception):
    pass


class Effect(str, Enum):
    ALLOW = "Allow"
    DENY = "Deny"

    def __str__(self) -> str:
        return self.value

    @classmethod
    def parse(cls, raw: object) -> Effect:
        if not isinstance(raw, str):
            raise PolicyParseError("Missing or invalid Effect")

        normalized = raw.strip().lower()

        if normalized == "allow":
            return cls.ALLOW
        elif normalized == "deny":
            return cls.DENY
        raise PolicyParseError("Unknown effect")


def _normalize_str_list(raw: object, *, field_name: str = "field") -> tuple[str, ...]:
    if raw is None:
        return ()

    if isinstance(raw, str):
        return (raw,)

    if isinstance(raw, (list, tuple)):
        if any(not isinstance(item, str) for item in raw):
            raise PolicyParseError(f"All items in '{field_name}' must be strings")
        return tuple(raw)
    raise PolicyParseError(f"Invalid list or row {field_name}")


def _normalize_principals(raw: object) -> dict[str, tuple[str, ...]]:
    if raw is None:
        return {}

    if isinstance(raw, str):
        if raw == "*":
            return {"AWS": ("*",)}
        else:
            raise PolicyParseError(f"Invalid Principal string: {raw}")

    if isinstance(raw, dict):
        result: dict[str, tuple[str, ...]] = {}

        for key, value in raw.items():
            if not isinstance(key, str):
                raise PolicyParseError("Key is not str")
            result[key] = _normalize_str_list(value, field_name=f"Principal.{key}")
        return result
    raise PolicyParseError(f"Invalid Principal type: {type(raw).__name__}")


@dataclass(frozen=True)
# NotPrincipal is out of scope in v1 and ignored.
class Statement:
    effect: Effect
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principals: dict[str, tuple[str, ...]] = field(default_factory=dict)
    conditions: dict[str, dict[str, object]] = field(default_factory=dict)
    sid: str | None = None

    @property
    def is_allow(self) -> bool:
        return self.effect == Effect.ALLOW


    def condition_keys(self) -> set[str]:
        normalized_keys: set[str] = set()
        for operand in self.conditions.values():
            if not isinstance(operand, dict):
                continue

            for key in operand:
                if isinstance(key, str):
                    normalized_low = key.lower()
                    normalized_keys.add(normalized_low)
        return normalized_keys
