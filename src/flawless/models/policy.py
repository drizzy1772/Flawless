from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import unquote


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

    @classmethod
    def from_dict(cls, raw: object) -> Statement:
        if not isinstance(raw, dict):
            raise PolicyParseError(f"Expected statement dict, got {type(raw).__name__}")

        effect = Effect.parse(raw.get("Effect"))

        actions = _normalize_str_list(raw.get("Action"), field_name="Action")
        not_actions = _normalize_str_list(raw.get("NotAction"), field_name="NotAction")
        resources = _normalize_str_list(raw.get("Resource"), field_name="Resource")
        not_resources = _normalize_str_list(
            raw.get("NotResource"), field_name="NotResource"
        )
        principals = _normalize_principals(raw.get("Principal"))

        conditions: dict[str, dict[str, object]] = {}

        raw_cond = raw.get("Condition")

        if isinstance(raw_cond, dict):
            for op, operand in raw_cond.items():
                if isinstance(op, str):
                    if isinstance(operand, dict):
                        conditions[op] = dict(operand)
                    else:
                        continue
        raw_sid = raw.get("Sid")
        if raw_sid is not None and not isinstance(raw_sid, str):
            raise PolicyParseError(
                f"Statement Sid must be a string, got {type(raw_sid).__name__}"
            )
        return cls(
            effect=effect,
            actions=actions,
            not_actions=not_actions,
            resources=resources,
            not_resources=not_resources,
            principals=principals,
            conditions=conditions,
            sid=raw_sid,
        )

    def to_dict(self) -> dict[str, object]:

        result: dict[str, object] = {"Effect": self.effect.value}

        if self.sid is not None:
            result["Sid"] = self.sid

        if self.principals:
            principals_result: dict[str, list[str]] = {}
            for k, v in self.principals.items():
                principals_result[k] = list(v)
            result["Principal"] = principals_result

        if self.actions:
            result["Action"] = list(self.actions)
        if self.not_actions:
            result["NotAction"] = list(self.not_actions)
        if self.resources:
            result["Resource"] = list(self.resources)
        if self.not_resources:
            result["NotResource"] = list(self.not_resources)
        if self.conditions:
            result["Condition"] = {
                op: dict(operand) for op, operand in self.conditions.items()
            }

        return result


@dataclass(frozen=True)
class PolicyDocument:
    statements: tuple[Statement, ...] = ()
    version: str | None = None
    policy_id: str | None = None

    @classmethod
    def from_dict(cls, raw: object) -> PolicyDocument:
        if not isinstance(raw, dict):
            raise PolicyParseError(f"Expected policy dict, got {type(raw).__name__}")

        raw_stmts = raw.get("Statement")

        results: list[Statement] = []
        statements: tuple[Statement, ...]
        if isinstance(raw_stmts, dict):
            statements = (Statement.from_dict(raw_stmts),)
        elif isinstance(raw_stmts, (list, tuple)):
            for element in raw_stmts:
                statement = Statement.from_dict(element)
                results.append(statement)
            statements = tuple(results)
        else:
            raise PolicyParseError("Policy Statement must be a dict or list")

        raw_version = raw.get("Version")
        raw_id = raw.get("Id")

        if raw_version is not None and not isinstance(raw_version, str):
            raise PolicyParseError("Policy Version must be a str")

        if raw_id is not None and not isinstance(raw_id, str):
            raise PolicyParseError("Policy Id must be a str")
        return cls(statements=statements, version=raw_version, policy_id=raw_id)

    @classmethod
    def from_raw(cls, raw: object) -> PolicyDocument:
        if isinstance(raw, str):
            text = raw.strip()

            if text.startswith(("%7B", "%7b")):
                text = unquote(text)

            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise PolicyParseError(f"Invalid policy JSON: {exc}") from exc

            return cls.from_dict(parsed)
        return cls.from_dict(raw)

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {}
        if self.version is not None:
            result["Version"] = self.version

        if self.policy_id is not None:
            result["Id"] = self.policy_id

        result["Statement"] = [stmt.to_dict() for stmt in self.statements]
        return result
