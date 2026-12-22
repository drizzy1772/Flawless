from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    default_severity: Severity
    category: Category
    auditor: Auditor
    description: str
    remediation: str
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()


class Rule(ABC):
    meta: ClassVar[RuleMeta]

    def __init__(self, config: dict[str, object] | None = None) -> None:
        if config is not None:
            self.config = dict(config)
        else:
            self.config = {}

    @abstractmethod
    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        pass


_REGISTRY: dict[str, type[Rule]] = {}


def register_rule(rule_class: type[Rule]) -> type[Rule]:
    meta_id = rule_class.meta.id

    if meta_id in _REGISTRY:
        raise ValueError(f"Duplicate rule ID: {meta_id}")

    _REGISTRY[meta_id] = rule_class
    return rule_class


def get_rule(rule_id: str) -> type[Rule]:
    if rule_id in _REGISTRY:
        return _REGISTRY[rule_id]

    raise KeyError(f"Unknown rule ID: {rule_id}")


def all_rules() -> tuple[type[Rule], ...]:
    return tuple(sorted(_REGISTRY.values(), key=lambda rule: rule.meta.id))
