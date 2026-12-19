from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum

from flawless.models.common import ResourceRef, SnapshotSource


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def __str__(self) -> str:
        return self.value

    @property
    def rank(self) -> int:
        order = [
            Severity.INFO,
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL,
        ]
        return order.index(self)


class Category(str, Enum):
    IAM = "iam"
    NETWORK = "network"
    STORAGE = "storage"
    DATABASE = "database"
    CORRELATION = "correlation"

    def __str__(self) -> str:
        return self.value


class Auditor(str, Enum):
    IAM = "iam"
    SQL = "sql"
    CORRELATION = "correlation"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class Location:
    path: str
    line: int | None = None
    statement_index: int | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: Category
    auditor: Auditor
    resource: ResourceRef
    description: str
    remediation: str
    source: SnapshotSource
    related: tuple[ResourceRef, ...] = ()
    evidence: dict[str, object] = field(default_factory=dict)
    location: Location | None = None
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    discriminator: str = ""

    @property
    def fingerprint(self) -> str:
        parts = [
            self.rule_id,
            self.resource.type.value,
            self.resource.id,
            self.discriminator,
        ]

        parts_dumps = json.dumps(parts)
        h = hashlib.sha256(parts_dumps.encode("utf-8")).hexdigest()
        return h


@dataclass(frozen=True)
class AuditResult:
    findings: tuple[Finding, ...] = ()
    rules_run: int = 0
    rules_succeeded: int = 0
    errors: tuple[str, ...] = ()
    anomalies: tuple[str, ...] = ()

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for sev in Severity:
            counts[sev.value] = 0
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts
