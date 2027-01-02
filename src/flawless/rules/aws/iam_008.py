from __future__ import annotations

from datetime import timedelta
from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot
from flawless.rules.base import Rule, RuleMeta, register_rule

DEFAULT_MAX_AGE_DAYS = 90


@register_rule
class IAM008Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-008",
        title="Stale active IAM access key",
        default_severity=Severity.MEDIUM,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description="Active IAM access key is older than the configured maximum age.",
        remediation="Rotate the IAM access key and deactivate the old key.",
        references=(),
        tags=("iam", "access_keys", "hygiene"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        if snapshot.collected_at is None:
            return []

        raw_max_age = self.config.get("max_age_days", DEFAULT_MAX_AGE_DAYS)

        if isinstance(raw_max_age, int) and not isinstance(raw_max_age, bool):
            max_age_days = raw_max_age
        else:
            max_age_days = DEFAULT_MAX_AGE_DAYS

        cutoff = timedelta(days=max_age_days)
        findings: list[Finding] = []
        for user in snapshot.users:
            resource = ResourceRef(ResourceType.IAM_USER, user.name, user.arn)
            for key in user.access_keys:
                if key.status != "Active":
                    continue

                if key.created_at is None:
                    continue

                age = snapshot.collected_at - key.created_at

                if age <= cutoff:
                    continue
                age_days = age.days

                findings.append(
                    Finding(
                        rule_id=self.meta.id,
                        title=self.meta.title,
                        severity=Severity.MEDIUM,
                        category=self.meta.category,
                        auditor=self.meta.auditor,
                        resource=resource,
                        description=f"Active IAM access key {key.id} for user {user.name} is {age_days} days old (max {max_age_days}).",
                        remediation=self.meta.remediation,
                        source=snapshot.source,
                        evidence={
                            "access_key_id": key.id,
                            "age_days": age_days,
                            "max_age_days": max_age_days,
                        },
                        discriminator=key.id,
                    )
                )
        return findings
