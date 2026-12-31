from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot
from flawless.rules.base import Rule, RuleMeta, register_rule


@register_rule
class IAM007Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-007",
        title="IAM console user without MFA",
        default_severity=Severity.HIGH,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description="IAM user has console password access enabled without MFA.",
        remediation="Enable MFA for the IAM user or disable console password access.",
        references=(),
        tags=("iam", "mfa", "console-access"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:

        findings: list[Finding] = []

        for user in snapshot.users:
            if user.password_enabled is not True:
                continue

            if user.mfa_enabled is not False:
                continue

            resource = ResourceRef(ResourceType.IAM_USER, user.name, user.arn)

            findings.append(
                Finding(
                    rule_id=self.meta.id,
                    title=self.meta.title,
                    severity=Severity.HIGH,
                    category=self.meta.category,
                    auditor=self.meta.auditor,
                    resource=resource,
                    description=f"IAM user {user.name} has console password access without MFA.",
                    remediation=self.meta.remediation,
                    source=snapshot.source,
                    evidence={"password_enabled": True, "mfa_enabled": False},
                    discriminator="no-mfa",
                )
            )
        return findings
