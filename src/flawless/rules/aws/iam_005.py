from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot
from flawless.rules.base import Rule, RuleMeta, register_rule

TRUST_RESTRICTING_KEYS: frozenset[str] = frozenset(
    {
        "aws:principalorgid",
        "aws:sourceaccount",
        "aws:sourcearn",
        "sts:externalid",
    }
)


@register_rule
class IAM005Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-005",
        title="IAM role trust policy open to everyone",
        default_severity=Severity.CRITICAL,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description=(
            "An IAM role trust policy allows any principal (*) to assume the role "
            "without restricting conditions."
        ),
        remediation=(
            "Restrict the Principal in the role's trust policy to specific AWS accounts, "
            "roles, or services, or add a Condition such as aws:PrincipalOrgID, "
            "aws:SourceAccount, aws:SourceArn, or sts:ExternalId."
        ),
        references=(
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html",
        ),
        tags=("iam", "trust-policy", "assume-role"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        for role in snapshot.roles:
            if role.trust_policy is None:
                continue
            resource = ResourceRef(ResourceType.IAM_ROLE, role.name, role.arn)

            for idx, stmt in enumerate(role.trust_policy.statements):
                if not stmt.is_allow:
                    continue

                if "*" not in stmt.principals.get("AWS", ()):
                    continue

                cond_keys = stmt.condition_keys()
                has_restriction = False
                for key in cond_keys:
                    if key in TRUST_RESTRICTING_KEYS:
                        has_restriction = True
                        break

                if has_restriction:
                    continue

                if cond_keys:
                    severity = Severity.HIGH
                else:
                    severity = Severity.CRITICAL

                findings.append(
                    Finding(
                        rule_id=self.meta.id,
                        title=self.meta.title,
                        severity=severity,
                        category=self.meta.category,
                        auditor=self.meta.auditor,
                        resource=resource,
                        description=f"Role {role.name} trust policy statement {idx} allows wildcard principal ('*').",
                        remediation=self.meta.remediation,
                        source=snapshot.source,
                        evidence={
                            "statement_index": idx,
                            "principals": stmt.principals,
                            "condition_keys": sorted(cond_keys),
                        },
                        references=self.meta.references,
                        tags=self.meta.tags,
                        discriminator=f"trust:{idx}",
                    )
                )
        return findings
