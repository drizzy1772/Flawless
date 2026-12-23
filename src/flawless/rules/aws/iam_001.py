from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot, IAMRole, IAMUser
from flawless.rules.base import Rule, RuleMeta, register_rule
from flawless.rules.helpers import (
    has_wildcard_resource,
    is_wildcard_action,
    iter_principal_policies,
    policy_index,
)


@register_rule
class IAM001Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-001",
        title="Admin wildcard",
        default_severity=Severity.CRITICAL,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description=(
            "IAM principal has a policy allowing all actions ('*') "
            "on all resources ('*')."
        ),
        remediation=(
            "Replace wildcard Action and Resource entries "
            "with least-privilege permissions."
        ),
        references=(
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
        ),
        tags=("iam", "least-privilege", "wildcard", "admin"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        findings: list[Finding] = []
        policies = policy_index(snapshot)

        principals: list[tuple[IAMUser | IAMRole, ResourceRef]] = []
        for user in snapshot.users:
            principals.append(
                (user, ResourceRef(ResourceType.IAM_USER, user.name, user.arn))
            )
        for role in snapshot.roles:
            principals.append(
                (role, ResourceRef(ResourceType.IAM_ROLE, role.name, role.arn))
            )

        for principal, resource in principals:
            flagged_admin_arns: set[str] = set()

            for arn in principal.attached_policy_arns:
                if arn.endswith(":policy/AdministratorAccess"):
                    flagged_admin_arns.add(arn)
                    findings.append(
                        Finding(
                            rule_id=self.meta.id,
                            title=self.meta.title,
                            severity=Severity.CRITICAL,
                            category=self.meta.category,
                            auditor=self.meta.auditor,
                            resource=resource,
                            description=(
                                f"Principal {resource.id} has AdministratorAccess "
                                f"attached ({arn})."
                            ),
                            remediation=self.meta.remediation,
                            source=snapshot.source,
                            evidence={"policy_arn": arn},
                            references=self.meta.references,
                            tags=self.meta.tags,
                            discriminator=arn,
                        )
                    )

            for policy_name, doc in iter_principal_policies(principal, policies):
                if flagged_admin_arns and policy_name == "AdministratorAccess":
                    continue
                for idx, stmt in enumerate(doc.statements):
                    if not stmt.is_allow:
                        continue
                    if not any(is_wildcard_action(a) for a in stmt.actions):
                        continue
                    if not has_wildcard_resource(stmt.resources):
                        continue

                    evidence: dict[str, object] = {
                        "policy_name": policy_name,
                        "statement_index": idx,
                        "actions": list(stmt.actions),
                    }

                    if stmt.conditions:
                        severity = Severity.HIGH
                        evidence["conditioned"] = True
                        evidence["condition_keys"] = sorted(stmt.condition_keys())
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
                            description=(
                                f"Principal {resource.id} has wildcard permissions "
                                f"in policy {policy_name} statement {idx}."
                            ),
                            remediation=self.meta.remediation,
                            source=snapshot.source,
                            evidence=evidence,
                            references=self.meta.references,
                            tags=self.meta.tags,
                            discriminator=f"{policy_name}:{idx}",
                        )
                    )

        return findings
