from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot, IAMRole, IAMUser
from flawless.rules.base import Rule, RuleMeta, register_rule
from flawless.rules.helpers import (
    has_wildcard_resource,
    is_service_wildcard,
    is_wildcard_action,
    iter_principal_policies,
    policy_index,
)

CRITICAL_SERVICE_WILDCARDS: frozenset[str] = frozenset(
    {
        "iam:*",
        "organizations:*",
    }
)


@register_rule
class IAM002Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-002",
        title="Service wildcard action",
        default_severity=Severity.HIGH,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description=(
            "IAM principal has a policy allowing all actions for a service "
            "(e.g. 's3:*', 'iam:*') on all resources ('*')."
        ),
        remediation=(
            "Replace service wildcard actions with only the specific actions "
            "and resources required (least privilege)."
        ),
        references=(
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
        ),
        tags=("iam", "least-privilege", "wildcard"),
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
            for policy_name, doc in iter_principal_policies(principal, policies):
                for idx, stmt in enumerate(doc.statements):
                    if not stmt.is_allow:
                        continue
                    if not has_wildcard_resource(stmt.resources):
                        continue
                    if any(is_wildcard_action(a) for a in stmt.actions):
                        continue

                    matched = [a for a in stmt.actions if is_service_wildcard(a)]
                    if not matched:
                        continue

                    if any(a.lower() in CRITICAL_SERVICE_WILDCARDS for a in matched):
                        severity = Severity.CRITICAL
                    else:
                        severity = Severity.HIGH

                    findings.append(
                        Finding(
                            rule_id=self.meta.id,
                            title=self.meta.title,
                            severity=severity,
                            category=self.meta.category,
                            auditor=self.meta.auditor,
                            resource=resource,
                            description=(
                                f"Principal {resource.id} has service wildcard "
                                f"actions ({', '.join(matched)}) in policy "
                                f"{policy_name} statement {idx}."
                            ),
                            remediation=self.meta.remediation,
                            source=snapshot.source,
                            evidence={
                                "policy_name": policy_name,
                                "statement_index": idx,
                                "matched_actions": matched,
                            },
                            references=self.meta.references,
                            tags=self.meta.tags,
                            discriminator=f"{policy_name}:{idx}",
                        )
                    )

        return findings
