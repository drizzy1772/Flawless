from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot, IAMRole, IAMUser
from flawless.rules.base import Rule, RuleMeta, register_rule
from flawless.rules.helpers import (
    is_service_wildcard,
    is_wildcard_action,
    iter_principal_policies,
    policy_index,
)


@register_rule
class IAM003Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-003",
        title="NotAction or broad NotResource with Allow",
        default_severity=Severity.HIGH,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description=(
            "IAM policy uses 'NotAction' or broad 'NotResource' with 'Allow', "
            "granting overly permissive access."
        ),
        remediation=(
            "Replace 'NotAction' and 'NotResource' in 'Allow' statements with "
            "an explicit list of required 'Action' and 'Resource' entries."
        ),
        references=(
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html",
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html",
        ),
        tags=("iam", "least-privilege", "not-action"),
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

                    has_not_action = bool(stmt.not_actions)
                    has_broad_not_resource = bool(stmt.not_resources) and any(
                        is_wildcard_action(action) or is_service_wildcard(action)
                        for action in stmt.actions
                    )
                    if not has_not_action and not has_broad_not_resource:
                        continue

                    evidence: dict[str, object] = {
                        "policy_name": policy_name,
                        "statement_index": idx,
                    }
                    if has_not_action:
                        evidence["not_actions"] = list(stmt.not_actions)
                    if has_broad_not_resource:
                        evidence["not_resources"] = list(stmt.not_resources)
                        evidence["actions"] = list(stmt.actions)

                    findings.append(
                        Finding(
                            rule_id=self.meta.id,
                            title=self.meta.title,
                            severity=self.meta.default_severity,
                            category=self.meta.category,
                            auditor=self.meta.auditor,
                            resource=resource,
                            description=(
                                f"Principal {resource.id} has an Allow statement "
                                f"with NotAction or broad NotResource in policy "
                                f"{policy_name} statement {idx}."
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
