from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot, IAMRole, IAMUser
from flawless.rules.base import Rule, RuleMeta, register_rule
from flawless.rules.helpers import (
    action_matches,
    has_wildcard_resource,
    is_service_wildcard,
    is_wildcard_action,
    iter_principal_policies,
    policy_index,
)

PRIVESC_ACTIONS: tuple[str, ...] = (
    "iam:PassRole",
    "iam:CreateAccessKey",
    "iam:CreatePolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:UpdateAssumeRolePolicy",
)


@register_rule
class IAM004Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-004",
        title="IAM privilege-escalation actions on wildcard resource",
        default_severity=Severity.HIGH,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description=(
            "IAM principal has a policy allowing privilege-escalation actions "
            "on all resources ('*')."
        ),
        remediation=(
            "Scope privilege-escalation actions to specific resources and "
            "require conditions such as iam:PassedToService for iam:PassRole."
        ),
        references=(
            "https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html",
        ),
        tags=("iam", "privesc", "least-privilege"),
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
                    if any(
                        is_wildcard_action(a) or is_service_wildcard(a)
                        for a in stmt.actions
                    ):
                        continue

                    cond_keys = stmt.condition_keys()
                    matched: set[str] = set()
                    for action in stmt.actions:
                        for target in PRIVESC_ACTIONS:
                            if not action_matches(target, action):
                                continue
                            if (
                                target.lower() == "iam:passrole"
                                and "iam:passedtoservice" in cond_keys
                            ):
                                continue
                            matched.add(target)

                    if not matched:
                        continue

                    sorted_matched = sorted(matched)
                    findings.append(
                        Finding(
                            rule_id=self.meta.id,
                            title=self.meta.title,
                            severity=Severity.HIGH,
                            category=self.meta.category,
                            auditor=self.meta.auditor,
                            resource=resource,
                            description=(
                                f"Policy {policy_name} statement {idx} allows "
                                f"privilege-escalation actions ({', '.join(sorted_matched)}) on '*'."
                            ),
                            remediation=self.meta.remediation,
                            source=snapshot.source,
                            evidence={
                                "policy_name": policy_name,
                                "statement_index": idx,
                                "matched_actions": sorted_matched,
                            },
                            references=self.meta.references,
                            tags=self.meta.tags,
                            discriminator=f"{policy_name}:{idx}",
                        )
                    )

        return findings
