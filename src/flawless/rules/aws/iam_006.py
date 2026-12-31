from __future__ import annotations

import re
from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot
from flawless.rules.base import Rule, RuleMeta, register_rule

ACCOUNT_ID_RE = re.compile(r"^arn:aws[^:]*:iam::(\d{12}):|^(\d{12})$")

CROSS_ACCOUNT_CONDITIONS: frozenset[str] = frozenset(
    {
        "sts:externalid",
        "aws:principalorgid",
        "aws:multifactorauthpresent",
    }
)


@register_rule
class IAM006Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="IAM-006",
        title="Cross-account IAM role trust without condition",
        default_severity=Severity.MEDIUM,
        category=Category.IAM,
        auditor=Auditor.IAM,
        description="IAM role trust policy allows cross-account access without a condition.",
        remediation="Add a condition such as sts:ExternalId or aws:PrincipalOrgID to the trust policy statement.",
        references=(
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html",
        ),
        tags=("iam", "trust-policy", "cross-account"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        if not snapshot.account_id:
            return []

        findings: list[Finding] = []

        for role in snapshot.roles:
            if role.trust_policy is None:
                continue
            resource = ResourceRef(ResourceType.IAM_ROLE, role.name, role.arn)
            for idx, stmt in enumerate(role.trust_policy.statements):
                if not stmt.is_allow:
                    continue
                cond_keys = stmt.condition_keys()
                has_condition = False
                for key in cond_keys:
                    if key in CROSS_ACCOUNT_CONDITIONS:
                        has_condition = True
                        break

                if has_condition:
                    continue

                external_accounts: list[str] = []

                for p in stmt.principals.get("AWS", ()):
                    if p == "*":
                        continue
                    m = ACCOUNT_ID_RE.match(p)
                    if not m:
                        continue
                    acct = m.group(1) or m.group(2)
                    if acct != snapshot.account_id and acct not in external_accounts:
                        external_accounts.append(acct)
                if external_accounts:
                    findings.append(
                        Finding(
                            rule_id=self.meta.id,
                            title=self.meta.title,
                            severity=Severity.MEDIUM,
                            category=self.meta.category,
                            auditor=self.meta.auditor,
                            resource=resource,
                            description=f"Role {role.name} trust policy statement {idx} allows cross-account access for {', '.join(sorted(external_accounts))} without a condition.",
                            remediation=self.meta.remediation,
                            source=snapshot.source,
                            evidence={
                                "statement_index": idx,
                                "principals": stmt.principals,
                                "external_accounts": sorted(external_accounts),
                            },
                            references=self.meta.references,
                            tags=self.meta.tags,
                            discriminator=f"cross-account:{idx}",
                        )
                    )
        return findings
