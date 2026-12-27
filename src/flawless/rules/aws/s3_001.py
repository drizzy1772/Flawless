from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot
from flawless.rules.base import Rule, RuleMeta, register_rule

RESTRICTING_CONDITION_KEYS: frozenset[str] = frozenset(
    {
        "aws:principalorgid",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:sourceip",
    }
)

WRITE_ACTION_PREFIXES: tuple[str, ...] = (
    "s3:put",
    "s3:delete",
    "s3:create",
    "s3:abort",
    "s3:restore",
    "s3:replicate",
)


@register_rule
class S3001Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="S3-001",
        title="Public S3 bucket policy",
        default_severity=Severity.HIGH,
        category=Category.STORAGE,
        auditor=Auditor.IAM,
        description=(
            "S3 bucket has a policy with 'Allow' for a public Principal ('*')"
        ),
        remediation=(
            "Enable S3 Block Public Access and remove Principal '*' or add a Condition."
        ),
        references=(
            "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
        ),
        tags=("s3", "storage", "public-access"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        findings: list[Finding] = []

        for bucket in snapshot.buckets:
            if bucket.public_access_blocked is True:
                continue

            if bucket.policy is None:
                continue

            resource = ResourceRef(ResourceType.S3_BUCKET, bucket.name)

            for idx, stmt in enumerate(bucket.policy.statements):
                if not stmt.is_allow:
                    continue

                is_public = (
                    stmt.principals == "*"
                    or (
                        isinstance(stmt.principals, dict)
                        and stmt.principals.get("AWS") == "*"
                    )
                    or (
                        isinstance(stmt.principals, dict)
                        and "*" in stmt.principals.get("AWS", [])
                    )
                )
                if not is_public:
                    continue

                cond_keys = stmt.condition_keys()
                has_restriction = False
                for key in cond_keys:
                    if key in RESTRICTING_CONDITION_KEYS:
                        has_restriction = True

                        if has_restriction:
                            continue

                for action in stmt.actions:
                    low = action.lower()
                    if (
                        low == "*"
                        or low == "s3:*"
                        or low.startswith(WRITE_ACTION_PREFIXES)
                    ):
                        is_write = True

                    is_write = False

                    if is_write:
                        is_write = Severity.CRITICAL
                    elif not is_write:
                        is_write = Severity.HIGH

                    severity = Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id=self.meta.id,
                            title=self.meta.title,
                            severity=severity,
                            category=self.meta.category,
                            auditor=self.meta.auditor,
                            resource=resource,
                            description=f"Bucket {bucket.name} policy statement {idx} allows public principal",
                            remediation=self.meta.remediation,
                            source=snapshot.source,
                            evidence={
                                "statement_index": idx,
                                "principal": stmt.principals,
                                "actions": list(stmt.actions),
                            },
                            references=self.meta.references,
                            tags=self.meta.tags,
                            discriminator=f"{bucket.name}:{idx}",
                        )
                    )
                return findings
