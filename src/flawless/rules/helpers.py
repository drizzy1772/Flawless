from __future__ import annotations

from collections.abc import Iterator
from fnmatch import fnmatchcase

from flawless.models.policy import PolicyDocument
from flawless.models.snapshot import EnvironmentSnapshot, IAMPolicy, IAMRole, IAMUser


def policy_index(snapshot: EnvironmentSnapshot) -> dict[str, IAMPolicy]:
    return {p.arn: p for p in snapshot.policies}


def iter_principal_policies(
    principal: IAMUser | IAMRole,
    policies: dict[str, IAMPolicy],
) -> Iterator[tuple[str, PolicyDocument]]:
    for arn in principal.attached_policy_arns:
        policy = policies.get(arn)
        if policy is not None:
            yield (policy.name, policy.document)

    for i, doc in enumerate(principal.inline_policies, start=1):
        label = f"inline-{i}"
        yield (label, doc)


def action_matches(action: str, pattern: str) -> bool:
    return fnmatchcase(action.lower(), pattern.lower())


def has_wildcard_resource(resources: tuple[str, ...]) -> bool:
    return "*" in resources


def is_wildcard_action(action: str) -> bool:

    return action.strip() == "*"


def is_service_wildcard(action: str) -> bool:
    action = action.strip()
    return action.endswith(":*") and action[:-2] != ""
