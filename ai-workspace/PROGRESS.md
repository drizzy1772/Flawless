# Flawless

Static analysis tool for AWS permissions, Postgres SQL migrations, and cross-layer attack-path correlation.

## Completed

- **Phase 0 — Project setup** (done)
  - Repository structure, `pyproject.toml`, `.gitignore`, and `.github/workflows/ci.yml` (mypy and pytest on Python 3.10).
  - Architecture, roadmap, and specification in `ai-workspace/`, with the language ADR in `docs/adr/`.
  - `tests/test_common.py` (20 passing tests).
- **Phase 1 — Core models & rule framework** (done)
  - `src/flawless/models/common.py`: `ResourceRef`, core enums, datetime parsing, serialization helpers.
  - `src/flawless/models/policy.py`: IAM policy normalization (`Effect`, `Statement`, `PolicyDocument`, `PolicyParseError`).
  - `src/flawless/models/finding.py`: `Severity`, `Category`, `Auditor`, `Location`, `Finding` (deterministic SHA-256 `fingerprint`), and `AuditResult` (`severity_counts`).
  - `src/flawless/models/snapshot.py`: 8 frozen AWS snapshot dataclasses (`AccessKey`, `IAMUser`, `IAMRole`, `IAMPolicy`, `S3Bucket`, `IngressRule`, `SecurityGroup`, `RDSInstance`), `Link`, `SqlMigration`, and `EnvironmentSnapshot` with lossless `to_dict()` / `from_dict()` round-trip.
  - `src/flawless/rules/base.py`: `RuleMeta`, abstract `Rule` base class, and registry (`_REGISTRY`, `register_rule`, `get_rule`, `all_rules`).
  - `src/flawless/rules/helpers.py`: `policy_index`, `iter_principal_policies`, `action_matches`, `has_wildcard_resource`, `is_wildcard_action`, `is_service_wildcard`.
- **Phase 1.6 — AWS rules** (in progress)
  - `src/flawless/rules/aws/iam_001.py`: `IAM001Rule` ("Admin wildcard") implemented — checks `AdministratorAccess` managed policy attachments and `Allow` statements with `*` action & `*` resource (downgrades to `HIGH` when conditioned, otherwise `CRITICAL`).
  - `tests/test_iam_001.py`: 4 passing tests covering the admin wildcard, an `AdministratorAccess` attachment, a scoped allow and wildcard deny, and the severity downgrade for a conditioned wildcard.
  - `src/flawless/rules/aws/iam_002.py`: `IAM002Rule` ("Service wildcard action") implemented in the checkout — flags service-wide `Allow` actions on `*` resources as `HIGH` (`CRITICAL` for `iam:*` and `organizations:*`) and skips statements with a global action wildcard covered by IAM-001. `tests/test_iam_002.py` covers severity, scoped actions, and overlap with IAM-001.
  - `src/flawless/rules/aws/iam_003.py`: `IAM003Rule` flags Allow with NotAction or NotResource paired with global or service-wide actions. Tests cover users, roles, attached and inline policies, safe statements, and Deny.
  - `src/flawless/rules/aws/iam_004.py` & `tests/test_iam_004.py`: `IAM004Rule` flags IAM privilege-escalation actions (including `iam:PassRole` without `iam:PassedToService` condition) on `*` resources.
  - `src/flawless/rules/aws/iam_005.py` & `tests/test_iam_005.py`: `IAM005Rule` flags IAM role trust policies allowing any principal (`*`) without restricting conditions (`aws:PrincipalOrgID`, `aws:SourceAccount`, `aws:SourceArn`, `sts:ExternalId`).
  - `src/flawless/rules/aws/iam_006.py` & `tests/test_iam_006.py`: `IAM006Rule` flags cross-account IAM role trust policies without conditions (`sts:ExternalId`, `aws:PrincipalOrgID`, `aws:MultiFactorAuthPresent`).
  - `src/flawless/rules/aws/iam_007.py` & `tests/test_iam_007.py`: `IAM007Rule` (console user without MFA) drafted in `tests/test_iam_007.py`; `src/flawless/rules/aws/iam_007.py` is still empty.
  - `src/flawless/rules/aws/net_001.py` & `tests/test_net_001.py`: `NET001Rule` flags exposed security group ingress rules.
  - `src/flawless/rules/aws/s3_001.py` & `tests/test_s3_001.py`: `S3001Rule` flags insecure S3 bucket configurations.

## Next Steps (Remaining Phase 1 & Later)

- Phase 1.6: Implement remaining AWS rules (`IAM-007`–`IAM-008`) with fixtures and tests.
- Phase 1.7: `engine.py` rule runner.
- Phase 1.8: `collectors/static.py` snapshot/IAM loader.
- Phase 1.9: `src/flawless/cli.py` (currently a stub).
- Phase 1.10: Vulnerable and clean environment fixtures.
- Tests for `rules/base.py` and `rules/helpers.py`.
- Phases 2–6: SQL auditor, Findings DB & API, correlation layer, live AWS collector/reports, LLM explanations.

## Current Status

- **Tests**: 75 passed (`pytest -q`).
- **Lint**: `ruff check .` — All checks passed.
- **Type check**: `mypy --strict src tests` — Success.
