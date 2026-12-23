# Flawless

Static analysis tool for AWS permissions, Postgres SQL migrations, and cross-layer attack-path correlation.

## Completed

- **Phase 0 — Project setup** (done)
  - Repository structure, `pyproject.toml`, `.gitignore`, and `.github/workflows/ci.yml` (ruff, mypy, pytest).
  - Architecture and spec docs (`architecture.md`, `SPEC-AWS.md`, `plan.md`, `docs/adr/001-language.md`).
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
  - `tests/test_iam_001.py`: 1 passing test (`test_known_bad_wildcard`).
- **Unit tests**: **40 passing** (`test_common.py`: 20, `test_policy.py`: 11, `test_finding.py`: 5, `test_snapshot.py`: 3, `test_iam_001.py`: 1).

## Next Steps (Remaining Phase 1 & Later)

- Expand `tests/test_iam_001.py` with known-good, conditioned/mitigation, and `AdministratorAccess` cases.
- Phase 1.6: Implement remaining AWS rules (`IAM-002`–`IAM-008`, `NET-001`, `S3-001`) with fixtures and tests.
- Phase 1.7: `engine.py` rule runner.
- Phase 1.8: `collectors/static.py` snapshot/IAM loader.
- Phase 1.9: `src/flawless/cli.py` (currently a stub).
- Phase 1.10: Vulnerable and clean environment fixtures.
- Tests for `rules/base.py` and `rules/helpers.py`.
- Phases 2–6: SQL auditor, Findings DB & API, correlation layer, live AWS collector/reports, LLM explanations.

## Current Status

- **Tests**: 40 passed (`pytest -q`).
- **Lint**: `ruff check .` — All checks passed.
- **Type check**: `mypy src tests` — Success: no issues found in 17 source files.
