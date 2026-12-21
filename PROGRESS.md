# Flawless

Static analysis tool for AWS permissions, Postgres SQL migrations, and cross-layer attack-path correlation.

## Progress

- **Phase 0 — Project setup** (done)
  - Repository structure, `pyproject.toml`, `tests/test_common.py` (20 passing tests).
- **Phase 1 — Core & AWS auditor** (in progress)
  - `src/flawless/models/common.py`: `ResourceRef`, core enums, datetime parsing, serialization helpers.
  - `src/flawless/models/policy.py`: IAM policy normalization (`Effect`, `Statement`, `PolicyDocument`, `PolicyParseError`) for parsing and normalizing raw policy dicts into immutable dataclasses.
  - `tests/test_policy.py`: 11 passing tests covering policy normalization, JSON/URL-encoded parsing, condition key lowercasing, round-tripping, and parse errors.
  - `src/flawless/models/finding.py`: `Severity`, `Category`, `Auditor`, `Location`, `Finding` (with deterministic SHA-256 `fingerprint`), and `AuditResult` (with `severity_counts`).
  - `tests/test_finding.py`: 5 passing tests covering severity rank ordering, fingerprint determinism and sensitivity, and `AuditResult.severity_counts`.
  - `src/flawless/models/snapshot.py`: 8 frozen AWS snapshot dataclasses (`AccessKey`, `IAMUser`, `IAMRole`, `IAMPolicy`, `S3Bucket`, `IngressRule`, `SecurityGroup`, `RDSInstance`).
