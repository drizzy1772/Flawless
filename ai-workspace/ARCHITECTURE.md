# Flawless: Architecture & Design Decisions

Flawless accepts static AWS exports / live AWS scans and Postgres SQL migrations as input,
produces a deterministic list of security Findings, and optionally correlates them
into attack paths. It is a static analysis tool: no I/O during rule evaluation,
no network calls in the core, same input always gives identical output.

## Entry Points

- `src/flawless/cli.py` — CLI entry point (click). Start here.
- `src/flawless/engine.py` — orchestrates rules over a snapshot. The main loop.
- `src/flawless/models/snapshot.py` — `EnvironmentSnapshot`. The single input contract.

## Code Map

| Module | Responsibility | Depends on |
|--------|---------------|------------|
| `models/` | Data contracts: `ResourceRef`, `PolicyDocument`, `Finding`, `EnvironmentSnapshot` | stdlib only (dataclasses, enum, datetime) |
| `rules/` | AWS security checks: IAM-001..008, S3-001, NET-001 (Phase 1); extra rules (IAM-009..014) in Phase 6 | `models/` only |
| `sql/` | Migration replay engine + SQL rules (SQL-001..010 in Phase 2; extra rules in Phase 6) | `models/`, `sqlglot` |
| `correlation/` | Attack-path rules (COR-001..004), combines both auditors | `models/` only |
| `engine.py` | Runs rules, isolates per-rule errors, sorts deterministically | `models/`, `rules/`, `sql/`, `correlation/` |
| `collectors/` | Input adapters: static JSON, `aws iam` CLI, `boto3`, SQL file loader | `models/`, `PyYAML`, `boto3` |
| `cli.py` | Output adapter: click CLI, text/JSON output (SARIF in future), exit codes | `engine.py`, `collectors/` |
| `report/` | HTML report generation | `models/` |
| `api/` (Phase 3) | FastAPI + SQLAlchemy/asyncpg. Pydantic ONLY here | `engine.py`, `models/` |

## Architecture Invariants

**Architecture Invariant:** `rules/`, `sql/`, and `correlation/` never import `collectors/`.
Rules see only `EnvironmentSnapshot`. The same rule works identically on static JSON
and live boto3 scans.

**Architecture Invariant:** `Rule.check(snapshot)` is pure — no I/O, no mutation of
the snapshot, no `datetime.now()`. Time comes from `snapshot.collected_at`.

**Architecture Invariant:** Unknown is not False. If a field is `None` or a SQL table
is marked `uncertain`, the rule skips. It never guesses.

**Architecture Invariant:** `EnvironmentSnapshot` is immutable after creation.
All rules receive the same snapshot object; none can modify it.

**Architecture Invariant:** The core (`src/flawless/` excluding `api/`) has no
SQLAlchemy, FastAPI, or Pydantic. These live only in `api/`.

**Architecture Invariant:** `PolicyDocument` and `Statement` use immutable `tuple`.
Rules cannot accidentally mutate a policy during a pass.

**Architecture Invariant:** `Finding.fingerprint` excludes `description` and `evidence`.
Changing the text of a finding does not create duplicates or break `ignored` status.

**Architecture Invariant:** Parsing never fails silently. A broken policy produces
`PolicyParseError`, which the collector catches per-policy and records in
`snapshot.anomalies`. The scan continues.

**Architecture Invariant:** Determinism. Same input → identical findings, identical
order, identical fingerprints. No `hash()` for project IDs (use SHA-256 or
`hashtextextended`).

## API Boundaries

**API Boundary:** `EnvironmentSnapshot` is the only input contract.
Collectors produce it; rules and correlation consume it. Nothing crosses this boundary.

**API Boundary:** `Finding` is the only output contract.
Rules and correlation produce it; CLI, report, and API consume it.

**API Boundary:** `engine.py` is the boundary between core logic and output adapters.
CLI and API call `engine.run(snapshot) -> AuditResult`. They never call individual rules.

## Cross-cutting Concerns

### Error Handling
- `PolicyParseError` is caught per-policy by the collector. One broken policy does not abort the scan.
- SQL parse errors produce `UNKNOWN` statements, not exceptions.
- Rule exceptions are isolated by `engine.py`: one crashing rule does not kill the scan.

### Testing
- Every rule ships with 3 fixtures: known-bad, known-good, mitigation.
- Tests are parametrized from [SPEC-AWS.md](./SPEC-AWS.md) behavior tables.
- No network in unit tests. Integration tests use aws-emulator (Docker Compose).
- Target: 30+ intentionally bad policies and migrations in the fixture library.

### Determinism
- Same input → identical output (findings, order, fingerprints).
- No `datetime.now()` in rules. No Python `hash()` for stable IDs.

### Cancellation (Phase 5)
- Long-running live scans support cancellation via a context flag checked between rules.

## Key ADRs

| Decision | Why | Trade-off |
|----------|-----|-----------|
| dataclasses in core, Pydantic only in `api/` | Core is light, fast, no heavy deps | Explicit mapper in `api/mappers.py` |
| Immutable tuples in PolicyDocument | Rules cannot mutate policy during pass | Slightly more conversion at parse time |
| Custom `PolicyParseError` | Broken JSON doesn't kill the scan or hide silently | Collector must catch per-policy |
| Fingerprint excludes description/evidence | Text changes don't create duplicates | Logic changes require new `rule_id` |
| varchar + CHECK instead of Postgres ENUM | Alembic migrations avoid `ALTER TYPE ADD VALUE` | Validation at CHECK level, not type level |
| Deterministic advisory lock per project | Parallel CI scans serialize without races | No Python `hash()` (randomized); use SHA-256 |

## Open Design Decisions

- `models/policy.py` + `models/snapshot.py`: `from_dict`/`to_dict` as methods per class vs separate serialization module
- `rules/base.py` + `engine.py`: `@register_rule` decorator vs explicit config list; per-rule settings
- `collectors/static.py`: auto-detect input format by keys vs explicit `--input-format` flag
- `api/` (Phase 3): layer split, transaction handling, `ProblemDetail` (RFC 7807)   