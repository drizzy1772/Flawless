# flawless: Project Plan

> Working title: **flawless** (formerly `permlens`). Rebuild of the SeeAI project into a security tool that detects misconfigured AWS permissions, audits SQL migrations, and correlates both into attack paths.
>
> Companion documents: `SPEC.md` (technical specification) and `ARCHITECTURE.md` (architecture & ADRs).

## 1. Goal

Build a portfolio-grade static-analysis tool made of **two independent auditors and one correlation layer**:

* **AWS permission auditor**: finds risky IAM policies, trust policies, public S3 buckets and internet-exposed security groups.
* **SQL migration auditor**: replays migrations in order, keeps an in-memory schema, and flags destructive, locking and over-privileged changes.
* **Correlation layer** (signature feature): a small set of hand-written rules that combine findings from both auditors into attack-path findings.

Both auditors emit the same `Finding` and read the same `EnvironmentSnapshot`, so the rule engine, API and correlator never depend on where the data came from.

## 2. Guiding principles

1. **Rules first, LLM second.** Detection is deterministic. An LLM may only explain findings later.
2. **Independent first, linked second.** Each auditor must be useful alone. Correlation is added on top.
3. **Unknown is not false.** Missing data is `None` and rules skip. Rules never guess.
4. **Pure rules.** `Rule.check(snapshot)` has no I/O and no mutation. Results are deterministic.
5. **Core stays dependency-light.** Dataclasses in the core. Pydantic only at the `api/` boundary.
6. **Every rule ships with fixtures:** a known-bad case, a known-good case and a mitigation case.
7. **Avoid false positives over catching everything.** Uncertainty suppresses findings.

## 3. Roadmap overview

| Phase | Name | Estimate | Result |
| --- | --- | --- | --- |
| 0 | Project setup | 1 day | Repo, pytest, ruff, strict mypy, CI |
| 1 | Core and AWS auditor | about 2 weeks | Models, 10 AWS rules, static collector, CLI |
| 2 | SQL auditor | 1.5 to 2 weeks | Migration replay engine, 10 SQL rules |
| 3 | Findings DB and API | about 1.5 weeks | Postgres, FastAPI, scan history, statuses |
| 4 | Correlation | about 1 week | 4 attack-path rules, demo environment |
| 5 | Live AWS, CI integration, reports | about 1.5 weeks | boto3 collector, GitHub Action, HTML report |
| 6 | LLM explanations and polish | about 1 week | Explanations, extra rules, README, demo |

Total: roughly 6 to 8 weeks.

**Stop point:** after Phase 3 the project is complete and presentable. Phases 4 to 6 turn it into a standout. If time runs short, stop at the end of any phase with a working product.

## 4. Phase details

### Phase 0: Project setup

* \[x\] Repository, virtual environment, `.gitignore`
* \[x\] `pyproject.toml`: metadata, dependencies (`click`, `PyYAML`), dev extras, pytest / ruff / mypy config
* \[x\] Phase 1 folder skeleton under `src/flawless/`
* \[x\] Smoke test (`tests/test_common.py`)
* \[x\] CI workflow (ruff, mypy, pytest on Python 3.10 and 3.12)
* \[x\] First commit and green local checks

**Done when:** `pytest`, `ruff check` and `mypy` all pass locally and in CI.

### Phase 1: Core and AWS auditor

* \[x\] 1.1 `models/common.py`: `ResourceRef`, enums, datetime parsing, serialisation helpers
* \[x\] 1.2 `models/policy.py`: IAM policy normalisation, `PolicyParseError`, and `tests/test_policy.py` (11 tests passing)
* \[ \] 1.3 `models/finding.py`: `Severity` ordering, `Finding`, stable fingerprint
* \[ \] 1.4 `models/snapshot.py`: entities, `from_dict` / `to_dict`, lossless round trip, room for `sql_migrations`
* \[ \] 1.5 `rules/base.py` and `rules/helpers.py`: `RuleMeta`, registry, wildcard matching, policy iteration
* \[ \] 1.6 The 10 AWS rules, one at a time, each with fixtures: IAM-001, IAM-002, IAM-003, NET-001, S3-001, IAM-004, IAM-005, IAM-006, IAM-007, IAM-008
* \[ \] 1.7 `engine.py`: run rules, isolate rule errors, sort deterministically
* \[ \] 1.8 `collectors/static.py`: normalised snapshot JSON first, then native `aws iam get-account-authorization-details`
* \[ \] 1.9 `cli.py`: `audit`, `rules`, `--fail-on`, `--min-severity`, text and JSON output, exit codes
* \[ \] 1.10 "vulnerable" and "clean" environment fixtures

**Done when:** `flawless audit` reports all 10 problems on the vulnerable environment, nothing on the clean one, and tests, ruff and mypy are green.

### Phase 2: SQL auditor

* \[ \] Migration discovery and ordering (Flyway `V` and `R`, golang-migrate `up` and `down`, numeric and timestamp prefixes)
* \[ \] Statement splitting with the sqlglot tokenizer, then per-statement parsing
* \[ \] Regex fallback classifier for statements sqlglot does not parse well
* \[ \] `SchemaState` model and transition rules
* \[ \] Uncertainty tracking, missing-baseline warning, optional `--baseline schema.sql`
* \[ \] Transaction context, `lock_timeout` awareness, inline directives (`flawless:ignore`, `flawless:rows`)
* \[ \] The 10 SQL rules (SQL-001 to SQL-010) with fixtures
* \[ \] Optional: oracle test comparing the replayed state with a real Postgres container

**Done when:** a multi-migration "vulnerable project" triggers all 10 rules, a clean project triggers none, and a table with unknown state produces no state-based finding.

### Phase 3: Findings database and API

* \[ \] SQLAlchemy 2.0 async models, Alembic migrations (run the SQL auditor on them in CI)
* \[ \] Ingest service: upsert by `(project_id, fingerprint)`, status state machine, auto-fix eligibility, deterministic advisory lock, idempotency
* \[ \] Pydantic schemas and mappers in `api/` only
* \[ \] Endpoints: projects, scans, findings, diff, CI gate, summary, rules catalog, health
* \[ \] API-key authentication
* \[ \] Tests against a real Postgres (not SQLite)

**Done when:** re-ingesting a scan creates no duplicates, partial scans fix nothing, reopen and ignore expiry work, and concurrent ingests stay consistent.

### Phase 4: Correlation

* \[ \] `environment.yaml` loader for declared links
* \[ \] `SqlMigration.database` mapping from migration directory to RDS instance
* \[ \] COR-001 to COR-004 (see `SPEC.md`)
* \[ \] Deliberately vulnerable demo environment

**Done when:** one command on the demo environment prints the attack-path findings.

### Phase 5: Live AWS, CI integration, reports

* \[ \] `BaseCollector` and `LiveAWSCollector` (boto3): IAM, security groups, RDS, credential report
* \[ \] Auto-discovered links (RDS to security group, role to database)
* \[ \] `--endpoint-url` / `AWS_ENDPOINT_URL`, CA bundle option, graceful handling of HTTP 501
* \[ \] Docker Compose with `aws-emulator` (fallbacks: moto server, LocalStack)
* \[ \] GitHub Action: gate on new findings, PR comment
* \[ \] HTML report

**Done when:** the full scan runs at zero cost against a local emulator and a PR with a new high-severity finding fails the check.

### Phase 6: LLM explanations and polish

* \[ \] LLM-written explanations and remediation (never used for detection)
* \[ \] Evaluate explanation quality with the old `agent_evals` idea
* \[ \] Extra rules: unused role, public RDS, unencrypted RDS, table without primary key
* \[ \] Per-rule precision metrics on the fixture library
* \[ \] README: architecture diagram, rule catalog, limitations
* \[ \] One-command demo

## 5. Cross-cutting practices

* **Tests first.** Behavior tables in `SPEC.md` become parametrized tests.
* **One commit per task**, with clear messages.
* **CI from day one:** ruff, `mypy --strict`, pytest.
* **Fixture library target:** 30+ intentionally bad policies and migrations with expected findings.
* **Determinism:** same input gives identical findings, order and fingerprints.
* **Docs stay current:** update `SPEC.md` and `ARCHITECTURE.md` whenever a decision changes.

## 6. Decisions log

### Decided

| Decision | Choice |
| --- | --- |
| Architecture | Two auditors plus a small hand-written correlation layer |
| Core models | `dataclasses`, no third-party dependency |
| Pydantic | Only at the `api/` boundary (Phase 3) |
| Static AWS input | Normalised snapshot JSON and native `get-account-authorization-details` output |
| Snapshot and SQL | `EnvironmentSnapshot` has room for `sql_migrations`, so all rules share `Rule.check(snapshot)` |
| SQL dialect (v1) | Postgres only |
| Missing SQL baseline | Warning, pre-existing tables marked `uncertain`, optional `--baseline schema.sql` |
| Migration naming | All styles supported in v1 |
| Live testing | `aws-emulator` in Docker Compose, falling back to moto server or LocalStack |
| Rule set for Step 1 | The 10 AWS rules listed in `SPEC.md`; extra batch later |

### Open (confirm before Phase 3)

1. Do ignored findings that disappear stay `ignored`? (Recommended: yes, the suppression survives.)
2. Is `scope_key` set by the CLI (`--scope`) with a default, or derived automatically?
3. Raw snapshot storage: off by default, opt-in per project? (Recommended.)
4. Server-side scan endpoint: ingest only in v1? (Recommended.)

## 7. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| sqlglot does not parse some Postgres DDL | Regex fallback, `UNKNOWN` statements, uncertainty tracking, measure coverage on real migrations |
| False positives destroy trust | Mitigation fixtures, severity downgrade on conditions, skip on unknown data |
| Correlation becomes a pile of special cases | Cap at 4 to 5 hand-written rules with a declared link model |
| Emulator coverage gaps | Treat HTTP 501 as "service not covered", record in metadata, keep moto and LocalStack as fallbacks |
| Scope creep | Stop points after each phase, no features outside the plan without updating this file |
| Sensitive data in stored evidence | Redaction hook, never store secrets, snapshot storage off by default |