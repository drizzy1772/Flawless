# Flawless Database Design

## Overview & Storage Strategy

Phase 3 uses PostgreSQL to persist findings, finding statuses, and scan history. The API uses SQLAlchemy 2.0 async models with asyncpg. Pydantic schemas and mappers live at the API boundary. The SQL auditor's replay state lives in memory.

Use Alembic for the application schema and run the SQL auditor against the Alembic migrations in CI. Run persistence integration tests against PostgreSQL.

Redact evidence before storing it and exclude secrets from persisted data. Keep raw snapshot storage off by default. Per-project opt-in and the raw snapshot storage format remain open.

## Entity-Relationship Diagram

The diagram shows project ownership and scan membership through finding observations. The remaining tables are listed below.

```mermaid
erDiagram
    PROJECT ||--o{ SCAN : owns
    PROJECT ||--o{ FINDING : owns
    SCAN ||--o{ FINDING_OBSERVATION : records
    FINDING ||--o{ FINDING_OBSERVATION : appears_in

    FINDING {
        string project_id "Part of the upsert key"
        string fingerprint "Part of the upsert key"
        string status "Finding lifecycle state"
    }
```

## Tables & Schema Specifications

| Entity | Known data and relationships |
| --- | --- |
| Project | Owns scan history and provides the uniqueness boundary for findings. |
| Scan | Belongs to a project. Ingest must account for scan scope and whether the scan is partial. The source and default of `scope_key` remain open. |
| Finding | Belongs to a project. The ingest key is `(project_id, fingerprint)`. Findings track status and may include redacted evidence. |

The [Phase 3 specification](./SPEC-AWS.md#10-persistence-and-api-phase-3) names the physical tables `projects`, `scans`, `findings`, `finding_observations`, `finding_events`, `api_keys`, and optional `scan_snapshots`. Detailed column types, foreign keys, and the evidence format remain to be designed. The diagram uses logical types.

## Indexes & Constraints

- Enforce uniqueness on `(project_id, fingerprint)` to support conflict-safe upserts.
- Use PostgreSQL `varchar` with `CHECK` constraints for enumerated values, following the architecture decision for Alembic migrations.
- Exclude description and evidence from fingerprints so wording changes preserve finding identity and suppression.
- Additional indexes and physical foreign-key definitions remain to be specified.

## Key Queries / Diff Logic

- Upsert each reported finding by `(project_id, fingerprint)`. Deduplicate scans by `(project_id, snapshot_checksum, git_sha)`.
- Use one transaction per scan and serialize concurrent ingests for the same project with a deterministic PostgreSQL advisory lock. The specification lists `hashtextextended(project_id::text, 0)` and a 64-bit SHA-256 prefix as options.
- Use the finding status state machine to handle reopening and ignore expiry. Apply automatic resolution only when the finding’s rule succeeded, `scope_key` matches, and coverage had no anomalies. Partial scans must never resolve a finding based on its absence.
- Provide a scan diff through the API. Scan pairing and the exact diff query remain to be specified.
- Confirm whether an ignored finding that disappears should stay ignored. The roadmap recommends preserving the suppression.
- Decide whether the CLI supplies `scope_key` through `--scope` with a default, or the service derives it.

## SQL Migration Audit

The auditor targets PostgreSQL in v1. It discovers and orders Flyway versioned and repeatable migrations, golang-migrate up and down files, and files with numeric or timestamp prefixes. It splits statements with the sqlglot tokenizer, parses each statement, and uses a regex classifier for unsupported forms. Unclassified statements remain `UNKNOWN`. Measure parser coverage against real migrations.

Replay updates an in-memory `SchemaState`. If no baseline is available, warn and mark pre-existing tables uncertain. Skip state-based findings whose required state is unknown. Support an optional `--baseline schema.sql`.

Track transaction context, `lock_timeout`, and inline `flawless:ignore` and `flawless:rows` directives. An optional oracle test compares replayed state with a real PostgreSQL container.
