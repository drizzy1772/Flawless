# flawless: Technical Specification

Status: draft v0.2. Companion to `PLAN.md` and `ARCHITECTURE.md`.

## 1. Overview and scope

**flawless** is a static-analysis tool with two auditors and a correlation layer:

* **AWS auditor:** IAM policies, trust policies, S3 bucket policies, security groups, IAM hygiene.
* **SQL auditor:** replays Postgres migrations in order and flags risky changes.
* **Correlation layer:** combines findings from both into attack-path findings.

**In scope (v1):** static files, live AWS scanning through boto3, Postgres SQL, CLI, findings database, REST API, CI gating.

**Out of scope (v1):** Terraform plans, full IAM policy evaluation (SCPs, permission boundaries, resource-policy interplay), MySQL and other SQL dialects, dynamic SQL analysis, remediation automation, multi-tenant user management.

## 2. Architecture

Collectors (`StaticCollector`, `LiveAWSCollector`, `SqlMigrationLoader`) -> `EnvironmentSnapshot` (contract) -> AWS rules + SQL rules -> `Findings` -> Correlation -> CLI / JSON / HTML or API + Postgres.

**Boundary rules**

* `rules/` and `correlation/` import only from `models/`. They never import collectors.
* The core never imports `api/`. `api/` imports the core.
* Pydantic exists only in `api/`. Conversion lives in `api/mappers.py`.
* Rules are pure: no I/O, no mutation, no `now()`.

## 3. Repository structure

```text
flawless/
├── pyproject.toml
├── README.md  PLAN.md  SPEC.md  ARCHITECTURE.md
├── environment.example.yaml
├── docs/                      # architecture, rule catalog, snapshot schema
├── src/flawless/
│   ├── models/                # common, policy, finding, snapshot
│   ├── collectors/            # base, static, live
│   ├── rules/                 # base, helpers, aws/
│   ├── sql/                   # migration discovery, replay engine, SQL rules
│   ├── correlation/           # cross-auditor rules
│   ├── report/                # text, json, html
│   ├── engine.py
│   └── cli.py
├── api/                       # FastAPI, SQLAlchemy, Alembic, Pydantic (Phase 3)
└── tests/
    ├── fixtures/{aws,sql}/
    └── ...
```

## 4. Data contracts

### 4.1 Finding

Shared by all three auditors.

| Field | Type | Notes |
| --- | --- | --- |
| `rule_id` | string | e.g. `IAM-001`, `SQL-004`, `COR-001` |
| `title` | string | From rule metadata |
| `severity` | enum | info, low, medium, high, critical (ordered) |
| `category` | enum | iam, network, storage, database, correlation |
| `auditor` | enum | iam, sql, correlation |
| `resource` | ResourceRef | `{type, id, arn?}`, the primary offender |
| `related` | list of ResourceRef | Additional resources (used by correlation) |
| `description` | string | Specific to this resource |
| `remediation` | string | How to fix |
| `evidence` | object | Machine-readable proof: policy name, statement index, matched actions, ports, normalised SQL facts |
| `location` | `{path, line?, statement_index?}` | For files |
| `references`, `tags` | list of strings | Docs links, labels |
| `discriminator` | string | Separates several findings of one rule on one resource |
| `source` | static or live | Copied from the snapshot |
| `fingerprint` | string | Hash of rule id, resource type, resource id and discriminator |

**Fingerprint rule:** it must not include the description or evidence, so it stays stable when text changes. It is the key for suppression, diffing in CI and database deduplication.

**Result wrapper:** `AuditResult` holds findings, `rules_run`, `rules_succeeded`, `errors`, `anomalies` and a severity summary. A crashing rule is recorded in `errors` and never aborts the scan.

### 4.2 EnvironmentSnapshot

The only object rules and the correlator may read.

**Top level:** `schema_version`, `source` (static or live), `account_id`, `region`, `collected_at`, `endpoint_url`, resource collections, `links`, `sql_migrations`, `sql_baseline`, `sql_table_hints`, `metadata`.

| Collection | Key fields |
| --- | --- |
| `users` | name, arn, `password_enabled`, `mfa_enabled`, access keys (id, status, created_at, last_used_at), attached policy ARNs, inline policies, groups |
| `roles` | name, arn, trust policy, attached policy ARNs, inline policies, permissions boundary, created_at, `last_used_at`, `service_linked` |
| `policies` | arn (unique id), name, document, `aws_managed` |
| `buckets` | name, policy, `public_access_blocked` |
| `security_groups` | id, name, vpc_id, ingress rules (protocol, from/to port, IPv4 and IPv6 CIDRs, source SG ids) |
| `rds_instances` | identifier, arn, engine, port, `publicly_accessible`, `storage_encrypted`, `iam_auth_enabled`, `security_group_ids` |
| `links` | source ref, target ref, kind (`can_connect`, `protected_by`, `can_assume`), origin (`declared` or `discovered`), note |
| `sql_migrations` | id (relative path), version, name, sql, checksum, dialect, `transactional` (bool or unknown), `database` (optional ref to an RDS instance) |
| `sql_baseline` | optional schema dump used to seed the replay state |
| `sql_table_hints` | table name to `{est_rows}` |

**Conventions**

1. `None` means unknown, not false. Rules skip, never guess.
2. Time-based rules use `collected_at`, never `now()`.
3. Policy documents are normalised once (section 4.3).
4. `from_dict(to_dict(snapshot)) == snapshot` (lossless round trip). A live scan can be saved and re-audited offline.
5. Links carry `origin`. The correlator treats declared and discovered links identically; reports show which was used.

**Which source fills what**

| Data | Static | Live (boto3) |
| --- | --- | --- |
| Policies and trust policies | From files | `get_account_authorization_details` |
| MFA, console access, key age | Usually unknown | Credential report, `list_access_keys` |
| Role `last_used_at` | Unknown | `get_role` |
| Security groups | From files | `describe_security_groups` |
| RDS to security group link | Declared in YAML | `describe_db_instances` (`VpcSecurityGroups`), discovered |
| Role to database link | Declared in YAML | Inferred from `rds-db:connect` in the role's policies, discovered |

The native `get-account-authorization-details` export contains users, groups, roles and policies but no MFA, key-age or last-used data, so those fields stay unknown and the dependent rules skip.

### 4.3 Policy normalisation

| Input | Normalised |
| --- | --- |
| `Action` as string | One-element tuple |
| `Action` missing | Empty tuple |
| `Statement` as a single object | One-statement document |
| `Principal: "*"` | `{"AWS": ("*",)}` |
| `Principal: {"AWS": "arn"}` | `{"AWS": ("arn",)}` |
| `Principal: {"Service": "..."}` | Preserved under `Service` |
| `Effect` in any letter case | Compared case-insensitively |
| Condition operators (`StringEquals`, `ForAnyValue:...`) | `condition_keys`: all keys lower-cased across operators; non-object operands ignored |
| Document given as JSON string | Parsed; URL-decoded first if it starts with `%7B` |
| Missing or unknown `Effect` | `PolicyParseError` naming the problem |

The collector catches `PolicyParseError` per policy and records an anomaly. Round trip holds on the normalised form only. `NotPrincipal` is not supported in v1 (document the decision in code).

## 5. Collectors

`BaseCollector.collect() -> EnvironmentSnapshot`, plus a `name`.

* **StaticCollector:** reads normalised snapshot JSON/YAML, native `get-account-authorization-details` output, or a bare policy document. Optionally merges an `environment.yaml` overlay (account id and declared links such as `role:app-backend -> rds:orders-db`).
* **SqlMigrationLoader:** discovers and orders migration files (section 8.1).
* **LiveAWSCollector (Phase 5):** boto3 with config `endpoint_url`, `region`, `profile`, `ca_bundle`, resolved as CLI flag, then `AWS_ENDPOINT_URL`, then default. Treats HTTP 501 as "service not covered": degrade gracefully and record the gap in `snapshot.metadata` and scan anomalies. Findings that depend on a gap must not be auto-fixed (section 10.3).

## 6. Rule framework

* **RuleMeta:** id, title, default severity, category, auditor, description, remediation, references, tags.
* **`Rule.check(snapshot)`** returns findings. Pure and deterministic.
* **Per-rule config** (e.g. `max_age_days`) passed at construction from a config file.
* **Registry:** registers rules and rejects duplicate IDs.
* **Severity adjustment:** a rule may lower its own severity for a mitigating factor, and must say so in `evidence`.
* **Engine:** runs the selected rules, records `rules_succeeded` and `errors`, filters by `--min-severity`, and sorts by severity (descending), rule id, resource id.

## 7. AWS rules (v1)

| ID | Detects | Severity | Logic and guards |
| --- | --- | --- | --- |
| IAM-001 | Admin wildcard | Critical (High if conditioned) | Allow `Action: "*"` on `Resource: "*"`, or AWS-managed `AdministratorAccess` attached |
| IAM-002 | Service-wide wildcard on all resources | High (Critical for `iam:*`, `organizations:*`) | Any `svc:*` on `*`. Skip statements IAM-001 already covers |
| IAM-003 | `NotAction` with Allow | High | Grants everything except the listed actions. `NotResource` only flagged with broad actions |
| IAM-004 | Privilege-escalation actions on `*` | High | `iam:PassRole`, `CreateAccessKey`, `CreatePolicyVersion`, `Attach*Policy`, `Put*Policy`, `UpdateAssumeRolePolicy`, etc.; expand wildcards against the list. `PassRole` exempt with an `iam:PassedToService` condition. Skip IAM-001 and IAM-002 hits |
| IAM-005 | Role trust policy open to everyone | Critical; High if conditions lack a restricting key | `Principal: "*"`. Restricting keys: `aws:PrincipalOrgID`, `aws:SourceAccount`, `aws:SourceArn`, `sts:ExternalId`, etc. |
| IAM-006 | Cross-account trust without ExternalId, MFA or OrgID condition | Medium | Principal account differs from `account_id`. Skip when `account_id` unknown |
| IAM-007 | Console user without MFA | High | `password_enabled` true and `mfa_enabled` false. Skip if either unknown |
| IAM-008 | Stale active access key | Medium | Older than `max_age_days` (default 90) relative to `collected_at`. Skip if `created_at` unknown |
| S3-001 | Public bucket policy | Critical if write-capable, else High | Allow with public principal and no restricting condition. Skip when `public_access_blocked` is true |
| NET-001 | Security group open to the world on a sensitive port | Critical for DB ports or all ports; High for SSH and RDP | `0.0.0.0/0` or `::/0`. Check port-range overlap, not equality. Protocol `-1` means all traffic. List attached RDS instances in evidence |

## 8. SQL auditor

Postgres only in v1. Dialect: sqlglot `postgres`.

### 8.1 Replay pipeline

`files -> order -> split -> parse -> classify -> apply to state -> StatementEvents`

1. **Ordering:** by parsed version, then filename. Styles: Flyway `V12__name.sql` and `R__name.sql`, golang-migrate `0012_name.up.sql` (skip `.down.sql`), plain numeric and timestamp prefixes.
2. **Splitting:** cut at top-level semicolons using the sqlglot tokenizer, then parse each segment on its own. Verify that dollar-quoted bodies are not split.
3. **Parsing and fallback:** sqlglot first. A small regex classifier handles statements it degrades (`GRANT`, `CREATE INDEX CONCURRENTLY`, `VALIDATE CONSTRAINT`, `SET lock_timeout`).
4. **Templating:** optional neutralisation of Flyway `${placeholders}`. Anything still unparseable becomes `UNKNOWN`.
5. **Purity:** replay is a deterministic pure function of the migrations and options, memoised on checksums. Rules obtain it through `get_timeline(snapshot)`, so `Rule.check(snapshot)` is unchanged.

### 8.2 State model & transitions

* `SchemaState` tracks `tables` (`qualified_name -> Table`), columns, PK, unique constraints, FKs, indexes, `created_in`, and `uncertain` flag.
* Track constraints and indexes **by definition, not by name**.
* `in_transaction`, `lock_timeout`, and inline directives (`-- flawless:ignore SQL-004 reason`, `-- flawless:rows orders=5000000`) are tracked per statement.

### 8.3 SQL rules (v1)

| ID | Detects | Severity | State used and guards |
| --- | --- | --- | --- |
| SQL-001 | `DROP TABLE`, `DROP COLUMN`, `DROP SCHEMA` | High; `DROP COLUMN` Medium; `CASCADE` or schema Critical | Skip tables created and dropped in the same migration |
| SQL-002 | `DELETE` or `UPDATE` without `WHERE` | High; Critical if table hint is large | Skip tables created earlier in the same migration |
| SQL-003 | `TRUNCATE` | High; Critical with `CASCADE` | Same-migration guard |
| SQL-004 | `CREATE INDEX` without `CONCURRENTLY` on an existing table | Medium; High above row threshold | Table must have been created in a different migration |
| SQL-005 | `CREATE INDEX CONCURRENTLY` inside a transaction | High | Uses transaction context |
| SQL-006 | `ADD COLUMN ... NOT NULL` without default on an existing table | High | Skip if the table is uncertain |
| SQL-007 | Rewrite or long-lock `ALTER` | High for rewrites; Medium for validation scans | `lock_timeout` lowers severity |
| SQL-008 | Foreign key without a supporting index | Medium | Evaluated at end of timeline |
| SQL-009 | Over-broad grants (`GRANT ALL`, `TO PUBLIC`, `WITH GRANT OPTION`) | High; Critical when `PUBLIC` gets write privileges | Structured grantees and objects in evidence |
| SQL-010 | Risky roles (`SUPERUSER`, `CREATEROLE`, `BYPASSRLS`, hard-coded password literal) | High; Critical for literal password | Never copy the password value into the finding |

## 9. Correlation layer

Hand-written rules joining AWS and SQL findings through declared (`environment.yaml`) or discovered links:

| ID | Attack path | Combines |
| --- | --- | --- |
| COR-001 | Open database exposure | World-open DB port (NET-001) attached to DB X + broad grants (SQL-009) on X |
| COR-002 | Over-privileged database access | Role with `rds-db:connect` on `*` + `GRANT ALL` (SQL-009) on DB X |
| COR-003 | Destructive change by a risky role | Admin-like role (IAM-001, IAM-002) reaching DB X + destructive SQL (SQL-001, SQL-003) for X |
| COR-004 | Privilege escalation to data | Role A with `iam:PassRole` on `*` (IAM-004) + role B with access to DB X |

## 10. Persistence and API (Phase 3)

* **Stack:** SQLAlchemy 2.0 async with `asyncpg`, Alembic, FastAPI.
* **Layering:** routers -> services (ingest, status, queries) -> repositories -> ORM models.
* **Tables:** `projects`, `scans`, `findings`, `finding_observations`, `finding_events`, `api_keys`, `scan_snapshots` (optional, off by default).
* **Ingest:** one transaction per scan guarded by deterministic advisory lock (`hashtextextended(project_id::text, 0)` or 64-bit SHA-256 prefix), idempotent on `(project_id, snapshot_checksum, git_sha)`, bulk upsert by `(project_id, fingerprint)`, auto-fix only when rule succeeded, `scope_key` matches, and coverage had no anomalies.

## 11. CLI

| Command | Purpose |
| --- | --- |
| `flawless audit <path>` | Run the AWS and SQL auditors on files |
| `flawless rules` | List the rule catalog |
| `flawless collect --live` | Phase 5: save a live scan as snapshot JSON |

Exit codes: `0` (clean / below `--fail-on`), `1` (finding >= `--fail-on`), `2` (usage or internal error).