# SOC AI Copilot Architecture

[Project overview](../README.md) · [Warehouse runbook](RUNBOOK.md) · [Data dictionary](data_dictionary.md)

## System boundary at checkpoint 10.8.5

The system executes a structured business query against a local warehouse. A developer or test supplies a `SemanticQuery`. The executor returns a `SemanticResult` for interpretation. Natural-language intent extraction, automatic fact selection, coverage diagnosis and user-facing answers are future work.

## From a question to evidence

The caller chooses the population and counting grain. The executor coordinates validation, compilation and read-only execution. SQL and parameters stay within the trusted application.

```mermaid
flowchart TD
    Q[SemanticQuery] --> E[QueryExecutor]
    E --> V[Validate scope and types]
    C[Loaded YAML catalog] --> V
    C --> B[Compile parameterized SQL]
    V -->|Valid| B
    V -->|Invalid| F[Failure status]
    B -->|Compiled| H[Check local account and limits]
    B -->|Rejected| F
    H -->|Allowed| D[ClickHouse SELECT]
    H -->|Denied| F
    D -->|Rows| R[SemanticResult with evidence]
    D -->|Error| F
    F --> X[SemanticResult without rows]
```

| Component | Responsibility |
|---|---|
| `semantic_layer/models.py` | Defines query, compiled plan, evidence, diagnostic and result contracts |
| `semantic_layer/catalog_loader.py` | Loads the catalog and identifies its version and fingerprint |
| `semantic_layer/validator.py` | Validates the requested fact, measures, dimensions, filters, time scope, joins and limit |
| `semantic_layer/compiler.py` | Rechecks validated metadata, builds joins and aggregations, and binds values including LIMIT |
| `semantic_layer/executor.py` | Accepts a SemanticQuery, invokes validation and compilation, checks the agent session settings, performs HTTP requests and constructs a result |

The executor rejects raw SQL and externally supplied compiled plans as input. The compiler checks that the validated query still matches the catalog. A valid filter may still be absent from a request. Only a comparison with the original question can reveal that omission.

## Catalog and counting rules

The active definitions live in `semantic_layer/catalog/`. The empty YAML placeholders directly under `semantic_layer/` are outside this catalog.

| File | Meaning | Example decision |
|---|---|---|
| `facts.yaml` | Entity, row grain and physical source | Use final tickets, event history or a monthly snapshot |
| `measures.yaml` | Aggregation and measure-specific conditions | Count findings or distinct affected assets |
| `dimensions.yaml` | Grouping and filtering fields | Apply KEV membership and overdue flags |
| `relationships.yaml` | Approved join paths and cardinality | Relate findings to their owning assets |

For the [worked example](RUNBOOK.md#run-a-verified-example), the `findings` fact uses `finding_count` with both `is_kev = true` and `is_overdue = true`. The snapshot gives 1,512 asset–CVE pairs. Omitting KEV gives 6,524. The difference of 5,012 illustrates a scope error even though both statements execute successfully.

## Warehouse construction

| Stage | Entry points and outputs |
|---|---|
| Freeze and verify | Six local inputs for `soc-week1-v1`, checksums in `data/manifest.json`, validation by `scripts/validate_data.py` |
| Transform | `scripts/transform_data.py` produces processed Parquet tables |
| Simulate and audit | `scripts/generate_assets.py` uses Synthetic V2 and seed 42. `scripts/audit_data.py` checks the generated data |
| Provision | `scripts/setup_permissions.py` configures accounts. `scripts/generate_schema.py` generates DDL. Apply `warehouse/schema.sql` before loading |
| Load | `scripts/load_data.py` loads and verifies the physical tables. Apply `warehouse/views.sql` after loading |
| Validate | `scripts/validate_ticket_snapshot.py` and `scripts/validate_business_metrics.py` check historical and business reference values |
| Inspect | `scripts/inspect_schema.py` and `scripts/inspect_repository.py` inspect schema and project state |

The development warehouse contains nine physical MergeTree tables with 1,260,943 rows and 105 columns in total. The historical view is separate from those totals.

| Domain | Physical tables | Time and counting scope |
|---|---|---|
| Public CVE data | `dim_cve`, `fact_nvd`, `fact_kev`, `fact_epss` | Source membership varies. EPSS covers one date. A missing join does not establish zero risk. |
| Tickets | `fact_ticket_events`, `fact_tickets` | 141,712 updates represent 24,918 tickets. For historical state use `v_ticket_snapshot`, one ticket per month from February 2016 through January 2017. |
| Synthetic inventory | `dim_pnl`, `dim_asset`, `fact_findings` | Five business units, 1,000 assets and 15,000 findings on 2026-12-25. Scan and SLA coverage vary. |

See [source coverage](data_sources.md) for observed date ranges. The caller supplies the dataset version recorded in evidence. That label alone cannot verify which snapshot is loaded. Use the manifest and reference checks before comparing runs.

## Execution boundary and limits

Docker Compose binds the ClickHouse ports to loopback. The executor uses HTTP on `CLICKHOUSE_HTTP_PORT` (default 8123). The optional native host port follows `CLICKHOUSE_NATIVE_PORT` (Compose default 9000, previously configured locally as 19000). The executor does not use the native port.

The local `.env` provides credentials for `soc_agent` on `soc_warehouse`. The executor checks identity, database, read-only mode, overflow behavior and the row cap before sending the compiled SELECT. Provisioning and permission checks remain separate from this runtime check.

| Control | Verified local profile at preflight |
|---|---|
| Access | Read-only mode 1 with SELECT on the warehouse |
| Query time | 10 seconds on the server |
| Result size | 1,000 rows |
| Memory and threads | 512 MiB and 2 threads |
| Result and timeout overflow | Throw an error |

The Python HTTP connection uses a 15-second socket timeout and an 8 MiB response cap. The query path sends typed parameters separately from SQL and parses JSONEachRow. Keep SQL, parameters and full evidence private because filter values may contain internal identifiers.

## Interpreting results

| Observation | Meaning and next check |
|---|---|
| Success with no rows | No rows matched this request. Check the population, time window and filters. |
| One numeric zero | A scalar zero needs complete coverage and a control query before a verified-zero answer. |
| NULL value | The value is unavailable. Preserve it when reporting missing scores or SLA data. |
| More rows than requested | Below the server cap, the executor requests one extra row and marks confirmed truncation. Evidence records the actual bound limit. |
| Exactly 1,000 rows at a limit of 1,000 | The executor cannot probe row 1,001. It emits an unverified-result diagnostic. A false truncation flag alone cannot prove completeness. |
| Permission, timeout or resource failure | Report the execution status and avoid deriving a business count from absent rows. |

Successful execution starts with coverage `UNKNOWN` and answer status `UNASSESSED`. Evidence records the query ID, dataset and catalog versions, counting scope, SQL and bound parameters. The result separately records elapsed execution time. The executor does not automatically diagnose missing filters or verify zero answers.

## Verification and pending work

The recorded 10.8.5 run passed all 653 tests, including 481 unit tests, 86 compiler integration tests and 86 executor integration tests. The integration suites exercise the same business cases through two execution paths. All 13 monitored files kept their checksums during that run.

A local rebuild passed 656 checks after the CVSS correction. The later
682-test run passed against the rebuilt warehouse. A fresh-machine run
remains pending. The [runbook](RUNBOOK.md) documents the image digest.
The [evaluation plan](evaluation.md) defines the fact selection experiment.

## Filter and time semantics

Vendor, product, hostname and business-unit IDs are matched without regard
to case. The executor checks each literal against its reference domain.
A missing value prompts clarification. A valid value can still produce zero
after other filters. This alone does not establish complete scan coverage.
Grouping requires the time dimension in the output, except for a valid
monthly snapshot scope. Validation diagnostics retain the field and reason.
Ambiguous ticket status requests clarification before data execution.

<!-- SOC31C -->
## Week 2 checkpoint

See the [current evaluation protocol](evaluation.md#fact-selection-experiment) and [Week 2 validation](verification.md). The original data/validation_summary.json must be interpreted with its input version. Cross-machine setup remains unverified.
<!-- /SOC31C -->


<!-- WEEK2_CURRENT_PLAN -->
## Tài liệu tuần 2 hiện hành

Kế hoạch chọn fact được quản lý tại [kế hoạch đánh giá](evaluation.md). Các mốc kiểm chứng lịch sử ở trên giữ nguyên phạm vi và phiên bản của lần ghi nhận.
