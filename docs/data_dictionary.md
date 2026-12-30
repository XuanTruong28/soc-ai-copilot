# Data Dictionary

## Warehouse reference

- Frozen source snapshot: soc-week1-v1
- Synthetic version: 2.0
- Random seed: 42
- Synthetic reference date: 2026-12-25
- Physical tables: 9
- Physical rows: 1,260,943
- Physical columns: 105
- Nullable columns: 26

All counts below refer to the frozen development dataset.

## Physical table registry

| Table | Grain | Rows | Main identifier |
|---|---|---:|---|
| dim_cve | One CVE in the union of public sources | 438469 | cve_id |
| fact_nvd | One CVE in the selected NVD feeds | 203947 | cve_id |
| fact_kev | One entry in the KEV catalog | 1867 | cve_id |
| fact_epss | One CVE score on the selected date | 434025 | cve_id, score_date |
| fact_tickets | One ticket at its final recorded state | 24918 | ticket_id |
| fact_ticket_events | One ticket update event | 141712 | event_id |
| dim_pnl | One synthetic business unit | 5 | pnl_id |
| dim_asset | One synthetic asset | 1000 | asset_id |
| fact_findings | One asset and CVE combination | 15000 | finding_id |

## Historical view

v_ticket_snapshot reconstructs the latest available ticket
state at each selected month end.

- Period: February 2016 through January 2017.
- Snapshot months: 12.
- Ticket-month rows: 248,938.
- Distinct historical tickets: 24,863.
- Grain: one ticket per snapshot month.

Historical view rows must not be added to physical warehouse rows.

## Approved conceptual relationships

| From | To | Key | Relationship |
|---|---|---|---|
| fact_findings | dim_asset | asset_id | many-to-one |
| dim_asset | dim_pnl | pnl_id | many-to-one |
| fact_findings | dim_cve | cve_id | many-to-one |
| fact_nvd | dim_cve | cve_id | one-to-one within snapshot |
| fact_kev | dim_cve | cve_id | one-to-one within snapshot |
| fact_epss | dim_cve | cve_id | one-to-one for the selected date |
| fact_ticket_events | fact_tickets | ticket_id | many-to-one |

The ticket dataset has no verified business relationship
with the vulnerability or synthetic asset datasets.

## Counting rules

| Question scope | Counting method |
|---|---|
| Number of findings | count() on fact_findings |
| Number of affected assets | uniqExact(asset_id) |
| Number of distinct vulnerabilities | uniqExact(cve_id) |
| Number of ticket updates | count() on fact_ticket_events |
| Number of final-state tickets | count() on fact_tickets |
| Historical ticket count | Count tickets within one snapshot month |
| Number of registered assets | count() on dim_asset |

## Reference business metrics (Primary-first, regenerated)

| Metric | Value |
|---|---:|
| Registered assets | 1000 |
| Scanned assets | 850 |
| Affected assets | 810 |
| Findings | 15000 |
| Distinct CVEs in findings | 8324 |
| KEV findings | 3000 |
| Overdue findings | 6524 |
| Overdue KEV findings | 1512 |
| Findings missing CVSS | 525 |
| Unknown overdue status | 525 |

## Interpretation rules

A finding represents a vulnerability on a specific asset.

A vulnerability may affect multiple assets.
An asset may have multiple vulnerabilities.

A KEV catalog entry describes known exploitation.
It does not independently establish whether a local asset
remains vulnerable.

CISA remediation deadlines and synthetic organization-specific
SLA deadlines have different meanings.

Missing CVSS is not equivalent to a score of zero.

Unknown overdue status must remain distinguishable from false.

## Business unit coverage

| Unit | Relevant behavior |
|---|---|
| PNL01 | Standard normalized status values |
| PNL02 | Alternative raw status names |
| PNL03 | Partial severity and SLA coverage |
| PNL04 | Scanned assets with zero critical findings |
| PNL05 | Assets without scan coverage |

A zero finding count is conclusive only when the corresponding
asset population has sufficient scan coverage.

## Ticket interpretation

The final-state ticket table contains 24,918 closed tickets.

Historical questions must use v_ticket_snapshot when the
requested date is covered.

For 2016-05-31, the historical reference contains 456 tickets
with the exact status Active.

Active must not automatically be interpreted as every open status.

## Physical column definitions

The following definitions are extracted from warehouse/schema.sql.

### dim_cve

| Column | ClickHouse type |
|---|---|
| cve_id | String |
| cve_year | Int64 |
| has_kev | Bool |
| has_nvd | Bool |
| has_epss | Bool |

### fact_nvd

| Column | ClickHouse type |
|---|---|
| cve_id | String |
| cve_year | Int64 |
| source_year | Int64 |
| published_at | DateTime64(6, 'UTC') |
| last_modified_at | DateTime64(6, 'UTC') |
| vuln_status | LowCardinality(String) |
| is_rejected | Bool |
| description | String |
| cwes | Nullable(String) |
| cvss_version | LowCardinality(Nullable(String)) |
| cvss_score | Nullable(Float64) |
| severity | LowCardinality(Nullable(String)) |
| cvss_source | LowCardinality(Nullable(String)) |
| cvss_vector | Nullable(String) |

### fact_kev

| Column | ClickHouse type |
|---|---|
| cve_id | String |
| vendor | LowCardinality(String) |
| product | LowCardinality(String) |
| vulnerability_name | String |
| date_added | Date |
| due_date | Date |
| description | String |
| required_action | String |
| ransomware_use | LowCardinality(String) |
| cwes | Nullable(String) |
| forensic_triage | LowCardinality(String) |
| notes | String |

### fact_epss

| Column | ClickHouse type |
|---|---|
| cve_id | String |
| epss_score | Float64 |
| percentile | Float64 |
| score_date | Date |
| model_version | LowCardinality(String) |

### fact_tickets

| Column | ClickHouse type |
|---|---|
| latest_event_id | Int64 |
| ticket_id | String |
| status | LowCardinality(String) |
| active | Bool |
| priority | LowCardinality(String) |
| impact | LowCardinality(String) |
| urgency | LowCardinality(String) |
| category | LowCardinality(Nullable(String)) |
| subcategory | LowCardinality(Nullable(String)) |
| assignment_group | LowCardinality(Nullable(String)) |
| assigned_to | LowCardinality(Nullable(String)) |
| reopen_count | Int64 |
| reassignment_count | Int64 |
| update_count | Int64 |
| made_sla | Bool |
| opened_at | DateTime64(6, 'UTC') |
| updated_at | DateTime64(6, 'UTC') |
| resolved_at | Nullable(DateTime64(6, 'UTC')) |
| closed_at | DateTime64(6, 'UTC') |
| closed_code | LowCardinality(Nullable(String)) |

### fact_ticket_events

| Column | ClickHouse type |
|---|---|
| event_id | Int64 |
| ticket_id | String |
| status | LowCardinality(String) |
| active | Bool |
| priority | LowCardinality(String) |
| impact | LowCardinality(String) |
| urgency | LowCardinality(String) |
| category | LowCardinality(Nullable(String)) |
| subcategory | LowCardinality(Nullable(String)) |
| assignment_group | LowCardinality(Nullable(String)) |
| assigned_to | LowCardinality(Nullable(String)) |
| reopen_count | Int64 |
| reassignment_count | Int64 |
| update_count | Int64 |
| made_sla | Bool |
| opened_at | DateTime64(6, 'UTC') |
| updated_at | DateTime64(6, 'UTC') |
| resolved_at | Nullable(DateTime64(6, 'UTC')) |
| closed_at | DateTime64(6, 'UTC') |
| closed_code | LowCardinality(Nullable(String)) |

### dim_pnl

| Column | ClickHouse type |
|---|---|
| pnl_id | String |
| pnl_name | String |
| snapshot_date | Date |
| is_synthetic | Bool |

### dim_asset

| Column | ClickHouse type |
|---|---|
| asset_id | String |
| hostname | String |
| asset_type | LowCardinality(String) |
| pnl_id | String |
| environment | LowCardinality(String) |
| asset_criticality | LowCardinality(String) |
| scan_status | LowCardinality(String) |
| last_scan_date | Nullable(Date) |
| snapshot_date | Date |
| is_synthetic | Bool |

### fact_findings

| Column | ClickHouse type |
|---|---|
| finding_id | String |
| asset_id | String |
| cve_id | String |
| severity | LowCardinality(Nullable(String)) |
| cvss_score | Nullable(Float64) |
| is_kev | Bool |
| status_raw | LowCardinality(String) |
| status | LowCardinality(String) |
| detected_at | Date |
| sla_days | Nullable(Int64) |
| due_date | Nullable(Date) |
| resolved_at | Nullable(Date) |
| is_overdue | Nullable(Bool) |
| snapshot_date | Date |
| is_synthetic | Bool |


## CVSS selection — Week 2 Phase 1

For fact_nvd skip entries without a baseScore. Prefer type Primary across
versions, then CVSS 4.0, 3.1, 3.0, 2.0, then source in lexical order.
Keep the first input entry on a tie. Primary denotes the feed role, not a
guarantee of NVD authorship. A selected score outside [0,10] fails the run.
Keep severity, source and vector from the same entry. No score means unknown.
SLA uses configured days by severity. A known due date is overdue only
before the snapshot date and when status is not RESOLVED.
Week 1 counts are historical. See phase1.json for paired rerun counts.

<!-- SOC31C -->
## Phiên bản dữ liệu

| Mốc | CVE riêng biệt trong finding | Finding quá hạn | Quá hạn thuộc KEV |
|---|---:|---:|---:|
| Tuần 1, quy tắc cũ | 8.371 | 6.455 | 1.562 |
| Tuần 2, ưu tiên Primary và sinh lại | 8.324 | 6.524 | 1.512 |

Cả hai cùng mốc 25/12/2026. Khi sinh lại có thay đổi cặp tài sản–CVE. Không quy toàn bộ chênh lệch cho riêng việc đổi điểm trên cùng cặp.

[Trích xuất so sánh CVSS](phase1.json) · [Đối chiếu trực tiếp](verification.md). Bản trích xuất chỉ chứa các chỉ số đã chọn.
<!-- /SOC31C -->
