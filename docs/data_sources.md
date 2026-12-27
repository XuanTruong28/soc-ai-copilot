# Data Sources and Provenance

## Snapshot policy

The project uses a frozen snapshot to ensure reproducibility.

Snapshot identifier: soc-week1-v1

The original snapshot contains six downloaded files and
781,551 source records.

Source file metadata and checksums are maintained in
data/manifest.json.

Changing the source snapshot requires an explicit dataset
version change and a new evaluation baseline.

## Source registry

The first six rows describe the frozen downloads. Their record counts sum to 781,551. The final three rows describe simulated tables generated with seed 42 and are excluded from that total. See the sections below for attribution and usage details.

| Source | One row represents | Key fields | Rows | Time coverage and meaning | License or usage notes |
|---|---|---|---:|---|---|
| CISA KEV | One CVE in the catalog | cveID, vendorProject, product, dateAdded, dueDate | 1,867 | 2021-11-03 to 2026-12-23 by dateAdded | CC0, per project source notes |
| NVD 2024 | One CVE record | id, published, lastModified, vulnStatus, metrics | 39,393 | 2023-11-28 to 2026-12-17 by published_at | NVD attribution and third-party conditions below |
| NVD 2025 | One CVE record | id, published, lastModified, vulnStatus, metrics | 45,781 | 2025-01-01 to 2026-12-23 by published_at | NVD attribution and third-party conditions below |
| NVD 2026 | One CVE record | id, published, lastModified, vulnStatus, metrics | 118,773 | 2026-01-01 to 2026-12-24 by published_at | NVD attribution and third-party conditions below |
| FIRST EPSS | One CVE score on the selected day | cve, epss, percentile | 434,025 | 2026-12-24 only | Attribute FIRST. Obtain the file directly. Do not redistribute the raw snapshot. |
| UCI Incident Log | One update event for a ticket | number, incident_state, priority, opened_at, sys_updated_at | 141,712 | 2016-02-29 to 2017-02-18 by event updated_at | CC BY 4.0, attribution below |
| Synthetic business units | One simulated business unit | pnl_id, pnl_name, snapshot_date | 5 | 2026-12-25 snapshot | Generated locally. No separate license specified. |
| Synthetic assets | One registered asset | asset_id, pnl_id, scan_status, last_scan_date | 1,000 | 2026-12-25 snapshot | Generated locally. No separate license specified. |
| Synthetic findings | One asset and CVE pair | finding_id, asset_id, cve_id, is_kev, is_overdue, due_date | 15,000 | 2026-12-25 snapshot | Simulated assignments. Public CVE data retains source conditions. |

## Observed date ranges in the processed data

Source: `W1_2_1_SOURCE_COVERAGE.txt` (W1.2.1, frozen Parquet files). Values are the earliest and latest non-null observations. The timestamp columns carry no time zone in Parquet. These bounds alone cannot establish continuous coverage.

| Table | Field | Earliest | Latest | Null rows |
|---|---|---|---|---:|
| `fact_nvd` | `published_at` | 2023-11-28 00:15:07.140000 | 2026-12-24 07:17:29.680000 | 0 |
| `fact_nvd` | `last_modified_at` | 2023-11-28 00:15:07.140000 | 2026-12-24 07:17:29.963000 | 0 |
| `fact_kev` | `date_added` | 2021-11-03 | 2026-12-23 | 0 |
| `fact_kev` | `due_date` | 2021-11-17 | 2027-01-01 | 0 |
| `fact_epss` | `score_date` | 2026-12-24 | 2026-12-24 | 0 |
| `fact_ticket_events` | `opened_at` | 2016-02-29 01:16:00 | 2017-02-16 14:17:00 | 0 |
| `fact_ticket_events` | `updated_at` | 2016-02-29 01:23:00 | 2017-02-18 15:00:00 | 0 |
| `fact_ticket_events` | `resolved_at` | 2016-02-29 09:04:00 | 2017-02-17 00:47:00 | 3,141 |
| `fact_ticket_events` | `closed_at` | 2016-02-29 17:47:00 | 2017-02-18 15:00:00 | 0 |
| `fact_tickets` | `opened_at` | 2016-02-29 01:16:00 | 2017-02-16 14:17:00 | 0 |
| `fact_tickets` | `updated_at` | 2016-02-29 17:47:00 | 2017-02-18 15:00:00 | 0 |
| `fact_tickets` | `resolved_at` | 2016-02-29 09:04:00 | 2017-02-17 00:47:00 | 1,556 |
| `fact_tickets` | `closed_at` | 2016-02-29 17:47:00 | 2017-02-18 15:00:00 | 0 |

## How to interpret the dates and counts

- The NVD groups use the year in the CVE ID. For publication questions, filter on `published_at`. The 2024 group includes a 2023-11-28 publication, so the snapshot cannot establish complete coverage of all 2023 CVEs.
- KEV `date_added` tracks inclusion in the catalog. The latest `due_date` (2027-01-01) is a remediation deadline. Local overdue status uses the synthetic SLA.
- EPSS covers a single scoring date. A trend requires additional daily snapshots.
- Missing `resolved_at` affects 3,141 event rows and 1,556 final ticket rows. Use the ticket table for ticket counts. A missing resolution timestamp alone cannot establish that a ticket is still open.
- The UCI log contains 24,918 distinct tickets. Use fact_tickets for final recorded states and fact_ticket_events for updates. Historical monthly snapshots cover February 2016 through January 2017.
- The synthetic snapshot contains 850 scanned assets out of 1,000 registered assets. A missing scan cannot establish a zero finding count.
- Of 15,000 findings, 525 have unknown overdue status. The 1,562 overdue KEV findings count recorded asset-CVE pairs with both flags true. They do not count distinct CVEs or distinct assets.

## CISA Known Exploited Vulnerabilities

Source: https://github.com/cisagov/kev-data

Original format: CSV.

Main fields:

- cveID
- vendorProject
- product
- vulnerabilityName
- dateAdded
- dueDate
- requiredAction
- cwes

Usage: known exploitation status and catalog remediation dates.

License: CC0.

## National Vulnerability Database

Source: https://nvd.nist.gov/vuln/data-feeds

Original format: compressed JSON 2.0 annual feeds.

Main fields:

- id
- published
- lastModified
- vulnStatus
- metrics
- weaknesses
- descriptions

The selected feeds contain 203,947 distinct CVEs.

Feed year refers to the CVE identifier year.
Publication dates may extend beyond that year.

The processed table preserves rejected records using is_rejected.

There are 4,439 rejected records and 10,784 records without
an extracted CVSS score.

Usage: severity, weakness classification and publication metadata.

Terms: follow NIST and NVD data usage and attribution terms.
Third-party content may carry separate conditions.

This product uses data from the NVD but is not endorsed or
certified by the NVD.

## FIRST Exploit Prediction Scoring System

Source: https://www.first.org/epss/data_stats

Original format: compressed CSV.

Selected date: 2026-12-24.

Main fields:

- cve
- epss
- percentile

Usage: estimated exploitation probability and relative ranking.

The score is a probability, not proof of confirmed exploitation.

Distribution policy: attribute FIRST EPSS and obtain the source
file directly from FIRST. Raw EPSS files are excluded from Git.

No additional redistribution rights are assumed.

## UCI Incident Management Process Enriched Event Log

Source: https://archive.ics.uci.edu/dataset/498/incident+management+process+enriched+event+log

Original format: ZIP containing CSV.

Main fields:

- number
- incident_state
- priority
- opened_at
- sys_updated_at
- resolved_at
- closed_at

The source contains 141,712 update events for 24,918 tickets.

Processed outputs include an event-level table and a final-state
ticket table.

License: Creative Commons Attribution 4.0 International.

License URL: https://creativecommons.org/licenses/by/4.0/

Attribution: UCI Machine Learning Repository, Incident management
process enriched event log, dataset 498.

Transformations include field normalization, type conversion
and final-state reconstruction.

## Synthetic dataset

Generation script: scripts/generate_assets.py

Local configuration: configs/synthetic.yaml

Shareable configuration template: configs/synthetic.example.yaml

Version: 2.0

Seed: 42

The synthetic dataset represents five business units,
1,000 assets and 15,000 findings.

CVE identifiers originate from the selected public datasets.

Asset assignments, scan coverage, remediation states and
business-unit scenarios are simulated.

The synthetic dataset does not describe production infrastructure.

## Cross-source coverage

| Metric | Count |
|---|---:|
| Union of distinct CVEs | 438469 |
| CVEs in NVD | 203947 |
| CVEs in KEV | 1867 |
| CVEs in EPSS | 434025 |
| CVEs present in all three sources | 643 |
| KEV entries outside selected NVD feeds | 1224 |
| NVD entries without EPSS | 4444 |

Missing source coverage must be preserved during joins.

## Storage policy

Raw downloads, generated Parquet data and local experiment
outputs are excluded from version control.

Source scripts and approved configuration templates are retained.
