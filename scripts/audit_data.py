"""
SOC AI Copilot - Comprehensive Data Quality Audit

Official inputs:
    data/raw/
    data/processed/
    data/synthetic/v2/

No synthetic V1 dependency.

Exit codes:
    0 - Mandatory checks passed
    1 - Data quality failure
    2 - Execution error
"""

import csv
import gzip
import hashlib
import io
import json
import sys
import time
import zipfile

from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import ijson
import polars as pl
import yaml


if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


# ============================================================
# PATHS AND DATASET REGISTRY
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

RAW = ROOT / "data/raw"
REAL = ROOT / "data/processed"
V2 = ROOT / "data/synthetic/v2"

RESULTS = ROOT / "experiments/results"

MANIFEST = ROOT / "data/manifest.json"
CONFIG = ROOT / "configs/synthetic.yaml"
GENERATOR = ROOT / "scripts/generate_assets.py"

TRANSFORM_REPORT = RESULTS / "data_transformation.json"
GENERATION_REPORT = RESULTS / "v2/synthetic_generation.json"
AUDIT_REPORT = RESULTS / "v2/data_audit.json"

SNAPSHOT_ID = "soc-week1-v1"
VERSION = "2.0"

REAL_TABLES = {
    "dim_cve": 438469,
    "fact_nvd": 203947,
    "fact_kev": 1867,
    "fact_epss": 434025,
    "fact_ticket_events": 141712,
    "fact_tickets": 24918,
}

SYNTHETIC_TABLES = {
    "dim_pnl": 5,
    "dim_asset": 1000,
    "fact_findings": 15000,
}

EXPECTED = {
    **REAL_TABLES,
    **SYNTHETIC_TABLES
}

RAW_FILES = {
    "cisa_kev":
        RAW / "cisa_kev/known_exploited_vulnerabilities.csv",
    "nvd_2024":
        RAW / "nvd/nvdcve-2.0-2024.json.gz",
    "nvd_2025":
        RAW / "nvd/nvdcve-2.0-2025.json.gz",
    "nvd_2026":
        RAW / "nvd/nvdcve-2.0-2026.json.gz",
    "first_epss":
        RAW / "epss/epss_scores-current.csv.gz",
    "uci_incident":
        RAW / "uci/incident_event_log.zip",
}

KEYS = {
    "dim_cve": "cve_id",
    "fact_nvd": "cve_id",
    "fact_kev": "cve_id",
    "fact_epss": "cve_id",
    "fact_ticket_events": "event_id",
    "fact_tickets": "ticket_id",
    "dim_pnl": "pnl_id",
    "dim_asset": "asset_id",
    "fact_findings": "finding_id",
}

REPORT = {
    "snapshot_id": SNAPSHOT_ID,
    "synthetic_version": VERSION,
    "checks": [],
    "warnings": [],
    "errors": [],
    "tables": {},
    "statistics": {},
}

CURRENT_SECTION = ""


# ============================================================
# GENERAL UTILITIES
# ============================================================

class AuditFailure(Exception):
    pass


def section(title):
    global CURRENT_SECTION

    CURRENT_SECTION = title

    print("\n" + "=" * 76)
    print(title)
    print("=" * 76)


def check(name, condition, detail=None, fatal=False):
    passed = bool(condition)

    item = {
        "section": CURRENT_SECTION,
        "name": name,
        "passed": passed,
    }

    if detail is not None:
        item["detail"] = detail

    REPORT["checks"].append(item)

    if passed:
        print(f"[PASS] {name}")
    else:
        print(f"[FAIL] {name}")
        REPORT["errors"].append(name)

        if detail is not None:
            print(f"       {detail}")

        if fatal:
            raise AuditFailure(name)

    return passed


def warn(message):
    print(f"[WARN] {message}")
    REPORT["warnings"].append(message)


def sha256(path):
    digest = hashlib.sha256()

    with path.open("rb") as f:

        for block in iter(
            lambda: f.read(1024 * 1024),
            b""
        ):
            digest.update(block)

    return digest.hexdigest()


def read_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def clean(value):

    if value is None:
        return None

    value = str(value).strip()

    return None if value in ("", "?") else value


def parse_date(value):
    value = clean(value)

    return date.fromisoformat(value) if value else None


def parse_time(value):
    value = clean(value)

    if value is None:
        return None

    for fmt in (
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y %H:%M:%S"
    ):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue

    raise ValueError(f"Unexpected timestamp: {value}")


# ============================================================
# 01. VERSION AND LINEAGE
# ============================================================

def audit_lineage():

    section("01. DATASET VERSION AND LINEAGE")

    for path in (
        CONFIG,
        GENERATOR,
        MANIFEST,
        TRANSFORM_REPORT,
        GENERATION_REPORT,
    ):

        check(
            f"Required file: {path.relative_to(ROOT)}",
            path.is_file(),
            fatal=True
        )

    manifest = read_json(MANIFEST)

    config = yaml.safe_load(
        CONFIG.read_text(encoding="utf-8-sig")
    )

    transform = read_json(TRANSFORM_REPORT)
    generation = read_json(GENERATION_REPORT)

    check(
        "Frozen raw snapshot",
        manifest["snapshot_id"] == SNAPSHOT_ID
        and manifest["frozen"] is True,
        fatal=True
    )

    check(
        "Exactly six registered raw files",
        set(manifest["sources"]) == set(RAW_FILES),
        fatal=True
    )

    check(
        "Expected raw record total",
        manifest["total_raw_records"] == 781551
    )

    check(
        "Transformation snapshot matches manifest",
        transform["snapshot_id"] == SNAPSHOT_ID,
        fatal=True
    )

    check(
        "Transformation passed",
        transform["status"] in (
            "PASS", "PASS_WITH_WARNINGS"
        ),
        fatal=True
    )

    check(
        "Active configuration is V2",
        config["dataset"]["version"] == VERSION,
        fatal=True
    )

    check(
        "Generation report is V2",
        generation["dataset"]["version"] == VERSION,
        fatal=True
    )

    check(
        "Independent generation declared",
        generation.get("independent_generation") is True,
        fatal=True
    )

    check(
        "No base_version dependency",
        "base_version" not in config,
        fatal=True
    )

    check(
        "Generation passed",
        generation["status"] == "PASS",
        fatal=True
    )

    check(
        "Correct source snapshot",
        config["dataset"]["source_snapshot"] == SNAPSHOT_ID
        and generation["dataset"]["source_snapshot"] == SNAPSHOT_ID,
        fatal=True
    )

    check(
        "Fixed seed 42",
        config["dataset"]["seed"] == 42
        and generation["seed"] == 42,
        fatal=True
    )

    check(
        "Synthetic observation date",
        config["dataset"]["snapshot_date"] == "2026-12-25"
    )

    check(
        "Active config SHA-256",
        sha256(CONFIG) == generation["config_sha256"],
        fatal=True
    )

    check(
        "Active generator SHA-256",
        sha256(GENERATOR) == generation["generator_sha256"],
        fatal=True
    )

    check(
        "Synthetic input directory is V2",
        V2.resolve() == ROOT / "data/synthetic/v2",
        fatal=True
    )

    check(
        "Exactly six real parquet tables",
        {p.stem for p in REAL.glob("*.parquet")}
        == set(REAL_TABLES),
        fatal=True
    )

    check(
        "Exactly three synthetic V2 parquet tables",
        {p.stem for p in V2.glob("*.parquet")}
        == set(SYNTHETIC_TABLES),
        fatal=True
    )

    print("\nActive raw snapshot:", SNAPSHOT_ID)
    print("Synthetic version:", VERSION)
    print("Synthetic input:", V2)

    return manifest, config, transform, generation


# ============================================================
# 02. RAW CHECKSUM
# ============================================================

def audit_raw(manifest):

    section("02. RAW DATA CHECKSUM")

    for name, path in RAW_FILES.items():

        metadata = manifest["sources"][name]

        check(
            f"{name}: exists",
            path.is_file(),
            fatal=True
        )

        check(
            f"{name}: correct path",
            metadata["path"] == path.relative_to(ROOT).as_posix(),
            fatal=True
        )

        check(
            f"{name}: file size",
            path.stat().st_size == metadata["size_bytes"],
            fatal=True
        )

        check(
            f"{name}: SHA-256",
            sha256(path) == metadata["sha256"],
            fatal=True
        )


# ============================================================
# 03. LOAD TABLES AND VERIFY SCHEMA
# ============================================================

def load_tables(transform, generation):

    section("03. ACTIVE TABLES AND SCHEMA CONTRACT")

    tables = {}

    for name, expected_count in EXPECTED.items():

        is_real = name in REAL_TABLES

        directory = REAL if is_real else V2

        path = directory / f"{name}.parquet"

        metadata = (
            transform["tables"][name]
            if is_real
            else generation["tables"][name]
        )

        print(f"\nTABLE: {name}")
        print(f"PATH : {path.relative_to(ROOT)}")

        check(
            f"{name}: exists",
            path.is_file(),
            fatal=True
        )

        check(
            f"{name}: physical path correct",
            path.resolve().parent == directory.resolve(),
            fatal=True
        )

        checksum = sha256(path)

        check(
            f"{name}: SHA-256",
            checksum == metadata["sha256"],
            fatal=True
        )

        if name in ("dim_cve", "fact_nvd", "fact_kev"):

            check(
                f"{name}: generator input matches",
                checksum == generation["input_sha256"][name],
                fatal=True
            )

        df = pl.read_parquet(path)

        tables[name] = df

        check(
            f"{name}: {expected_count:,} records",
            df.height == expected_count,
            detail=df.height
        )

        actual_schema = {
            col: str(dtype)
            for col, dtype in df.schema.items()
        }

        check(
            f"{name}: schema matches report",
            actual_schema == metadata["schema"],
            fatal=True
        )

        check(
            f"{name}: column order matches report",
            df.columns == list(metadata["schema"]),
            fatal=True
        )

        check(
            f"{name}: no untyped NULL columns",
            all(
                dtype != pl.Null
                for dtype in df.schema.values()
            )
        )

        key = KEYS[name]

        check(
            f"{name}: primary key available",
            key in df.columns,
            fatal=True
        )

        check(
            f"{name}: primary key not NULL",
            df[key].null_count() == 0
        )

        check(
            f"{name}: primary key unique",
            df[key].n_unique() == df.height
        )

        if df[key].dtype == pl.String:

            check(
                f"{name}: primary key not empty",
                df.filter(
                    pl.col(key).str.strip_chars() == ""
                ).height == 0
            )

        REPORT["tables"][name] = {
            "path": path.relative_to(ROOT).as_posix(),
            "rows": df.height,
            "columns": df.width,
            "sha256": checksum,
            "schema": actual_schema,
            "null_counts": df.null_count().row(
                0, named=True
            ),
        }

    total = sum(df.height for df in tables.values())

    check("Exactly 9 active tables", len(tables) == 9)

    check(
        "Total active rows: 1260943",
        total == 1260943,
        detail=total
    )

    return tables


# ============================================================
# 04. REFERENTIAL INTEGRITY
# ============================================================

def audit_relationships(t):

    section("04. FOREIGN KEYS AND JOIN INTEGRITY")

    relationships = [
        ("dim_asset", "pnl_id", "dim_pnl"),
        ("fact_findings", "asset_id", "dim_asset"),
        ("fact_findings", "cve_id", "dim_cve"),
        ("fact_findings", "cve_id", "fact_nvd"),
        ("fact_nvd", "cve_id", "dim_cve"),
        ("fact_kev", "cve_id", "dim_cve"),
        ("fact_epss", "cve_id", "dim_cve"),
        ("fact_ticket_events", "ticket_id", "fact_tickets"),
    ]

    for child, key, parent in relationships:

        orphan_count = t[child].join(
            t[parent].select(key),
            on=key,
            how="anti"
        ).height

        check(
            f"{child} -> {parent}",
            orphan_count == 0,
            detail={"orphan_rows": orphan_count}
        )

    findings = t["fact_findings"]
    assets = t["dim_asset"]

    check(
        "Unique asset-CVE pairs",
        findings.unique(
            subset=["asset_id", "cve_id"]
        ).height == findings.height
    )

    check(
        "Unique non-null hostnames",
        assets["hostname"].n_unique() == assets.height
        and assets["hostname"].null_count() == 0
    )

    for name, key in (
        ("dim_asset", "asset_id"),
        ("dim_cve", "cve_id"),
        ("fact_nvd", "cve_id"),
        ("fact_kev", "cve_id"),
        ("fact_epss", "cve_id"),
    ):

        result = findings.join(
            t[name].select(key),
            on=key,
            how="left"
        )

        check(
            f"LEFT JOIN {name} preserves finding count",
            result.height == findings.height
        )


# ============================================================
# 05. CVE COVERAGE
# ============================================================

def audit_coverage(t):

    section("05. CVE SOURCE COVERAGE")

    dim = t["dim_cve"]

    nvd = set(t["fact_nvd"]["cve_id"])
    kev = set(t["fact_kev"]["cve_id"])
    epss = set(t["fact_epss"]["cve_id"])

    check(
        "Exact CVE union",
        set(dim["cve_id"]) == nvd | kev | epss
    )

    for flag, expected in (
        ("has_nvd", nvd),
        ("has_kev", kev),
        ("has_epss", epss)
    ):

        actual = set(
            dim.filter(pl.col(flag))["cve_id"]
        )

        check(
            f"{flag}: exact membership",
            actual == expected
            and dim[flag].null_count() == 0
        )

    coverage = {
        "total_unique_cves": len(nvd | kev | epss),
        "kev_and_nvd": len(kev & nvd),
        "kev_and_epss": len(kev & epss),
        "nvd_and_epss": len(nvd & epss),
        "all_three_sources": len(nvd & kev & epss),
        "kev_without_nvd": len(kev - nvd),
        "nvd_without_epss": len(nvd - epss),
        "epss_without_nvd": len(epss - nvd),
        "kev_without_epss": len(kev - epss),
    }

    expected = {
        "total_unique_cves": 438469,
        "kev_and_nvd": 643,
        "kev_and_epss": 1867,
        "nvd_and_epss": 199503,
        "all_three_sources": 643,
        "kev_without_nvd": 1224,
        "nvd_without_epss": 4444,
        "epss_without_nvd": 234522,
        "kev_without_epss": 0,
    }

    for key, value in expected.items():

        check(
            f"{key}: {value:,}",
            coverage[key] == value,
            detail=coverage[key]
        )

    REPORT["statistics"]["coverage"] = coverage


# ============================================================
# 06. CVSS, EPSS AND KEV
# ============================================================

def audit_numeric(t):

    section("06. CVSS, EPSS AND KEV VALIDATION")

    nvd = t["fact_nvd"]
    kev = t["fact_kev"]
    epss = t["fact_epss"]

    for name in (
        "dim_cve",
        "fact_nvd",
        "fact_kev",
        "fact_epss"
    ):

        check(
            f"{name}: valid CVE format",
            t[name].filter(
                ~pl.col("cve_id").str.contains(
                    r"^CVE-\d{4}-\d{4,}$"
                )
            ).height == 0
        )

    for name in ("dim_cve", "fact_nvd"):

        df = t[name]

        check(
            f"{name}: CVE year matches ID",
            df["cve_year"].null_count() == 0
            and df.filter(
                pl.col("cve_year")
                != pl.col("cve_id")
                .str.slice(4, 4)
                .cast(pl.Int64)
            ).height == 0
        )

    score = nvd["cvss_score"].drop_nulls()

    check(
        "CVSS finite and within 0-10",
        score.is_finite().all()
        and score.is_between(0, 10).all()
    )

    check(
        "NVD missing CVSS: 10784",
        nvd["cvss_score"].null_count() == 10784
    )

    check(
        "Rejected CVEs: 4439",
        nvd.filter(pl.col("is_rejected")).height == 4439
    )

    check(
        "Rejected flags match vuln_status",
        nvd.filter(
            ~pl.col("is_rejected").eq_missing(
                pl.col("vuln_status") == "Rejected"
            )
        ).height == 0
    )

    check(
        "Valid severity values",
        set(nvd["severity"].drop_nulls()) <= {
            "NONE", "LOW", "MEDIUM",
            "HIGH", "CRITICAL"
        }
    )

    check(
        "Valid CVSS versions",
        set(nvd["cvss_version"].drop_nulls()) <= {
            "2.0", "3.0", "3.1", "4.0"
        }
    )

    for col in (
        "severity",
        "cvss_version",
        "cvss_source",
        "cvss_vector",
    ):

        check(
            f"NULL alignment: {col}",
            nvd.filter(
                pl.col("cvss_score").is_null()
                != pl.col(col).is_null()
            ).height == 0
        )

    check(
        "KEV dates populated",
        kev["date_added"].null_count() == 0
        and kev["due_date"].null_count() == 0
    )

    check(
        "KEV due date after or equal to date added",
        kev.filter(
            pl.col("due_date") < pl.col("date_added")
        ).height == 0
    )

    for column in ("epss_score", "percentile"):

        values = epss[column]

        check(
            f"{column}: valid and within 0-1",
            values.null_count() == 0
            and values.is_finite().all()
            and values.is_between(0, 1).all()
        )

    check(
        "EPSS score date",
        set(epss["score_date"])
        == {date(2026, 12, 24)}
    )

    check(
        "EPSS model version",
        set(epss["model_version"])
        == {"v2026.06.15"}
    )


# ============================================================
# 07. TICKET INTEGRITY
# ============================================================

def audit_tickets(t):

    section("07. TICKET AND EVENT INTEGRITY")

    events = t["fact_ticket_events"]
    tickets = t["fact_tickets"]

    check(
        "Ticket ID sets match",
        set(events["ticket_id"]) == set(tickets["ticket_id"])
    )

    check(
        "UCI event count",
        events.height == 141712
    )

    check(
        "UCI distinct ticket count",
        events["ticket_id"].n_unique() == 24918
    )

    check(
        "Final observed tickets Closed",
        tickets.filter(
            pl.col("status") == "Closed"
        ).height == 24918
    )

    check(
        "Known -100 events retained",
        events.filter(
            pl.col("status") == "-100"
        ).height == 5
    )

    check(
        "Missing resolved timestamps retained",
        tickets["resolved_at"].null_count() == 1556
    )

    check(
        "No missing event timestamps",
        events["updated_at"].null_count() == 0
    )

    check(
        "First event timestamp",
        events["updated_at"].min()
        == datetime(2016, 2, 29, 1, 23)
    )

    check(
        "Last event timestamp",
        events["updated_at"].max()
        == datetime(2017, 2, 18, 15, 0)
    )

    latest = {}

    for ticket_id, updated, changes, event_id in (
        events.select(
            "ticket_id",
            "updated_at",
            "update_count",
            "event_id"
        ).iter_rows()
    ):

        order = (
            updated,
            changes is not None,
            changes if changes is not None else 0,
            event_id,
        )

        if ticket_id not in latest or order > latest[ticket_id]:
            latest[ticket_id] = order

    mismatch = sum(
        1
        for ticket_id, event_id in tickets.select(
            "ticket_id", "latest_event_id"
        ).iter_rows()
        if ticket_id not in latest
        or latest[ticket_id][-1] != event_id
    )

    check(
        "Latest event selection including tie-breakers",
        mismatch == 0,
        detail={"mismatch": mismatch}
    )

    source = events.rename({
        "event_id": "latest_event_id"
    })

    comparison = tickets.join(
        source,
        on="latest_event_id",
        how="left",
        suffix="_source"
    )

    for col in tickets.columns:

        if col == "latest_event_id":
            continue

        mismatch = comparison.filter(
            ~pl.col(col).eq_missing(
                pl.col(f"{col}_source")
            )
        ).height

        check(
            f"Ticket source field: {col}",
            mismatch == 0,
            detail=mismatch
        )

    REPORT["statistics"]["tickets"] = {
        "events": events.height,
        "tickets": tickets.height,
        "first_event": str(events["updated_at"].min()),
        "last_event": str(events["updated_at"].max()),
        "final_closed_count": tickets.filter(
            pl.col("status") == "Closed"
        ).height,
    }


# ============================================================
# 08. SYNTHETIC V2 INTEGRITY
# ============================================================

def audit_synthetic(t, config):

    section("08. SYNTHETIC V2 DATA INTEGRITY")

    pnl = t["dim_pnl"]
    assets = t["dim_asset"]
    findings = t["fact_findings"]

    snapshot = date.fromisoformat(
        config["dataset"]["snapshot_date"]
    )

    for name in SYNTHETIC_TABLES:

        df = t[name]

        check(
            f"{name}: synthetic marker",
            df["is_synthetic"].null_count() == 0
            and df["is_synthetic"].all()
        )

        check(
            f"{name}: snapshot date",
            set(df["snapshot_date"]) == {snapshot}
        )

    check(
        "PNL identifiers match config",
        set(pnl["pnl_id"])
        == {unit["id"] for unit in config["pnl"]}
    )

    check(
        "All assets are servers",
        set(assets["asset_type"]) == {"SERVER"}
    )

    check(
        "Valid environment values",
        set(assets["environment"])
        <= set(config["environments"])
    )

    check(
        "Valid asset criticality",
        set(assets["asset_criticality"])
        <= set(config["asset_criticality_distribution"])
    )

    check(
        "Valid normalized statuses",
        set(findings["status"]) == {
            "OPEN", "IN_PROGRESS", "RESOLVED"
        }
    )

    check(
        "Valid scan statuses",
        set(assets["scan_status"])
        == {"COMPLETE", "NOT_SCANNED"}
    )

    reference = t["fact_nvd"].select([
        "cve_id",
        pl.col("severity").alias("source_severity"),
        pl.col("cvss_score").alias("source_cvss"),
        pl.col("published_at").alias("source_published"),
        "is_rejected",
    ])

    joined = findings.join(
        reference,
        on="cve_id",
        how="left"
    )

    check(
        "All synthetic CVEs exist in NVD",
        joined["is_rejected"].null_count() == 0
    )

    check(
        "No rejected CVEs used",
        joined.filter(
            pl.col("is_rejected")
        ).height == 0
    )

    check(
        "CVSS matches NVD including NULL",
        joined.filter(
            ~pl.col("cvss_score").eq_missing(
                pl.col("source_cvss")
            )
        ).height == 0
    )

    check(
        "Severity matches NVD including NULL",
        joined.filter(
            ~pl.col("severity").eq_missing(
                pl.col("source_severity")
            )
        ).height == 0
    )

    kev_ids = set(t["fact_kev"]["cve_id"])

    mismatch = sum(
        flag != (cve_id in kev_ids)
        for cve_id, flag in findings.select(
            "cve_id", "is_kev"
        ).iter_rows()
    )

    check(
        "KEV membership matches real source",
        mismatch == 0,
        detail=mismatch
    )

    check(
        "Exactly 3000 KEV findings",
        findings.filter(pl.col("is_kev")).height == 3000
    )

    check(
        "Exactly 525 findings missing CVSS",
        findings["cvss_score"].null_count() == 525
    )

    check(
        "Exactly 525 findings missing severity",
        findings["severity"].null_count() == 525
    )

    check(
        "Detection does not predate CVE publication",
        joined["source_published"].null_count() == 0
        and joined.filter(
            pl.col("detected_at")
            < pl.col("source_published").dt.date()
        ).height == 0
    )


# ============================================================
# 09. TEMPORAL AND SLA BUSINESS RULES
# ============================================================

def audit_sla(t, config):

    section("09. TEMPORAL AND SLA BUSINESS RULES")

    findings = t["fact_findings"]
    assets = t["dim_asset"]

    snapshot = date.fromisoformat(
        config["dataset"]["snapshot_date"]
    )

    earliest = snapshot - timedelta(
        days=config["generation"]["detection_window_days"]
    )

    check(
        "Detection dates available",
        findings["detected_at"].null_count() == 0
    )

    check(
        "Detection dates within observation window",
        findings["detected_at"].is_between(
            earliest, snapshot
        ).all()
    )

    check(
        "No future resolution",
        findings.filter(
            pl.col("resolved_at") > snapshot
        ).height == 0
    )

    check(
        "No resolution before detection",
        findings.filter(
            pl.col("resolved_at").is_not_null()
            & (
                pl.col("resolved_at")
                < pl.col("detected_at")
            )
        ).height == 0
    )

    check(
        "Resolved findings have resolved_at",
        findings.filter(
            (pl.col("status") == "RESOLVED")
            & pl.col("resolved_at").is_null()
        ).height == 0
    )

    check(
        "Unresolved findings have no resolved_at",
        findings.filter(
            (pl.col("status") != "RESOLVED")
            & pl.col("resolved_at").is_not_null()
        ).height == 0
    )

    check(
        "Resolved findings are not currently overdue",
        findings.filter(
            (pl.col("status") == "RESOLVED")
            & pl.col("is_overdue")
        ).height == 0
    )

    check(
        "Missing severity retains NULL SLA",
        findings.filter(
            pl.col("severity").is_null()
            & (
                pl.col("sla_days").is_not_null()
                | pl.col("due_date").is_not_null()
                | pl.col("is_overdue").is_not_null()
            )
        ).height == 0
    )

    check(
        "Known severities have SLA definitions",
        set(findings["severity"].drop_nulls())
        <= set(config["sla_days"])
    )

    asset_pnl = dict(
        assets.select("asset_id", "pnl_id").iter_rows()
    )

    units = {
        unit["id"]: unit
        for unit in config["pnl"]
    }

    errors = Counter()

    for row in findings.iter_rows(named=True):

        days = config["sla_days"].get(row["severity"])

        due = None
        overdue = None

        if days is not None:

            due = row["detected_at"] + timedelta(days=days)

            overdue = (
                row["status"] in ("OPEN", "IN_PROGRESS")
                and snapshot > due
            )

        if row["sla_days"] != days:
            errors["sla_days"] += 1

        if row["due_date"] != due:
            errors["due_date"] += 1

        if row["is_overdue"] != overdue:
            errors["is_overdue"] += 1

        pnl_id = asset_pnl.get(row["asset_id"])

        if pnl_id not in units:
            errors["pnl_mapping"] += 1
            continue

        unit = units[pnl_id]

        expected_status = config["status_mapping"][
            unit["status_format"]
        ].get(row["status"])

        if row["status_raw"] != expected_status:
            errors["status_mapping"] += 1

    for key in (
        "sla_days",
        "due_date",
        "is_overdue",
        "pnl_mapping",
        "status_mapping",
    ):

        check(
            f"Business rule: {key}",
            errors[key] == 0,
            detail={"violations": errors[key]}
        )

    REPORT["statistics"]["sla_errors"] = dict(errors)


# ============================================================
# 10. PNL AND SCAN COVERAGE
# ============================================================

def audit_pnl(t, config):

    section("10. PNL AND SCAN COVERAGE")

    assets = t["dim_asset"]
    findings = t["fact_findings"]

    scanned = assets.filter(
        pl.col("scan_status") == "COMPLETE"
    )

    unscanned = assets.filter(
        pl.col("scan_status") == "NOT_SCANNED"
    )

    affected = set(findings["asset_id"])

    check("850 scanned assets", scanned.height == 850)
    check("150 unscanned assets", unscanned.height == 150)
    check("810 affected assets", len(affected) == 810)

    check(
        "40 scanned assets without findings",
        len(set(scanned["asset_id"]) - affected) == 40
    )

    check(
        "Unscanned assets have no findings",
        not (set(unscanned["asset_id"]) & affected)
    )

    check(
        "Unscanned assets have NULL scan date",
        unscanned["last_scan_date"].null_count()
        == unscanned.height
    )

    check(
        "Scanned assets have valid scan date",
        scanned["last_scan_date"].null_count() == 0
        and scanned.filter(
            pl.col("last_scan_date")
            > pl.col("snapshot_date")
        ).height == 0
    )

    joined = findings.join(
        assets.select("asset_id", "pnl_id"),
        on="asset_id",
        how="left"
    )

    summaries = []

    for unit in config["pnl"]:

        pnl_id = unit["id"]

        a = assets.filter(
            pl.col("pnl_id") == pnl_id
        )

        f = joined.filter(
            pl.col("pnl_id") == pnl_id
        )

        complete = unit["scan_status"] == "COMPLETE"

        check(
            f"{pnl_id}: asset count",
            a.height == unit["asset_count"]
        )

        check(
            f"{pnl_id}: finding count",
            f.height == unit["finding_count"]
        )

        check(
            f"{pnl_id}: scan status",
            set(a["scan_status"]) == {unit["scan_status"]}
        )

        check(
            f"{pnl_id}: KEV quota",
            f.filter(pl.col("is_kev")).height
            == round(
                f.height * config["generation"]["kev_ratio"]
            )
        )

        check(
            f"{pnl_id}: missing CVSS quota",
            f["cvss_score"].null_count()
            == round(
                f.height * unit.get("missing_cvss_ratio", 0)
            )
        )

        if complete:

            check(
                f"{pnl_id}: clean asset quota",
                a.height - f["asset_id"].n_unique()
                == config["generation"][
                    "clean_assets_per_scanned_pnl"
                ]
            )

        summaries.append({
            "pnl_id": pnl_id,
            "assets": a.height,
            "scanned": a.filter(
                pl.col("scan_status") == "COMPLETE"
            ).height,
            "findings": f.height if complete else None,
            "affected": (
                f["asset_id"].n_unique()
                if complete else None
            ),
            "unique_cves": (
                f["cve_id"].n_unique()
                if complete else None
            ),
            "critical": (
                f.filter(
                    pl.col("severity") == "CRITICAL"
                ).height if complete else None
            ),
            "kev": (
                int(f["is_kev"].sum())
                if complete else None
            ),
            "overdue": (
                int(f["is_overdue"].sum())
                if complete else None
            ),
            "missing_cvss": (
                f["cvss_score"].null_count()
                if complete else None
            ),
        })

    REPORT["statistics"]["pnl_summary"] = summaries

    print("\nPNL SUMMARY\n")
    print(pl.DataFrame(summaries))

    return joined


# ============================================================
# 11. RQ1 READINESS
# ============================================================

def audit_rq1(t, joined):

    section("11. RQ1 RESULT DIAGNOSIS READINESS")

    p1 = joined.filter(pl.col("pnl_id") == "PNL01")
    p2 = joined.filter(pl.col("pnl_id") == "PNL02")
    p3 = joined.filter(pl.col("pnl_id") == "PNL03")
    p4 = joined.filter(pl.col("pnl_id") == "PNL04")
    p5 = joined.filter(pl.col("pnl_id") == "PNL05")

    check(
        "PNL01 normal non-zero scenario",
        p1.filter(
            pl.col("severity") == "CRITICAL"
        ).height > 0
    )

    check(
        "PNL02 alternative status vocabulary",
        set(p2["status_raw"]) == {
            "New", "Working", "Fixed"
        }
    )

    check(
        "PNL02 raw OPEN produces zero",
        p2.filter(
            pl.col("status_raw") == "OPEN"
        ).height == 0
    )

    check(
        "PNL02 normalized OPEN produces non-zero",
        p2.filter(
            pl.col("status") == "OPEN"
        ).height > 0
    )

    check(
        "PNL03 partial severity coverage",
        p3["severity"].null_count() == 525
        and p3.filter(
            pl.col("severity") == "CRITICAL"
        ).height > 0
    )

    check(
        "PNL04 true zero Critical",
        p4.height == 2500
        and p4["severity"].null_count() == 0
        and p4.filter(
            pl.col("severity") == "CRITICAL"
        ).height == 0
    )

    check(
        "PNL05 missing scan data",
        p5.height == 0
        and t["dim_asset"].filter(
            (pl.col("pnl_id") == "PNL05")
            & (pl.col("scan_status") == "NOT_SCANNED")
        ).height == 150
    )

    check(
        "Unknown overdue values retained",
        joined["is_overdue"].null_count() == 525
    )

    check(
        "Overdue and non-overdue cases exist",
        joined.filter(pl.col("is_overdue")).height > 0
        and joined.filter(~pl.col("is_overdue")).height > 0
    )

    check(
        "Historical ticket time range available",
        t["fact_ticket_events"]["updated_at"].min().year == 2016
        and t["fact_ticket_events"]["updated_at"].max().year == 2017
    )


# ============================================================
# 12. RQ2 READINESS
# ============================================================

def audit_rq2(t, joined, config):

    section("12. RQ2 FACT SELECTION READINESS")

    findings = t["fact_findings"]

    subsets = {
        "ALL": findings,

        "CRITICAL": findings.filter(
            pl.col("severity") == "CRITICAL"
        ),

        "UNRESOLVED_CRITICAL": findings.filter(
            (pl.col("severity") == "CRITICAL")
            & pl.col("status").is_in(
                ["OPEN", "IN_PROGRESS"]
            )
        ),

        "KEV": findings.filter(
            pl.col("is_kev")
        ),

        "OVERDUE": findings.filter(
            pl.col("is_overdue")
        ),

        "KEV_OVERDUE": findings.filter(
            pl.col("is_kev")
            & pl.col("is_overdue")
        ),
    }

    comparisons = []

    for name, df in subsets.items():

        finding_count = df.height
        asset_count = df["asset_id"].n_unique()
        cve_count = df["cve_id"].n_unique()

        comparisons.append({
            "subset": name,
            "finding_count": finding_count,
            "asset_count": asset_count,
            "cve_count": cve_count,
        })

        check(
            f"{name}: non-empty benchmark subset",
            finding_count > 0
        )

        if len({
            finding_count,
            asset_count,
            cve_count,
        }) < 3:

            warn(
                f"{name}: different counting methods "
                "produce identical results"
            )

    check(
        "Ticket and event counts distinguishable",
        t["fact_tickets"].height
        != t["fact_ticket_events"].height
    )

    freq = findings.group_by(
        "cve_id"
    ).agg(
        pl.col("asset_id").n_unique().alias("assets")
    )

    check(
        "Widespread CVE scenario exists",
        freq["assets"].max()
        >= config["cve_distribution"]["widespread_assets"]
    )

    cross = joined.group_by(
        "cve_id"
    ).agg(
        pl.col("pnl_id").n_unique().alias("pnl_count")
    )

    check(
        "Cross-PNL CVEs exist",
        cross.filter(
            pl.col("pnl_count") >= 2
        ).height > 0
    )

    check(
        "CVE spanning four scanned PNLs exists",
        cross["pnl_count"].max() == 4
    )

    combined = findings.join(
        t["dim_asset"].select(
            "asset_id", "asset_criticality"
        ),
        on="asset_id",
        how="left"
    )

    check(
        "Low-criticality asset with Critical finding",
        combined.filter(
            (pl.col("asset_criticality") == "LOW")
            & (pl.col("severity") == "CRITICAL")
        ).height > 0
    )

    check(
        "Critical asset with Low finding",
        combined.filter(
            (pl.col("asset_criticality") == "CRITICAL")
            & (pl.col("severity") == "LOW")
        ).height > 0
    )

    REPORT["statistics"]["count_distinction"] = comparisons

    print("\nDISTINCT COUNT COMPARISON\n")
    print(pl.DataFrame(comparisons))


# ============================================================
# 13. DISTRIBUTION PROFILING
# ============================================================

def audit_distribution(t, generation):

    section("13. V2 DATA DISTRIBUTION")

    f = t["fact_findings"]

    by_cve = f.group_by("cve_id").len()["len"]
    by_asset = f.group_by("asset_id").len()["len"]

    stats = {
        "total_findings": f.height,
        "affected_assets": f["asset_id"].n_unique(),
        "unique_cves": f["cve_id"].n_unique(),
        "avg_assets_per_cve": round(by_cve.mean(), 4),
        "median_assets_per_cve": by_cve.median(),
        "max_assets_per_cve": by_cve.max(),
        "single_asset_cves": int((by_cve == 1).sum()),
        "cves_10_plus_assets": int((by_cve >= 10).sum()),
        "cves_20_plus_assets": int((by_cve >= 20).sum()),
        "cves_50_plus_assets": int((by_cve >= 50).sum()),
        "cves_100_plus_assets": int((by_cve >= 100).sum()),
        "min_findings_per_affected_asset": by_asset.min(),
        "max_findings_per_affected_asset": by_asset.max(),
        "avg_findings_per_affected_asset": round(
            by_asset.mean(), 4
        ),
        "median_findings_per_affected_asset": by_asset.median(),
        "kev_findings": int(f["is_kev"].sum()),
        "missing_cvss": f["cvss_score"].null_count(),
        "overdue_findings": int(f["is_overdue"].sum()),
        "unknown_overdue": f["is_overdue"].null_count(),
    }

    for name, value in stats.items():
        print(f"{name:42} {value:>12,}")

    check(
        "Distribution matches V2 report",
        stats == generation["statistics"]
    )

    check(
        "Expected active V2 unique CVEs",
        stats["unique_cves"] == 8324
    )

    if by_asset.min() > 5:
        warn("No affected asset with five or fewer findings")

    if by_asset.max() < 50:
        warn("Limited high exposure asset scenarios")

    REPORT["statistics"]["distribution"] = stats

    for column in ("severity", "status"):

        distribution = (
            f.group_by(column)
            .len()
            .sort("len", descending=True)
        )

        print(f"\n{column.upper()} DISTRIBUTION\n")
        print(distribution)

        REPORT["statistics"][
            f"{column}_distribution"
        ] = distribution.to_dicts()


# ============================================================
# 14. RAW KEV AND EPSS RECONCILIATION
# ============================================================

def reconcile_kev_epss(t):

    section("14. RAW KEV AND EPSS RECONCILIATION")

    kev = {
        row["cve_id"]: row
        for row in t["fact_kev"].iter_rows(named=True)
    }

    errors = Counter()
    count = 0

    mapping = {
        "vendorProject": "vendor",
        "product": "product",
        "vulnerabilityName": "vulnerability_name",
        "shortDescription": "description",
        "requiredAction": "required_action",
        "knownRansomwareCampaignUse": "ransomware_use",
        "cwes": "cwes",
        "forensicTriage": "forensic_triage",
        "notes": "notes",
    }

    with RAW_FILES["cisa_kev"].open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        for row in csv.DictReader(file):

            count += 1

            cve = row["cveID"].strip().upper()
            target = kev.pop(cve, None)

            if target is None:
                errors["missing_or_duplicate_id"] += 1
                continue

            for raw_col, dest_col in mapping.items():

                if clean(row.get(raw_col)) != target[dest_col]:
                    errors[dest_col] += 1

            if parse_date(row["dateAdded"]) != target["date_added"]:
                errors["date_added"] += 1

            if parse_date(row["dueDate"]) != target["due_date"]:
                errors["due_date"] += 1

    check(
        "KEV exact raw identifiers",
        count == 1867 and not kev
    )

    check(
        "KEV retained source fields match CSV",
        not errors,
        detail=dict(errors)
    )

    REPORT["statistics"]["kev_raw_errors"] = dict(errors)

    print("\nReading 434025 EPSS records...")

    epss = {
        cve_id: (score, percentile)
        for cve_id, score, percentile in t[
            "fact_epss"
        ].select(
            "cve_id", "epss_score", "percentile"
        ).iter_rows()
    }

    errors = Counter()
    count = 0

    with gzip.open(
        RAW_FILES["first_epss"],
        "rt",
        encoding="utf-8-sig"
    ) as file:

        metadata = file.readline()

        check(
            "EPSS source metadata matches",
            "score_date:2026-12-24" in metadata
            and "model_version:v2026.06.15" in metadata
        )

        for row in csv.DictReader(file):

            count += 1
            cve = row["cve"].strip().upper()

            target = epss.pop(cve, None)

            if target is None:
                errors["missing_or_duplicate_id"] += 1
                continue

            if float(row["epss"]) != target[0]:
                errors["epss_score"] += 1

            if float(row["percentile"]) != target[1]:
                errors["percentile"] += 1

    check(
        "EPSS exact raw identifiers",
        count == 434025 and not epss
    )

    check(
        "EPSS scores unchanged",
        not errors,
        detail=dict(errors)
    )

    REPORT["statistics"]["epss_raw_errors"] = dict(errors)


# ============================================================
# 15. RAW NVD RECONCILIATION
# ============================================================

def reconcile_nvd(t):

    section("15. RAW NVD RECONCILIATION")

    columns = [
        "cve_id",
        "source_year",
        "vuln_status",
        "published_at",
        "last_modified_at",
        "cvss_score",
        "severity",
        "cvss_version",
        "cvss_source",
        "cvss_vector",
        "description",
        "cwes",
    ]

    lookup = {
        row[0]: row[1:]
        for row in t["fact_nvd"].select(
            columns
        ).iter_rows()
    }

    errors = Counter()

    versions = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]

    def raw_time(value):

        if not value:
            return None

        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if result.tzinfo is not None:
            result = result.astimezone(
                timezone.utc
            ).replace(tzinfo=None)

        return result

    yearly_counts = {
        2024: 39393,
        2025: 45781,
        2026: 118773,
    }

    for year, expected_count in yearly_counts.items():

        print(f"\nReading NVD {year}...")

        count = 0

        with gzip.open(
            RAW_FILES[f"nvd_{year}"],
            "rb"
        ) as file:

            for item in ijson.items(
                file, "vulnerabilities.item"
            ):
                count += 1

                raw = item["cve"]
                cve_id = raw["id"].strip().upper()

                target = lookup.pop(cve_id, None)

                if target is None:
                    errors["missing_or_duplicate_id"] += 1
                    continue

                metrics = raw.get("metrics") or {}

                choices = []

                for rank, (key, version) in enumerate(versions):

                    for position, entry in enumerate(
                        metrics.get(key) or []
                    ):

                        data = entry.get("cvssData") or {}

                        if data.get("baseScore") is None:
                            continue

                        severity = (
                            data.get("baseSeverity")
                            or entry.get("baseSeverity")
                        )

                        choices.append((
                            entry.get("type") != "Primary",
                            rank,
                            str(entry.get("source", "")),
                            position,
                            float(data["baseScore"]),
                            severity.upper() if severity else None,
                            version,
                            clean(entry.get("source")),
                            clean(data.get("vectorString")),
                        ))

                if choices:
                    best = min(
                        choices,
                        key=lambda value: value[:4]
                    )

                    cvss = best[4:]

                else:
                    cvss = (None, None, None, None, None)

                description = next(
                    (
                        clean(desc.get("value"))
                        for desc in raw.get("descriptions") or []
                        if desc.get("lang") == "en"
                    ),
                    None
                )

                cwes = sorted({
                    clean(desc.get("value"))
                    for weakness in raw.get("weaknesses") or []
                    for desc in weakness.get("description", [])
                    if clean(desc.get("value"))
                })

                expected = (
                    year,
                    clean(raw.get("vulnStatus")),
                    raw_time(raw.get("published")),
                    raw_time(raw.get("lastModified")),
                    *cvss,
                    description,
                    ",".join(cwes) if cwes else None,
                )

                for field, actual, reference in zip(
                    columns[1:],
                    target,
                    expected
                ):

                    if actual != reference:
                        errors[field] += 1

        check(
            f"NVD {year} raw record count",
            count == expected_count,
            detail=count
        )

    check(
        "No additional NVD IDs in processed data",
        len(lookup) == 0,
        detail=len(lookup)
    )

    check(
        "NVD source fields and CVSS selection match",
        not errors,
        detail=dict(errors)
    )

    REPORT["statistics"]["nvd_raw_errors"] = dict(errors)


# ============================================================
# 16. RAW UCI RECONCILIATION
# ============================================================

def reconcile_uci(t):

    section("16. RAW UCI EVENT RECONCILIATION")

    events = t["fact_ticket_events"].sort("event_id")

    processed = events.iter_rows(named=True)

    errors = Counter()
    count = 0

    strings = {
        "number": "ticket_id",
        "incident_state": "status",
        "priority": "priority",
        "impact": "impact",
        "urgency": "urgency",
        "category": "category",
        "subcategory": "subcategory",
        "assignment_group": "assignment_group",
        "assigned_to": "assigned_to",
        "closed_code": "closed_code",
    }

    timestamps = {
        "opened_at": "opened_at",
        "sys_updated_at": "updated_at",
        "resolved_at": "resolved_at",
        "closed_at": "closed_at",
    }

    integers = {
        "reopen_count": "reopen_count",
        "reassignment_count": "reassignment_count",
        "sys_mod_count": "update_count",
    }

    with zipfile.ZipFile(
        RAW_FILES["uci_incident"]
    ) as archive:

        with archive.open(
            "incident_event_log.csv"
        ) as raw:

            file = io.TextIOWrapper(
                raw,
                encoding="utf-8-sig",
                newline=""
            )

            for index, row in enumerate(
                csv.DictReader(file),
                start=1
            ):

                count += 1

                target = next(processed, None)

                if target is None:
                    errors["missing_event"] += 1
                    continue

                if target["event_id"] != index:
                    errors["event_id"] += 1

                for source, dest in strings.items():

                    if clean(row[source]) != target[dest]:
                        errors[dest] += 1

                for source, dest in timestamps.items():

                    if parse_time(row[source]) != target[dest]:
                        errors[dest] += 1

                for source, dest in integers.items():

                    value = clean(row[source])

                    reference = (
                        int(value)
                        if value is not None else None
                    )

                    if reference != target[dest]:
                        errors[dest] += 1

                for field in ("active", "made_sla"):

                    value = clean(row[field])

                    if value is None:
                        reference = None

                    elif value.lower() in ("true", "1"):
                        reference = True

                    elif value.lower() in ("false", "0"):
                        reference = False

                    else:
                        errors[f"invalid_{field}"] += 1
                        continue

                    if reference != target[field]:
                        errors[field] += 1

    check(
        "Raw UCI event count",
        count == 141712
    )

    check(
        "No additional processed events",
        next(processed, None) is None
    )

    check(
        "All retained UCI event fields match raw data",
        not errors,
        detail=dict(errors)
    )

    REPORT["statistics"]["uci_raw_errors"] = dict(errors)


# ============================================================
# FINAL REPORT
# ============================================================

def save_report(start, execution_error=False):

    AUDIT_REPORT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    passed = sum(
        item["passed"]
        for item in REPORT["checks"]
    )

    total = len(REPORT["checks"])
    failed = total - passed

    if execution_error:
        status = "ERROR"

    elif failed or REPORT["errors"]:
        status = "FAIL"

    elif REPORT["warnings"]:
        status = "PASS_WITH_WARNINGS"

    else:
        status = "PASS"

    REPORT["summary"] = {
        "status": status,
        "passed": passed,
        "failed": failed,
        "total": total,
        "warnings": len(REPORT["warnings"]),
        "duration_seconds": round(
            time.perf_counter() - start, 2
        ),
        "audited_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "python_version": sys.version,
        "polars_version": pl.__version__,
        "audit_script_sha256": sha256(Path(__file__)),
    }

    AUDIT_REPORT.write_text(
        json.dumps(
            REPORT,
            indent=2,
            ensure_ascii=False,
            default=str
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 76)
    print("FINAL COMPREHENSIVE DATA AUDIT")
    print("=" * 76)

    print(f"Raw snapshot       : {SNAPSHOT_ID}")
    print(f"Synthetic version  : {VERSION}")
    print(f"Real tables        : {len(REAL_TABLES)}")
    print(f"Synthetic tables   : {len(SYNTHETIC_TABLES)}")
    print(f"Tables inspected   : {len(REPORT['tables'])}")
    print(f"Passed             : {passed}")
    print(f"Failed             : {failed}")
    print(f"Total checks       : {total}")
    print(f"Warnings           : {len(REPORT['warnings'])}")

    print(
        f"Duration           : "
        f"{REPORT['summary']['duration_seconds']} seconds"
    )

    print(f"Status             : {status}")
    print(f"Report             : {AUDIT_REPORT}")

    if REPORT["errors"]:

        print("\nERRORS:")

        for error in REPORT["errors"]:
            print("  -", error)

    if REPORT["warnings"]:

        print("\nWARNINGS:")

        for warning in REPORT["warnings"]:
            print("  -", warning)

    return status


# ============================================================
# MAIN
# ============================================================

def main():

    start = time.perf_counter()

    pl.Config.set_tbl_width_chars(180)
    pl.Config.set_tbl_cols(20)
    pl.Config.set_tbl_rows(30)

    print("=" * 76)
    print("SOC AI COPILOT - COMPREHENSIVE DATA QUALITY AUDIT")
    print("=" * 76)

    try:
        manifest, config, transform, generation = (
            audit_lineage()
        )

        audit_raw(manifest)

        tables = load_tables(
            transform,
            generation
        )

        audit_relationships(tables)

        audit_coverage(tables)

        audit_numeric(tables)

        audit_tickets(tables)

        audit_synthetic(tables, config)

        audit_sla(tables, config)

        joined = audit_pnl(tables, config)

        audit_rq1(tables, joined)

        audit_rq2(tables, joined, config)

        audit_distribution(tables, generation)

        reconcile_kev_epss(tables)

        reconcile_nvd(tables)

        reconcile_uci(tables)

        status = save_report(start)

        return 1 if status == "FAIL" else 0

    except AuditFailure:

        save_report(start)

        return 1

    except Exception as exc:

        message = f"{type(exc).__name__}: {exc}"

        REPORT["errors"].append(message)

        print(f"\n[ERROR] {message}")

        save_report(start, execution_error=True)

        return 2


if __name__ == "__main__":
    sys.exit(main())
