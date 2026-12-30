"""
SOC AI Copilot - Data Transformation
Week 1 - Frozen snapshot ETL.

Input:
    data/raw/
    data/manifest.json

Output:
    data/processed/*.parquet
    experiments/results/data_transformation.json

Raw datasets and manifest are never modified.
"""

import csv
import gzip
import hashlib
import io
import json
import re
import sys
import tempfile
import time
import zipfile

from datetime import datetime, date, timezone
from pathlib import Path

import ijson
import polars as pl


ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
OUTPUT = ROOT / "data" / "processed"
MANIFEST = ROOT / "data" / "manifest.json"

REPORT_DIR = ROOT / "experiments" / "results"
REPORT_PATH = REPORT_DIR / "data_transformation.json"

SNAPSHOT_ID = "soc-week1-v1"

EXPECTED_ROWS = {
    "dim_cve": 438469,
    "fact_nvd": 203947,
    "fact_kev": 1867,
    "fact_epss": 434025,
    "fact_ticket_events": 141712,
    "fact_tickets": 24918,
}

EXPECTED_SOURCES = {
    "cisa_kev": "cisa_kev/known_exploited_vulnerabilities.csv",
    "nvd_2024": "nvd/nvdcve-2.0-2024.json.gz",
    "nvd_2025": "nvd/nvdcve-2.0-2025.json.gz",
    "nvd_2026": "nvd/nvdcve-2.0-2026.json.gz",
    "first_epss": "epss/epss_scores-current.csv.gz",
    "uci_incident": "uci/incident_event_log.zip",
}

REPORT = {
    "snapshot_id": SNAPSHOT_ID,
    "tables": {},
    "quality": {},
}


# ============================================================
# COMMON UTILITIES
# ============================================================

def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def clean(value):
    if value is None:
        return None

    value = str(value).strip()

    if value in ("", "?"):
        return None

    return value


def normalize_cve(value):
    value = clean(value)

    require(value is not None, "Missing CVE ID")

    value = value.upper()

    require(
        re.fullmatch(r"CVE-\d{4}-\d{4,}", value),
        f"Invalid CVE ID: {value}"
    )

    return value


def parse_date(value):
    value = clean(value)

    if value is None:
        return None

    return date.fromisoformat(value)


def parse_nvd_datetime(value):
    value = clean(value)

    if value is None:
        return None

    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)

    return dt


def parse_uci_datetime(value):
    value = clean(value)

    if value is None:
        return None

    for fmt in (
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue

    raise ValueError(f"Invalid UCI timestamp: {value}")


def parse_integer(value):
    value = clean(value)
    return int(value) if value is not None else None


def parse_boolean(value):
    value = clean(value)

    if value is None:
        return None

    mapping = {
        "true": True,
        "false": False,
        "1": True,
        "0": False,
    }

    key = value.lower()

    require(key in mapping, f"Invalid boolean: {value}")

    return mapping[key]


# ============================================================
# SNAPSHOT VERIFICATION
# ============================================================

def verify_snapshot():
    print("\n[1/6] VERIFYING FROZEN SNAPSHOT")

    manifest = json.loads(
        MANIFEST.read_text(encoding="utf-8-sig")
    )

    require(
        manifest["snapshot_id"] == SNAPSHOT_ID,
        "Unexpected snapshot ID"
    )

    require(
        manifest.get("frozen") is True,
        "Snapshot is not frozen"
    )

    require(
        set(manifest["sources"]) == set(EXPECTED_SOURCES),
        "Unexpected snapshot sources"
    )

    for name, relative in EXPECTED_SOURCES.items():
        source = manifest["sources"][name]
        path = RAW / relative

        require(
            source["path"] == f"data/raw/{relative}",
            f"Unexpected source path: {name}"
        )

        require(path.is_file(), f"Missing file: {path}")

        require(
            path.stat().st_size == source["size_bytes"],
            f"File size mismatch: {name}"
        )

        require(
            sha256_file(path) == source["sha256"],
            f"SHA-256 mismatch: {name}"
        )

        print(f"  [PASS] {name}")

    return manifest


# ============================================================
# OUTPUT VALIDATION
# ============================================================

def save_table(df, name, stage, unique_key=None):
    require(
        df.height == EXPECTED_ROWS[name],
        f"{name}: expected {EXPECTED_ROWS[name]}, got {df.height}"
    )

    if unique_key:
        require(
            df[unique_key].null_count() == 0,
            f"{name}: NULL primary key"
        )

        require(
            df[unique_key].n_unique() == df.height,
            f"{name}: duplicate primary key"
        )

    path = stage / f"{name}.parquet"

    df.write_parquet(path, compression="zstd")

    actual_rows = pl.scan_parquet(path).select(
        pl.len()
    ).collect().item()

    require(
        actual_rows == df.height,
        f"Parquet row count mismatch: {name}"
    )

    REPORT["tables"][name] = {
        "rows": df.height,
        "columns": df.width,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "schema": {
            col: str(dtype)
            for col, dtype in df.schema.items()
        },
        "null_counts": df.null_count().row(0, named=True),
    }

    print(
        f"  [SAVED] {name}.parquet"
        f" | {df.height:,} rows"
        f" | {df.width} columns"
    )


# ============================================================
# CISA KEV
# ============================================================

def transform_kev(stage):
    print("\n[2/6] TRANSFORMING CISA KEV")

    path = RAW / EXPECTED_SOURCES["cisa_kev"]
    records = []

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as f:

        for row in csv.DictReader(f):
            records.append({
                "cve_id": normalize_cve(row["cveID"]),
                "vendor": clean(row["vendorProject"]),
                "product": clean(row["product"]),
                "vulnerability_name": clean(
                    row["vulnerabilityName"]
                ),
                "date_added": parse_date(row["dateAdded"]),
                "due_date": parse_date(row["dueDate"]),
                "description": clean(row["shortDescription"]),
                "required_action": clean(row["requiredAction"]),
                "ransomware_use": clean(
                    row["knownRansomwareCampaignUse"]
                ),
                "cwes": clean(row.get("cwes")),
                "forensic_triage": clean(row.get("forensicTriage")),
                "notes": clean(row.get("notes")),
            })

    df = pl.DataFrame(
        records,
        infer_schema_length=None
    ).sort("cve_id")

    save_table(df, "fact_kev", stage, "cve_id")

    return set(df["cve_id"].to_list())


# ============================================================
# NVD CVE
# ============================================================

def extract_cvss(metrics):
    priority = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]

    # Primary across ALL versions first, then prefer newer CVSS.
    candidates = [
        (version, entry)
        for key, version in priority
        for entry in (metrics.get(key) or [])
    ]
    versions = [version for _, version in priority]
    candidates.sort(key=lambda pair: (
        pair[1].get("type") != "Primary",
        versions.index(pair[0]),
        str(pair[1].get("source", "")),
    ))
    for version, item in candidates:
        data = item.get("cvssData") or {}

        score = data.get("baseScore")

        if score is None:
            continue

        score = float(score)

        require(
            0 <= score <= 10,
            f"Invalid CVSS score: {score}"
        )

        severity = (
            data.get("baseSeverity")
            or item.get("baseSeverity")
        )

        return {
            "cvss_version": version,
            "cvss_score": score,
            "severity": (
                severity.upper() if severity else None
            ),
            "cvss_source": clean(item.get("source")),
            "cvss_vector": clean(data.get("vectorString")),
        }

    return {
        "cvss_version": None,
        "cvss_score": None,
        "severity": None,
        "cvss_source": None,
        "cvss_vector": None,
    }


def extract_cwes(weaknesses):
    values = set()

    for weakness in weaknesses or []:
        for desc in weakness.get("description", []):
            value = clean(desc.get("value"))

            if value:
                values.add(value)

    return ",".join(sorted(values)) if values else None


def extract_description(descriptions):
    for item in descriptions or []:
        if item.get("lang") == "en":
            return clean(item.get("value"))

    return None


def transform_nvd(stage):
    print("\n[3/6] TRANSFORMING NVD CVE")

    records = []

    for year in (2024, 2025, 2026):
        path = RAW / EXPECTED_SOURCES[f"nvd_{year}"]
        before = len(records)

        print(f"  [READING] NVD {year}")

        with gzip.open(path, "rb") as f:
            for item in ijson.items(f, "vulnerabilities.item"):
                cve = item["cve"]

                cve_id = normalize_cve(cve["id"])
                status = clean(cve.get("vulnStatus"))

                cvss = extract_cvss(
                    cve.get("metrics") or {}
                )

                records.append({
                    "cve_id": cve_id,
                    "cve_year": int(cve_id.split("-")[1]),
                    "source_year": year,
                    "published_at": parse_nvd_datetime(
                        cve.get("published")
                    ),
                    "last_modified_at": parse_nvd_datetime(
                        cve.get("lastModified")
                    ),
                    "vuln_status": status,
                    "is_rejected": (
                        status is not None
                        and status.lower() == "rejected"
                    ),
                    "description": extract_description(
                        cve.get("descriptions")
                    ),
                    "cwes": extract_cwes(
                        cve.get("weaknesses")
                    ),
                    **cvss,
                })

        print(f"  [DONE] {len(records) - before:,} records")

    df = pl.DataFrame(
        records,
        infer_schema_length=None
    ).sort("cve_id")

    del records

    REPORT["quality"]["nvd"] = {
        "rejected_count": df.filter(
            pl.col("is_rejected")
        ).height,
        "missing_cvss": df["cvss_score"].null_count(),
        "missing_severity": df["severity"].null_count(),
        "missing_cwes": df["cwes"].null_count(),
    }

    require(
        REPORT["quality"]["nvd"]["rejected_count"] == 4439,
        "Unexpected number of rejected CVEs"
    )

    print(
        "  Missing CVSS:",
        f"{df['cvss_score'].null_count():,}"
    )

    print(
        "  Rejected CVEs:",
        f"{REPORT['quality']['nvd']['rejected_count']:,}"
    )

    save_table(df, "fact_nvd", stage, "cve_id")

    return set(df["cve_id"].to_list())


# ============================================================
# FIRST EPSS
# ============================================================

def transform_epss(stage):
    print("\n[4/6] TRANSFORMING FIRST EPSS")

    path = RAW / EXPECTED_SOURCES["first_epss"]

    with gzip.open(
        path, "rt", encoding="utf-8-sig"
    ) as f:

        metadata = f.readline().strip().lstrip("#")

        meta = dict(
            part.split(":", 1)
            for part in metadata.split(",")
        )

        score_date = date.fromisoformat(
            meta["score_date"][:10]
        )

        require(
            score_date.isoformat() == "2026-12-24",
            "Unexpected EPSS score date"
        )

        model_version = meta["model_version"]

        reader = csv.DictReader(f)

        cves = []
        scores = []
        percentiles = []

        for row in reader:
            cve_id = normalize_cve(row["cve"])

            score = float(row["epss"])
            percentile = float(row["percentile"])

            require(
                0 <= score <= 1,
                f"Invalid EPSS score: {score}"
            )

            require(
                0 <= percentile <= 1,
                f"Invalid percentile: {percentile}"
            )

            cves.append(cve_id)
            scores.append(score)
            percentiles.append(percentile)

    df = pl.DataFrame({
        "cve_id": cves,
        "epss_score": scores,
        "percentile": percentiles,
    }).with_columns(
        pl.lit(score_date).alias("score_date"),
        pl.lit(model_version).alias("model_version"),
    ).sort("cve_id")

    REPORT["quality"]["epss"] = {
        "score_date": score_date.isoformat(),
        "model_version": model_version,
    }

    print(f"  Score date: {score_date}")
    print(f"  Model version: {model_version}")

    save_table(df, "fact_epss", stage, "cve_id")

    return set(cves)


# ============================================================
# MASTER CVE DIMENSION
# ============================================================

def build_dim_cve(stage, kev, nvd, epss):
    print("\n[5/6] BUILDING MASTER CVE DIMENSION")

    all_cves = sorted(kev | nvd | epss)

    df = pl.DataFrame({
        "cve_id": all_cves,
        "cve_year": [
            int(cve.split("-")[1])
            for cve in all_cves
        ],
        "has_kev": [
            cve in kev for cve in all_cves
        ],
        "has_nvd": [
            cve in nvd for cve in all_cves
        ],
        "has_epss": [
            cve in epss for cve in all_cves
        ],
    })

    coverage = {
        "total_unique_cves": len(all_cves),
        "all_three_sources": len(kev & nvd & epss),
        "kev_without_nvd": len(kev - nvd),
        "nvd_without_epss": len(nvd - epss),
        "epss_without_nvd": len(epss - nvd),
        "kev_without_epss": len(kev - epss),
    }

    expected_coverage = {
        "total_unique_cves": 438469,
        "all_three_sources": 643,
        "kev_without_nvd": 1224,
        "nvd_without_epss": 4444,
        "epss_without_nvd": 234522,
        "kev_without_epss": 0,
    }

    require(
        coverage == expected_coverage,
        f"CVE coverage mismatch: {coverage}"
    )

    REPORT["coverage"] = coverage

    save_table(df, "dim_cve", stage, "cve_id")

    for key, value in coverage.items():
        print(f"  {key}: {value:,}")


# ============================================================
# UCI INCIDENT LOG
# ============================================================

def transform_uci(stage):
    print("\n[6/6] TRANSFORMING UCI INCIDENT LOG")

    path = RAW / EXPECTED_SOURCES["uci_incident"]

    records = []

    with zipfile.ZipFile(path) as archive:
        with archive.open("incident_event_log.csv") as raw:
            file = io.TextIOWrapper(
                raw,
                encoding="utf-8-sig",
                newline=""
            )

            reader = csv.DictReader(file)

            for index, row in enumerate(reader, start=1):
                ticket_id = clean(row["number"])

                require(
                    ticket_id is not None,
                    "Missing UCI ticket ID"
                )

                records.append({
                    "event_id": index,
                    "ticket_id": ticket_id,
                    "status": clean(row["incident_state"]),
                    "active": parse_boolean(row["active"]),
                    "priority": clean(row["priority"]),
                    "impact": clean(row["impact"]),
                    "urgency": clean(row["urgency"]),
                    "category": clean(row["category"]),
                    "subcategory": clean(row["subcategory"]),
                    "assignment_group": clean(
                        row["assignment_group"]
                    ),
                    "assigned_to": clean(row["assigned_to"]),
                    "reopen_count": parse_integer(
                        row["reopen_count"]
                    ),
                    "reassignment_count": parse_integer(
                        row["reassignment_count"]
                    ),
                    "update_count": parse_integer(
                        row["sys_mod_count"]
                    ),
                    "made_sla": parse_boolean(
                        row["made_sla"]
                    ),
                    "opened_at": parse_uci_datetime(
                        row["opened_at"]
                    ),
                    "updated_at": parse_uci_datetime(
                        row["sys_updated_at"]
                    ),
                    "resolved_at": parse_uci_datetime(
                        row["resolved_at"]
                    ),
                    "closed_at": parse_uci_datetime(
                        row["closed_at"]
                    ),
                    "closed_code": clean(row["closed_code"]),
                })

    events = pl.DataFrame(
        records,
        infer_schema_length=None
    )

    del records

    require(
        events["ticket_id"].n_unique() == 24918,
        "Unexpected UCI ticket count"
    )

    require(
        events["updated_at"].null_count() == 0,
        "Missing update timestamps. Cannot infer latest state safely."
    )

    save_table(
        events.sort("event_id"),
        "fact_ticket_events",
        stage,
        "event_id"
    )

    # Choose latest observed event using timestamp,
    # update counter, then source row as deterministic tie-breaker.
    ordered = events.sort(
        [
            "ticket_id",
            "updated_at",
            "update_count",
            "event_id",
        ],
        nulls_last=False
    )

    tickets = (
        ordered
        .unique(
            subset=["ticket_id"],
            keep="last",
            maintain_order=True
        )
        .rename({"event_id": "latest_event_id"})
        .sort("ticket_id")
    )

    ambiguous = (
        events
        .join(
            tickets.select(
                "ticket_id",
                "updated_at",
                "update_count"
            ),
            on=["ticket_id", "updated_at", "update_count"],
            how="inner"
        )
        .group_by("ticket_id")
        .agg(
            pl.col("status").n_unique().alias("status_count")
        )
        .filter(pl.col("status_count") > 1)
    )

    REPORT["quality"]["uci"] = {
        "total_events": events.height,
        "unique_tickets": tickets.height,
        "events_per_ticket": round(
            events.height / tickets.height, 4
        ),
        "updated_at_min": str(events["updated_at"].min()),
        "updated_at_max": str(events["updated_at"].max()),
        "ambiguous_latest_status": ambiguous.height,
    }

    print(f"  Events: {events.height:,}")
    print(f"  Tickets: {tickets.height:,}")
    print(f"  Latest status ties: {ambiguous.height:,}")

    if ambiguous.height:
        print(
            "  [WARNING] Some tickets have conflicting "
            "latest states. Review before benchmarking."
        )

    save_table(
        tickets,
        "fact_tickets",
        stage,
        "ticket_id"
    )


# ============================================================
# MAIN PIPELINE
# ============================================================

def main():
    started = time.perf_counter()

    print("=" * 65)
    print("SOC AI COPILOT - DATA TRANSFORMATION")
    print("=" * 65)

    verify_snapshot()

    OUTPUT.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    # Stage outputs before replacing generated parquet files.
    with tempfile.TemporaryDirectory(
        dir=OUTPUT,
        prefix="transform_"
    ) as temp:

        stage = Path(temp)

        kev = transform_kev(stage)
        nvd = transform_nvd(stage)
        epss = transform_epss(stage)

        build_dim_cve(stage, kev, nvd, epss)

        del kev, nvd, epss

        transform_uci(stage)

        require(
            set(REPORT["tables"]) == set(EXPECTED_ROWS),
            "Incomplete transformation"
        )

        for name in EXPECTED_ROWS:
            source = stage / f"{name}.parquet"
            destination = OUTPUT / f"{name}.parquet"

            source.replace(destination)

    REPORT["completed_at_utc"] = datetime.now(
        timezone.utc
    ).isoformat()

    REPORT["duration_seconds"] = round(
        time.perf_counter() - started, 2
    )

    REPORT["status"] = (
        "PASS_WITH_WARNINGS"
        if REPORT["quality"]["uci"]["ambiguous_latest_status"]
        else "PASS"
    )

    REPORT_PATH.write_text(
        json.dumps(
            REPORT,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 65)
    print("TRANSFORMATION SUMMARY")
    print("=" * 65)

    for name, info in REPORT["tables"].items():
        size_mb = info["size_bytes"] / 1024 / 1024

        print(
            f"{name:25}"
            f"{info['rows']:>12,} rows"
            f"{size_mb:>10.2f} MB"
        )

    print("-" * 65)
    print(f"Snapshot : {SNAPSHOT_ID}")
    print(f"Tables   : {len(REPORT['tables'])}")
    print(f"Duration : {REPORT['duration_seconds']} seconds")
    print(f"Status   : {REPORT['status']}")
    print(f"Output   : {OUTPUT}")
    print(f"Report   : {REPORT_PATH}")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"\n[FAIL] {type(exc).__name__}: {exc}")
        raise
