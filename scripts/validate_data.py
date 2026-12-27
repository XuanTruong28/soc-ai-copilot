"""
SOC AI Copilot - Data Validation
Week 1 - Frozen snapshot verification.

Validates raw datasets against the existing manifest.
Never modifies the raw datasets or the frozen manifest.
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
from datetime import datetime, timezone
from pathlib import Path

import ijson


ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
MANIFEST = ROOT / "data" / "manifest.json"
REPORT_DIR = ROOT / "experiments" / "results"
REPORT_PATH = REPORT_DIR / "data_validation.json"

EXPECTED_SNAPSHOT = "soc-week1-v1"
EXPECTED_TOTAL = 781551

EXPECTED_SOURCES = {
    "cisa_kev": "data/raw/cisa_kev/known_exploited_vulnerabilities.csv",
    "nvd_2024": "data/raw/nvd/nvdcve-2.0-2024.json.gz",
    "nvd_2025": "data/raw/nvd/nvdcve-2.0-2025.json.gz",
    "nvd_2026": "data/raw/nvd/nvdcve-2.0-2026.json.gz",
    "first_epss": "data/raw/epss/epss_scores-current.csv.gz",
    "uci_incident": "data/raw/uci/incident_event_log.zip",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def validate_columns(actual, required):
    missing = set(required) - set(actual or [])

    require(
        not missing,
        f"Missing required columns: {sorted(missing)}"
    )


def load_manifest():
    require(MANIFEST.is_file(), "Manifest not found")

    manifest = json.loads(
        MANIFEST.read_text(encoding="utf-8-sig")
    )

    require(
        manifest.get("snapshot_id") == EXPECTED_SNAPSHOT,
        "Unexpected snapshot ID"
    )

    require(
        manifest.get("frozen") is True,
        "Snapshot is not frozen"
    )

    require(
        set(manifest.get("sources", {})) == set(EXPECTED_SOURCES),
        "Unexpected or missing dataset sources"
    )

    require(
        manifest.get("total_raw_records") == EXPECTED_TOTAL,
        "Unexpected manifest record total"
    )

    return manifest


def validate_file(name, source):
    expected_path = EXPECTED_SOURCES[name]

    require(
        source["path"] == expected_path,
        f"Unexpected file path: {name}"
    )

    path = ROOT / expected_path

    require(path.is_file(), f"Missing file: {path}")

    actual_size = path.stat().st_size

    require(actual_size > 0, "Empty file")

    require(
        actual_size == source["size_bytes"],
        "File size mismatch"
    )

    actual_hash = sha256_file(path)

    require(
        actual_hash == source["sha256"],
        "SHA-256 mismatch. Frozen dataset has changed."
    )

    return path


def inspect_kev(path):
    required = [
        "cveID",
        "vendorProject",
        "product",
        "vulnerabilityName",
        "dateAdded",
        "dueDate",
    ]

    ids = set()
    dates = []
    count = 0

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)
        validate_columns(reader.fieldnames, required)

        for row in reader:
            cve_id = row["cveID"].strip()

            require(
                cve_id.startswith("CVE-"),
                f"Invalid CVE ID: {cve_id}"
            )

            ids.add(cve_id)
            count += 1

            if row["dateAdded"]:
                dates.append(
                    datetime.fromisoformat(
                        row["dateAdded"]
                    ).date().isoformat()
                )

    require(count == len(ids), "Duplicate KEV CVEs")

    return {
        "records": count,
        "unique_identifiers": len(ids),
        "duplicates": count - len(ids),
        "date_added_min": min(dates) if dates else None,
        "date_added_max": max(dates) if dates else None,
    }, ids


def inspect_nvd(path):
    ids = set()
    dates = []
    statuses = Counter()
    count = 0
    missing_metrics = 0
    missing_weaknesses = 0

    with gzip.open(path, "rb") as file:
        for item in ijson.items(file, "vulnerabilities.item"):
            cve = item["cve"]

            validate_columns(
                cve.keys(),
                ["id", "published", "vulnStatus"]
            )

            cve_id = cve["id"].strip()

            require(
                cve_id.startswith("CVE-"),
                f"Invalid CVE ID: {cve_id}"
            )

            ids.add(cve_id)
            count += 1

            statuses[cve["vulnStatus"]] += 1

            if not cve.get("metrics"):
                missing_metrics += 1

            if not cve.get("weaknesses"):
                missing_weaknesses += 1

            if cve["published"]:
                dates.append(
                    datetime.fromisoformat(
                        cve["published"][:10]
                    ).date().isoformat()
                )

    require(count > 0, "No NVD records found")
    require(count == len(ids), "Duplicate NVD CVEs")

    return {
        "records": count,
        "unique_identifiers": len(ids),
        "duplicates": count - len(ids),
        "published_min": min(dates) if dates else None,
        "published_max": max(dates) if dates else None,
        "status_distribution": dict(statuses),
        "missing_metrics": missing_metrics,
        "missing_weaknesses": missing_weaknesses,
    }, ids


def inspect_epss(path):
    ids = set()
    count = 0

    with gzip.open(
        path, "rt", encoding="utf-8-sig"
    ) as file:

        metadata = file.readline().strip()

        require(
            "score_date:2026-12-24" in metadata,
            "Unexpected EPSS snapshot date"
        )

        reader = csv.DictReader(file)

        validate_columns(
            reader.fieldnames,
            ["cve", "epss", "percentile"]
        )

        for row in reader:
            cve_id = row["cve"].strip()
            score = float(row["epss"])
            percentile = float(row["percentile"])

            require(
                cve_id.startswith("CVE-"),
                f"Invalid CVE ID: {cve_id}"
            )

            require(
                0 <= score <= 1,
                f"Invalid EPSS score: {score}"
            )

            require(
                0 <= percentile <= 1,
                f"Invalid percentile: {percentile}"
            )

            ids.add(cve_id)
            count += 1

    require(count == len(ids), "Duplicate EPSS CVEs")

    return {
        "records": count,
        "unique_identifiers": len(ids),
        "duplicates": count - len(ids),
        "metadata": metadata,
        "score_date": "2026-12-24",
    }, ids


def inspect_uci(path):
    tickets = set()
    statuses = Counter()
    dates = []
    count = 0
    missing_dates = 0
    unparsed_dates = 0

    required = [
        "number",
        "incident_state",
        "active",
        "priority",
        "opened_at",
        "sys_updated_at",
        "resolved_at",
        "closed_at",
    ]

    with zipfile.ZipFile(path) as archive:
        require(
            archive.testzip() is None,
            "Corrupted ZIP archive"
        )

        require(
            "incident_event_log.csv" in archive.namelist(),
            "Missing incident_event_log.csv"
        )

        with archive.open("incident_event_log.csv") as raw:
            file = io.TextIOWrapper(
                raw,
                encoding="utf-8-sig",
                newline=""
            )

            reader = csv.DictReader(file)

            validate_columns(reader.fieldnames, required)

            for row in reader:
                ticket_id = row["number"].strip()

                require(
                    ticket_id not in ("", "?"),
                    "Missing ticket ID"
                )

                tickets.add(ticket_id)
                statuses[row["incident_state"]] += 1
                count += 1

                value = row["sys_updated_at"].strip()

                if value in ("", "?"):
                    missing_dates += 1
                    continue

                try:
                    parsed = datetime.strptime(
                        value,
                        "%d/%m/%Y %H:%M"
                    )
                    dates.append(parsed)
                except ValueError:
                    unparsed_dates += 1

    require(count == 141712, "Unexpected event count")
    require(len(tickets) == 24918, "Unexpected ticket count")

    return {
        "records": count,
        "unique_identifiers": len(tickets),
        "events_per_ticket": round(count / len(tickets), 4),
        "event_status_distribution": dict(statuses),
        "updated_at_min": min(dates).isoformat() if dates else None,
        "updated_at_max": max(dates).isoformat() if dates else None,
        "missing_updated_at": missing_dates,
        "unparsed_updated_at": unparsed_dates,
    }, tickets


def calculate_coverage(id_sets):
    kev = id_sets["cisa_kev"]
    epss = id_sets["first_epss"]

    nvd = (
        id_sets["nvd_2024"]
        | id_sets["nvd_2025"]
        | id_sets["nvd_2026"]
    )

    nvd_raw_count = sum(
        len(id_sets[name])
        for name in ("nvd_2024", "nvd_2025", "nvd_2026")
    )

    require(
        nvd_raw_count == len(nvd),
        "Duplicate CVEs across NVD year files"
    )

    return {
        "total_unique_cves": len(kev | nvd | epss),
        "nvd_unique_cves": len(nvd),
        "kev_unique_cves": len(kev),
        "epss_unique_cves": len(epss),
        "kev_and_nvd": len(kev & nvd),
        "kev_and_epss": len(kev & epss),
        "nvd_and_epss": len(nvd & epss),
        "all_three_sources": len(kev & nvd & epss),
        "kev_without_nvd": len(kev - nvd),
        "nvd_without_epss": len(nvd - epss),
        "epss_without_nvd": len(epss - nvd),
        "kev_without_epss": len(kev - epss),
    }


def main():
    started = time.perf_counter()

    print("=" * 60)
    print("SOC AI COPILOT - DATA VALIDATION")
    print("=" * 60)

    report = {
        "snapshot_id": EXPECTED_SNAPSHOT,
        "validated_at_utc": datetime.now(timezone.utc).isoformat(),
        "sources": {},
        "errors": [],
        "warnings": [],
    }

    id_sets = {}
    total = 0

    try:
        manifest = load_manifest()
        print("[PASS] Frozen manifest")
    except Exception as exc:
        print(f"[FAIL] Manifest: {exc}")
        return 1

    for name, source in manifest["sources"].items():
        print(f"\n[CHECKING] {name}")

        try:
            path = validate_file(name, source)

            print("  [PASS] File exists")
            print("  [PASS] File size")
            print("  [PASS] SHA-256")

            if name == "cisa_kev":
                stats, ids = inspect_kev(path)

            elif name.startswith("nvd_"):
                stats, ids = inspect_nvd(path)

            elif name == "first_epss":
                stats, ids = inspect_epss(path)

            elif name == "uci_incident":
                stats, ids = inspect_uci(path)

            else:
                raise ValueError(f"Unknown source: {name}")

            require(
                stats["records"] == source["records"],
                "Record count mismatch"
            )

            require(
                stats["unique_identifiers"]
                == source["unique_identifiers"],
                "Unique identifier count mismatch"
            )

            if stats.get("unparsed_updated_at", 0):
                report["warnings"].append(
                    "UCI contains unparsed timestamps: "
                    + str(stats["unparsed_updated_at"])
                )

            total += stats["records"]

            if name != "uci_incident":
                id_sets[name] = ids

            stats["status"] = "PASS"
            stats["sha256_verified"] = True

            report["sources"][name] = stats

            print("  [PASS] Required schema")
            print(f"  [PASS] Records: {stats['records']:,}")
            print(
                "  [PASS] Unique IDs: "
                f"{stats['unique_identifiers']:,}"
            )

        except Exception as exc:
            message = f"{name}: {exc}"

            report["errors"].append(message)

            report["sources"][name] = {
                "status": "FAIL",
                "error": str(exc),
            }

            print(f"  [FAIL] {message}")

    if not report["errors"]:
        try:
            require(
                total == EXPECTED_TOTAL,
                "Unexpected total raw record count"
            )

            coverage = calculate_coverage(id_sets)
            report["coverage"] = coverage

            print("\n" + "=" * 60)
            print("CVE DATA COVERAGE")
            print("=" * 60)

            for key, value in coverage.items():
                print(f"{key:30} {value:>12,}")

        except Exception as exc:
            report["errors"].append(str(exc))

    report["total_records"] = total
    report["duration_seconds"] = round(
        time.perf_counter() - started, 2
    )

    if report["errors"]:
        report["status"] = "FAIL"
    elif report["warnings"]:
        report["status"] = "PASS_WITH_WARNINGS"
    else:
        report["status"] = "PASS"

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print("\n" + "=" * 60)
    print("VALIDATION SUMMARY")
    print("=" * 60)

    print(f"Snapshot       : {EXPECTED_SNAPSHOT}")
    print(f"Total records  : {total:,}")
    print(f"Errors         : {len(report['errors'])}")
    print(f"Warnings       : {len(report['warnings'])}")
    print(f"Duration       : {report['duration_seconds']} seconds")
    print(f"Status         : {report['status']}")
    print(f"Report         : {REPORT_PATH}")

    for warning in report["warnings"]:
        print(f"[WARNING] {warning}")

    for error in report["errors"]:
        print(f"[ERROR] {error}")

    return 1 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
