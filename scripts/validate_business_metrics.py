"""
SOC AI Copilot
Week 1 - Step 9.5
Business metrics reconciliation.

Read-only ClickHouse queries.
Independent reference calculations from Parquet.
"""

import calendar
import hashlib
import json
import math
import sys
import time

from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import polars as pl
from dotenv import dotenv_values


ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

from scripts.setup_permissions import ClickHouseClient


PROCESSED = ROOT / "data" / "processed"

SYNTHETIC = ROOT / "data" / "synthetic" / "v2"

REPORT = (
    ROOT / "experiments" / "results"
    / "business_metrics_validation.json"
)

TABLES = {
    "dim_cve": (PROCESSED, 438469),
    "fact_nvd": (PROCESSED, 203947),
    "fact_kev": (PROCESSED, 1867),
    "fact_epss": (PROCESSED, 434025),
    "fact_tickets": (PROCESSED, 24918),
    "fact_ticket_events": (PROCESSED, 141712),
    "dim_pnl": (SYNTHETIC, 5),
    "dim_asset": (SYNTHETIC, 1000),
    "fact_findings": (SYNTHETIC, 15000),
}

V2_HASHES = {
    "dim_pnl":
        "f6fa366097dab01e76de6877b89536effbba195acc1266599fd37c1e2f3e2408",
    "dim_asset":
        "febc269edbcdf26eea2c7125d68ec8c201d53080ae6f8add32ced785220c573e",
    "fact_findings":
        "ef42682dab82196bf8129db5a0559b80ec35337d735dc00668d1bddba4eea57d",
}


checks = []
warnings = []
queries = []
frames = {}

started = time.perf_counter()

report = {
    "project": "SOC AI Copilot",
    "step": "9.5",
    "raw_snapshot": "soc-week1-v1",
    "synthetic_version": "2.0",
    "seed": 42,
    "started_at_utc": datetime.now(timezone.utc).isoformat(),
    "checks": checks,
    "warnings": warnings,
    "queries": queries,
    "source_files": {},
    "pnl_statistics": {},
    "business_metrics": {},
}

agent = None


def section(title):
    print()
    print("=" * 90)
    print(title)
    print("=" * 90)


def sha256(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(block)

    return digest.hexdigest()


def check(name, expected, actual, scope="", query_id=None):

    if isinstance(expected, float) and actual is not None:

        passed = math.isclose(
            expected,
            float(actual),
            rel_tol=1e-9,
            abs_tol=1e-10,
        )

    else:
        passed = expected == actual

    checks.append({
        "name": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
        "scope": scope,
        "query_id": query_id,
    })

    status = "PASS" if passed else "FAIL"

    print(
        f"[{status}] {name:<49} "
        f"expected={str(expected):>12} "
        f"actual={str(actual):>12}"
    )

    return passed


def require(name, condition):

    if not check(name, True, bool(condition)):
        raise RuntimeError(name)


def query(sql, scope):

    query_id = f"Q{len(queries) + 1:03d}"

    begin = time.perf_counter()

    entry = {
        "query_id": query_id,
        "sql": sql.strip(),
        "scope": scope,
    }

    queries.append(entry)

    try:

        result = agent.rows(sql.strip())

        entry["result"] = result
        entry["status"] = "PASS"

        return query_id, result

    except Exception as exc:

        entry["status"] = "FAIL"
        entry["error"] = str(exc)

        raise

    finally:

        entry["duration_seconds"] = round(
            time.perf_counter() - begin,
            4,
        )


def metrics(title, sql, expected):

    query_id, result = query(sql, title)

    if len(result) != 1:
        raise RuntimeError(
            f"{title}: expected one aggregate row, "
            f"received {len(result)}"
        )

    values = result[0]

    normalized = {}

    for name, expected_value in expected.items():

        if name not in values:
            raise RuntimeError(
                f"{title}: missing SQL field {name}"
            )

        actual = values[name]

        if actual is not None:

            if isinstance(expected_value, float):
                actual = float(actual)

            elif isinstance(expected_value, int):
                actual = int(actual)

        check(
            name,
            expected_value,
            actual,
            title,
            query_id,
        )

        normalized[name] = actual

    report["business_metrics"][title] = normalized

    return normalized


def distribution(table, frame, column):

    scope = f"{table}.{column} distribution"

    query_id, result = query(
        f"""
        SELECT
            `{column}` AS category_value,
            count() AS records
        FROM `{table}`
        GROUP BY `{column}`
        """,
        scope,
    )

    expected = {
        row[column]: row["len"]
        for row in frame.group_by(column).len().to_dicts()
    }

    actual = {
        row["category_value"]: int(row["records"])
        for row in result
    }

    categories = sorted(
        set(expected) | set(actual),
        key=str,
    )

    for category in categories:

        label = "NULL" if category is None else str(category)

        check(
            f"{table}.{column} = {label}",
            expected.get(category, 0),
            actual.get(category, 0),
            scope,
            query_id,
        )


def main():

    global agent

    section("01. READ-ONLY CLICKHOUSE CONNECTION")

    env = dotenv_values(
        ROOT / ".env",
        interpolate=False,
    )

    require(
        "Expected local ClickHouse host",
        env["CLICKHOUSE_HOST"] == "127.0.0.1",
    )

    require(
        "Expected database",
        env["CLICKHOUSE_DATABASE"] == "soc_warehouse",
    )

    require(
        "Expected agent username",
        env["CLICKHOUSE_AGENT_USER"] == "soc_agent",
    )

    agent = ClickHouseClient(
        env["CLICKHOUSE_HOST"],
        int(env["CLICKHOUSE_HTTP_PORT"]),
        env["CLICKHOUSE_DATABASE"],
        env["CLICKHOUSE_AGENT_USER"],
        env["CLICKHOUSE_AGENT_PASSWORD"],
    )

    require(
        "Authenticated as soc_agent",
        agent.scalar("SELECT currentUser()") == "soc_agent",
    )

    require(
        "Read-only mode enabled",
        agent.scalar("SELECT getSetting('readonly')") == "1",
    )

    require(
        "Correct result row limit",
        int(agent.scalar(
            "SELECT getSetting('max_result_rows')"
        )) == 1000,
    )

    require(
        "Correct execution timeout",
        float(agent.scalar(
            "SELECT getSetting('max_execution_time')"
        )) == 10,
    )

    report["clickhouse_version"] = agent.scalar(
        "SELECT version()"
    )

    print(f"ClickHouse version: {report['clickhouse_version']}")

    section("02. SOURCE REGISTRY AND TABLE COUNTS")

    manifest_path = ROOT / "data" / "manifest.json"

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8-sig")
    )

    require(
        "Expected raw snapshot identifier",
        "soc-week1-v1" in json.dumps(manifest),
    )

    report["manifest_sha256"] = sha256(manifest_path)

    total_parquet = 0
    total_clickhouse = 0

    for table, (directory, expected_rows) in TABLES.items():

        path = directory / f"{table}.parquet"

        require(
            f"{table}: expected active path",
            path.is_file() and path.resolve() == path,
        )

        digest = sha256(path)

        if table in V2_HASHES:

            require(
                f"{table}: frozen V2 checksum",
                digest == V2_HASHES[table],
            )

        df = pl.read_parquet(path)

        frames[table] = df

        require(
            f"{table}: expected source rows",
            df.height == expected_rows,
        )

        query_id, result = query(
            f"SELECT count() AS records FROM `{table}`",
            f"Physical row count for {table}",
        )

        actual_count = int(result[0]["records"])

        check(
            f"{table}: ClickHouse vs Parquet",
            df.height,
            actual_count,
            table,
            query_id,
        )

        total_parquet += df.height
        total_clickhouse += actual_count

        report["source_files"][table] = {
            "path": path.relative_to(ROOT).as_posix(),
            "sha256": digest,
            "parquet_rows": df.height,
            "clickhouse_rows": actual_count,
        }

    check(
        "Total physical rows",
        total_parquet,
        total_clickhouse,
    )

    check(
        "Expected total rows",
        1260943,
        total_clickhouse,
    )

    report["physical_rows"] = total_clickhouse

    cve = frames["dim_cve"]
    nvd = frames["fact_nvd"]
    kev = frames["fact_kev"]
    epss = frames["fact_epss"]

    tickets = frames["fact_tickets"]
    events = frames["fact_ticket_events"]

    pnl = frames["dim_pnl"]
    assets = frames["dim_asset"]
    findings = frames["fact_findings"]

    section("03. CVE COVERAGE AND CROSS-SOURCE VALIDATION")

    kev_ids = set(kev["cve_id"].to_list())
    nvd_ids = set(nvd["cve_id"].to_list())
    epss_ids = set(epss["cve_id"].to_list())

    coverage = metrics(
        "CVE source coverage",
        """
        SELECT
            uniqExact(cve_id) AS unique_cves,
            countIf(has_kev) AS kev_cves,
            countIf(has_nvd) AS nvd_cves,
            countIf(has_epss) AS epss_cves,
            countIf(has_kev AND has_nvd) AS kev_and_nvd,
            countIf(has_kev AND has_epss) AS kev_and_epss,
            countIf(has_nvd AND has_epss) AS nvd_and_epss,
            countIf(has_kev AND has_nvd AND has_epss)
                AS all_three,
            countIf(has_kev AND NOT has_nvd)
                AS kev_without_nvd,
            countIf(has_nvd AND NOT has_epss)
                AS nvd_without_epss,
            countIf(has_epss AND NOT has_nvd)
                AS epss_without_nvd
        FROM dim_cve
        """,
        {
            "unique_cves": len(kev_ids | nvd_ids | epss_ids),
            "kev_cves": len(kev_ids),
            "nvd_cves": len(nvd_ids),
            "epss_cves": len(epss_ids),
            "kev_and_nvd": len(kev_ids & nvd_ids),
            "kev_and_epss": len(kev_ids & epss_ids),
            "nvd_and_epss": len(nvd_ids & epss_ids),
            "all_three": len(kev_ids & nvd_ids & epss_ids),
            "kev_without_nvd": len(kev_ids - nvd_ids),
            "nvd_without_epss": len(nvd_ids - epss_ids),
            "epss_without_nvd": len(epss_ids - nvd_ids),
        },
    )

    check("All three source reference", 643, coverage["all_three"])

    section("04. NVD AND CVSS BUSINESS METRICS")

    metrics(
        "NVD vulnerability records",
        """
        SELECT
            count() AS nvd_records,
            countIf(is_rejected) AS rejected_cves,
            countIf(NOT is_rejected) AS non_rejected_cves,
            countIf(isNull(cvss_score)) AS missing_cvss,
            countIf(isNull(severity)) AS missing_severity,
            countIf(severity = 'NONE') AS severity_none,
            min(cvss_score) AS min_cvss,
            max(cvss_score) AS max_cvss,
            avg(cvss_score) AS avg_cvss
        FROM fact_nvd
        """,
        {
            "nvd_records": nvd.height,
            "rejected_cves": nvd["is_rejected"].sum(),
            "non_rejected_cves": nvd.filter(
                ~pl.col("is_rejected")
            ).height,
            "missing_cvss": nvd["cvss_score"].null_count(),
            "missing_severity": nvd["severity"].null_count(),
            "severity_none": nvd.filter(
                pl.col("severity") == "NONE"
            ).height,
            "min_cvss": nvd["cvss_score"].min(),
            "max_cvss": nvd["cvss_score"].max(),
            "avg_cvss": nvd["cvss_score"].mean(),
        },
    )

    distribution("fact_nvd", nvd, "severity")
    distribution("fact_nvd", nvd, "cvss_version")

    section("05. KEV AND EPSS METRICS")

    metrics(
        "KEV catalog",
        """
        SELECT
            uniqExact(cve_id) AS unique_kev,
            uniqExact(vendor) AS unique_vendors,
            uniqExact(product) AS unique_products,
            countIf(isNull(cwes)) AS missing_cwes,
            toString(min(date_added)) AS first_date_added,
            toString(max(date_added)) AS last_date_added
        FROM fact_kev
        """,
        {
            "unique_kev": kev["cve_id"].n_unique(),
            "unique_vendors": kev["vendor"].n_unique(),
            "unique_products": kev["product"].n_unique(),
            "missing_cwes": kev["cwes"].null_count(),
            "first_date_added": str(kev["date_added"].min()),
            "last_date_added": str(kev["date_added"].max()),
        },
    )

    metrics(
        "EPSS score coverage",
        """
        SELECT
            uniqExact(cve_id) AS unique_epss,
            uniqExact(score_date) AS score_dates,
            toString(min(score_date)) AS score_date_min,
            toString(max(score_date)) AS score_date_max,
            min(epss_score) AS min_epss,
            max(epss_score) AS max_epss,
            avg(epss_score) AS avg_epss,
            countIf(epss_score >= 0.5) AS epss_ge_50pct,
            countIf(epss_score >= 0.9) AS epss_ge_90pct
        FROM fact_epss
        """,
        {
            "unique_epss": epss["cve_id"].n_unique(),
            "score_dates": epss["score_date"].n_unique(),
            "score_date_min": str(epss["score_date"].min()),
            "score_date_max": str(epss["score_date"].max()),
            "min_epss": epss["epss_score"].min(),
            "max_epss": epss["epss_score"].max(),
            "avg_epss": epss["epss_score"].mean(),
            "epss_ge_50pct": epss.filter(
                pl.col("epss_score") >= 0.5
            ).height,
            "epss_ge_90pct": epss.filter(
                pl.col("epss_score") >= 0.9
            ).height,
        },
    )

    section("06. FACT GRAIN AND DISTINCT COUNT")

    metrics(
        "Asset inventory",
        """
        SELECT
            count() AS asset_rows,
            uniqExact(asset_id) AS distinct_assets,
            uniqExact(pnl_id) AS business_units,
            countIf(isNotNull(last_scan_date)) AS scanned_assets,
            countIf(isNull(last_scan_date)) AS unscanned_assets
        FROM dim_asset
        """,
        {
            "asset_rows": assets.height,
            "distinct_assets": assets["asset_id"].n_unique(),
            "business_units": assets["pnl_id"].n_unique(),
            "scanned_assets": assets.filter(
                pl.col("last_scan_date").is_not_null()
            ).height,
            "unscanned_assets": assets["last_scan_date"].null_count(),
        },
    )

    critical = findings.filter(
        pl.col("severity") == "CRITICAL"
    )

    unresolved_critical = critical.filter(
        pl.col("status").is_in(["OPEN", "IN_PROGRESS"])
    )

    metrics(
        "Finding grain and distinct counts",
        """
        SELECT
            count() AS findings,
            uniqExact(finding_id) AS unique_findings,
            uniqExact(asset_id) AS affected_assets,
            uniqExact(cve_id) AS distinct_cves,
            uniqExact(asset_id, cve_id) AS asset_cve_pairs,
            countIf(severity = 'CRITICAL') AS critical_findings,
            uniqExactIf(asset_id, severity = 'CRITICAL')
                AS critical_assets,
            uniqExactIf(cve_id, severity = 'CRITICAL')
                AS critical_cves,
            countIf(
                severity = 'CRITICAL'
                AND status IN ('OPEN', 'IN_PROGRESS')
            ) AS unresolved_critical_findings,
            uniqExactIf(
                asset_id,
                severity = 'CRITICAL'
                AND status IN ('OPEN', 'IN_PROGRESS')
            ) AS unresolved_critical_assets
        FROM fact_findings
        """,
        {
            "findings": findings.height,
            "unique_findings": findings["finding_id"].n_unique(),
            "affected_assets": findings["asset_id"].n_unique(),
            "distinct_cves": findings["cve_id"].n_unique(),
            "asset_cve_pairs": findings.select(
                ["asset_id", "cve_id"]
            ).unique().height,
            "critical_findings": critical.height,
            "critical_assets": critical["asset_id"].n_unique(),
            "critical_cves": critical["cve_id"].n_unique(),
            "unresolved_critical_findings": unresolved_critical.height,
            "unresolved_critical_assets": unresolved_critical[
                "asset_id"
            ].n_unique(),
        },
    )

    section("07. REMEDIATION STATUS AND SLA")

    distribution("fact_findings", findings, "status")
    distribution("fact_findings", findings, "severity")

    overdue = findings.filter(
        pl.col("is_overdue") == True
    )

    not_overdue = findings.filter(
        pl.col("is_overdue") == False
    )

    unknown_overdue = findings.filter(
        pl.col("is_overdue").is_null()
    )

    sla = metrics(
        "Synthetic SLA and unknown status",
        """
        SELECT
            countIf(is_overdue = true) AS overdue,
            countIf(is_overdue = false) AS not_overdue,
            countIf(isNull(is_overdue)) AS unknown_overdue,
            countIf(isNull(cvss_score)) AS missing_cvss,
            countIf(isNull(severity)) AS missing_severity,
            countIf(isNull(due_date)) AS missing_due_date,
            countIf(isNull(sla_days)) AS missing_sla_days,
            countIf(status IN ('OPEN', 'IN_PROGRESS'))
                AS unresolved_findings,
            countIf(status = 'RESOLVED') AS resolved_findings,
            countIf(isNull(resolved_at)) AS missing_resolved_at
        FROM fact_findings
        """,
        {
            "overdue": overdue.height,
            "not_overdue": not_overdue.height,
            "unknown_overdue": unknown_overdue.height,
            "missing_cvss": findings["cvss_score"].null_count(),
            "missing_severity": findings["severity"].null_count(),
            "missing_due_date": findings["due_date"].null_count(),
            "missing_sla_days": findings["sla_days"].null_count(),
            "unresolved_findings": findings.filter(
                pl.col("status").is_in(["OPEN", "IN_PROGRESS"])
            ).height,
            "resolved_findings": findings.filter(
                pl.col("status") == "RESOLVED"
            ).height,
            "missing_resolved_at": findings[
                "resolved_at"
            ].null_count(),
        },
    )

    check(
        "TRUE + FALSE + NULL equals all findings",
        findings.height,
        sla["overdue"]
        + sla["not_overdue"]
        + sla["unknown_overdue"],
    )

    section("08. KNOWN EXPLOITED AND OVERDUE")

    kev_findings = findings.filter(
        pl.col("is_kev")
    )

    kev_overdue = findings.filter(
        pl.col("is_kev")
        & (pl.col("is_overdue") == True)
    )

    kev_unknown = findings.filter(
        pl.col("is_kev")
        & pl.col("is_overdue").is_null()
    )

    exploitation = metrics(
        "KEV membership and synthetic SLA overdue",
        """
        SELECT
            countIf(is_kev) AS kev_findings,
            countIf(is_overdue = true) AS all_overdue,
            countIf(
                is_kev AND is_overdue = true
            ) AS kev_overdue_findings,
            uniqExactIf(
                asset_id,
                is_kev AND is_overdue = true
            ) AS kev_overdue_assets,
            uniqExactIf(
                cve_id,
                is_kev AND is_overdue = true
            ) AS kev_overdue_cves,
            countIf(
                is_kev AND isNull(is_overdue)
            ) AS kev_unknown_overdue
        FROM fact_findings
        """,
        {
            "kev_findings": kev_findings.height,
            "all_overdue": overdue.height,
            "kev_overdue_findings": kev_overdue.height,
            "kev_overdue_assets": kev_overdue[
                "asset_id"
            ].n_unique(),
            "kev_overdue_cves": kev_overdue[
                "cve_id"
            ].n_unique(),
            "kev_unknown_overdue": kev_unknown.height,
        },
    )

    print()
    print("MENTOR EXAMPLE: MISSING KEV FILTER")
    print("-" * 65)

    all_overdue = exploitation["all_overdue"]
    correct_overdue = exploitation["kev_overdue_findings"]

    print(f"Without KEV filter : {all_overdue:,}")
    print(f"With KEV filter    : {correct_overdue:,}")
    print(f"Difference         : {all_overdue - correct_overdue:,}")

    report["mentor_example"] = {
        "without_kev_filter": all_overdue,
        "with_kev_filter": correct_overdue,
        "difference": all_overdue - correct_overdue,
    }

    section("09. JOIN AND REFERENTIAL INTEGRITY")

    joined = findings.join(
        assets.select(["asset_id", "pnl_id"]),
        on="asset_id",
        how="inner",
    )

    joined_pnl = joined.join(
        pnl.select(["pnl_id"]),
        on="pnl_id",
        how="inner",
    )

    joined_cve = findings.join(
        cve.select(["cve_id"]),
        on="cve_id",
        how="inner",
    )

    joined_kev = findings.join(
        kev.select(["cve_id"]),
        on="cve_id",
        how="inner",
    )

    joined_nvd = findings.join(
        nvd.select(["cve_id"]),
        on="cve_id",
        how="inner",
    )

    joined_epss = findings.join(
        epss.select(["cve_id"]),
        on="cve_id",
        how="inner",
    )

    metrics(
        "Asset and PnL joins",
        """
        SELECT
            count() AS joined_rows,
            uniqExact(f.finding_id) AS distinct_findings,
            uniqExact(a.asset_id) AS joined_assets,
            uniqExact(p.pnl_id) AS affected_pnls
        FROM fact_findings AS f
        INNER JOIN dim_asset AS a
            ON f.asset_id = a.asset_id
        INNER JOIN dim_pnl AS p
            ON a.pnl_id = p.pnl_id
        """,
        {
            "joined_rows": joined_pnl.height,
            "distinct_findings": joined_pnl[
                "finding_id"
            ].n_unique(),
            "joined_assets": joined_pnl["asset_id"].n_unique(),
            "affected_pnls": joined_pnl["pnl_id"].n_unique(),
        },
    )

    for table, reference in [
        ("dim_cve", joined_cve),
        ("fact_kev", joined_kev),
        ("fact_nvd", joined_nvd),
        ("fact_epss", joined_epss),
    ]:

        metrics(
            f"Finding join with {table}",
            f"""
            SELECT
                count() AS matching_findings,
                uniqExact(f.cve_id) AS matching_cves,
                uniqExact(f.asset_id) AS matching_assets
            FROM fact_findings AS f
            INNER JOIN {table} AS d
                ON f.cve_id = d.cve_id
            """,
            {
                "matching_findings": reference.height,
                "matching_cves": reference["cve_id"].n_unique(),
                "matching_assets": reference[
                    "asset_id"
                ].n_unique(),
            },
        )

    check(
        "No finding loss from asset join",
        findings.height,
        joined.height,
    )

    check(
        "No finding loss from PnL join",
        findings.height,
        joined_pnl.height,
    )

    check(
        "No missing CVE references",
        findings.height,
        joined_cve.height,
    )

    check(
        "KEV flag agrees with KEV join count",
        kev_findings.height,
        joined_kev.height,
    )

    check(
        "KEV flag agrees with exact KEV membership",
        True,
        set(kev_findings["finding_id"].to_list())
        == set(joined_kev["finding_id"].to_list()),
    )

    section("10. BUSINESS METRICS BY PNL")

    asset_query_id, asset_rows = query(
        """
        SELECT
            pnl_id,
            count() AS assets,
            countIf(isNotNull(last_scan_date)) AS scanned,
            countIf(isNull(last_scan_date)) AS unscanned
        FROM dim_asset
        GROUP BY pnl_id
        ORDER BY pnl_id
        """,
        "Asset inventory and scan coverage by business unit",
    )

    finding_query_id, finding_rows = query(
        """
        SELECT
            a.pnl_id AS pnl_id,
            count() AS findings,
            uniqExact(f.asset_id) AS affected_assets,
            uniqExact(f.cve_id) AS unique_cves,
            countIf(f.severity = 'CRITICAL') AS critical,
            countIf(f.is_kev) AS kev,
            countIf(f.is_overdue = true) AS overdue,
            countIf(isNull(f.cvss_score)) AS missing_cvss,
            countIf(isNull(f.is_overdue)) AS unknown_overdue
        FROM fact_findings AS f
        INNER JOIN dim_asset AS a
            ON f.asset_id = a.asset_id
        GROUP BY a.pnl_id
        ORDER BY a.pnl_id
        """,
        "Finding metrics by asset-owning PnL",
    )

    actual_assets = {
        row["pnl_id"]: row
        for row in asset_rows
    }

    actual_findings = {
        row["pnl_id"]: row
        for row in finding_rows
    }

    pnl_ids = sorted(pnl["pnl_id"].to_list())

    check(
        "All business units present in asset inventory",
        pnl_ids,
        sorted(actual_assets),
    )

    expected_finding_pnls = sorted(
        joined["pnl_id"].unique().to_list()
    )

    check(
        "Finding PnL coverage matches source",
        expected_finding_pnls,
        sorted(actual_findings),
    )

    for unit in pnl_ids:

        print()
        print(f"--- {unit} ---")

        a = assets.filter(pl.col("pnl_id") == unit)
        f = joined.filter(pl.col("pnl_id") == unit)

        source_asset_metrics = {
            "assets": a.height,
            "scanned": a.filter(
                pl.col("last_scan_date").is_not_null()
            ).height,
            "unscanned": a["last_scan_date"].null_count(),
        }

        result = {}

        for key, expected_value in source_asset_metrics.items():

            actual = int(actual_assets[unit][key])

            check(
                f"{unit}: {key}",
                expected_value,
                actual,
                f"Asset coverage for {unit}",
                asset_query_id,
            )

            result[key] = actual

        if f.height > 0:

            expected_findings = {
                "findings": f.height,
                "affected_assets": f["asset_id"].n_unique(),
                "unique_cves": f["cve_id"].n_unique(),
                "critical": f.filter(
                    pl.col("severity") == "CRITICAL"
                ).height,
                "kev": f["is_kev"].sum(),
                "overdue": f.filter(
                    pl.col("is_overdue") == True
                ).height,
                "missing_cvss": f["cvss_score"].null_count(),
                "unknown_overdue": f["is_overdue"].null_count(),
            }

            for key, expected_value in expected_findings.items():

                actual = int(actual_findings[unit][key])

                check(
                    f"{unit}: {key}",
                    expected_value,
                    actual,
                    f"Finding scope for {unit}",
                    finding_query_id,
                )

                result[key] = actual

        else:

            check(
                f"{unit}: no finding result group",
                False,
                unit in actual_findings,
                f"Finding scope for {unit}",
                finding_query_id,
            )

            result["findings"] = None
            result["critical"] = None
            result["missing_cvss"] = None

        if result["scanned"] == 0:

            result["coverage_state"] = "NO_SCAN_DATA"

        elif result["unscanned"] > 0:

            result["coverage_state"] = "PARTIAL_SCAN"

        elif result.get("missing_cvss", 0):

            result["coverage_state"] = "PARTIAL_CVSS"

        else:

            result["coverage_state"] = "COMPLETE_SCAN"

        report["pnl_statistics"][unit] = result

    section("11. TRUE ZERO VS MISSING DATA")

    stats = report["pnl_statistics"]

    check(
        "PNL03 missing CVSS",
        525,
        stats["PNL03"]["missing_cvss"],
    )

    check(
        "PNL03 partial CVSS coverage",
        "PARTIAL_CVSS",
        stats["PNL03"]["coverage_state"],
    )

    check(
        "PNL04 has assets",
        True,
        stats["PNL04"]["assets"] > 0,
    )

    check(
        "PNL04 all assets scanned",
        stats["PNL04"]["assets"],
        stats["PNL04"]["scanned"],
    )

    check(
        "PNL04 has finding evidence",
        True,
        (stats["PNL04"]["findings"] or 0) > 0,
    )

    check(
        "PNL04 complete CVSS",
        0,
        stats["PNL04"]["missing_cvss"],
    )

    check(
        "PNL04 Critical true zero",
        0,
        stats["PNL04"]["critical"],
    )

    pnl04_missing = metrics(
        "PNL04 Critical zero control query",
        """
        SELECT
            countIf(isNull(f.severity)) AS missing_severity,
            countIf(f.severity = 'CRITICAL') AS critical
        FROM fact_findings AS f
        INNER JOIN dim_asset AS a
            ON f.asset_id = a.asset_id
        WHERE a.pnl_id = 'PNL04'
        """,
        {
            "missing_severity": joined.filter(
                pl.col("pnl_id") == "PNL04"
            )["severity"].null_count(),
            "critical": joined.filter(
                (pl.col("pnl_id") == "PNL04")
                & (pl.col("severity") == "CRITICAL")
            ).height,
        },
    )

    check(
        "PNL04 no missing severity",
        0,
        pnl04_missing["missing_severity"],
    )

    check(
        "PNL05 assets exist",
        150,
        stats["PNL05"]["assets"],
    )

    check(
        "PNL05 scanned assets",
        0,
        stats["PNL05"]["scanned"],
    )

    check(
        "PNL05 missing finding evidence",
        None,
        stats["PNL05"]["findings"],
    )

    check(
        "PNL05 classified as NO_SCAN_DATA",
        "NO_SCAN_DATA",
        stats["PNL05"]["coverage_state"],
    )

    print()
    print("BUSINESS UNIT COVERAGE SUMMARY")
    print("-" * 85)

    print(
        f"{'PnL':<10}"
        f"{'Assets':>10}"
        f"{'Scanned':>10}"
        f"{'Findings':>12}"
        f"{'Critical':>12}"
        f"{'Coverage':>24}"
    )

    for unit, values in stats.items():

        print(
            f"{unit:<10}"
            f"{values['assets']:>10}"
            f"{values['scanned']:>10}"
            f"{str(values.get('findings')):>12}"
            f"{str(values.get('critical')):>12}"
            f"{values['coverage_state']:>24}"
        )

    section("12. TICKET AND EVENT GRAIN")

    metrics(
        "Final ticket state",
        """
        SELECT
            count() AS ticket_count,
            uniqExact(ticket_id) AS distinct_tickets,
            countIf(status = 'Closed') AS closed_tickets,
            countIf(status = 'Active') AS active_tickets,
            countIf(priority = '1 - Critical') AS critical_tickets,
            countIf(isNull(resolved_at)) AS missing_resolved_at
        FROM fact_tickets
        """,
        {
            "ticket_count": tickets.height,
            "distinct_tickets": tickets["ticket_id"].n_unique(),
            "closed_tickets": tickets.filter(
                pl.col("status") == "Closed"
            ).height,
            "active_tickets": tickets.filter(
                pl.col("status") == "Active"
            ).height,
            "critical_tickets": tickets.filter(
                pl.col("priority") == "1 - Critical"
            ).height,
            "missing_resolved_at": tickets[
                "resolved_at"
            ].null_count(),
        },
    )

    metrics(
        "Ticket event history",
        """
        SELECT
            count() AS event_count,
            uniqExact(event_id) AS distinct_events,
            uniqExact(ticket_id) AS distinct_tickets,
            countIf(status = 'Active') AS active_events,
            countIf(status = 'Closed') AS closed_events
        FROM fact_ticket_events
        """,
        {
            "event_count": events.height,
            "distinct_events": events["event_id"].n_unique(),
            "distinct_tickets": events["ticket_id"].n_unique(),
            "active_events": events.filter(
                pl.col("status") == "Active"
            ).height,
            "closed_events": events.filter(
                pl.col("status") == "Closed"
            ).height,
        },
    )

    distribution("fact_tickets", tickets, "priority")
    distribution("fact_ticket_events", events, "status")

    section("13. HISTORICAL TICKET BUSINESS METRICS")

    history_query_id, history_rows = query(
        """
        SELECT
            toString(snapshot_date) AS snapshot_day,
            count() AS total,
            uniqExact(ticket_id) AS unique_tickets,
            countIf(status = 'Active') AS active_count,
            countIf(status = 'Closed') AS closed_count
        FROM v_ticket_snapshot
        GROUP BY snapshot_date
        ORDER BY snapshot_date
        """,
        "Historical monthly ticket snapshots",
    )

    history = {
        row["snapshot_day"]: row
        for row in history_rows
    }

    check(
        "Exactly 12 snapshot months",
        12,
        len(history),
        "Historical coverage",
        history_query_id,
    )

    ordered_events = events.sort([
        "ticket_id",
        "updated_at",
        "update_count",
        "event_id",
    ])

    total_snapshot_rows = 0

    for i in range(12):

        month_number = 2 + i

        year = 2016 + (month_number - 1) // 12
        month = (month_number - 1) % 12 + 1

        last_day = calendar.monthrange(year, month)[1]

        snapshot = date(year, month, last_day)

        cutoff = (
            datetime(year, month, last_day)
            + timedelta(days=1)
        )

        frame = (
            ordered_events
            .filter(pl.col("updated_at") < cutoff)
            .unique(
                subset=["ticket_id"],
                keep="last",
                maintain_order=True,
            )
        )

        label = snapshot.isoformat()

        require(
            f"{label}: snapshot exists",
            label in history,
        )

        actual = history[label]

        monthly_expected = {
            "total": frame.height,
            "unique_tickets": frame["ticket_id"].n_unique(),
            "active_count": frame.filter(
                pl.col("status") == "Active"
            ).height,
            "closed_count": frame.filter(
                pl.col("status") == "Closed"
            ).height,
        }

        for name, value in monthly_expected.items():

            check(
                f"{label}: {name}",
                value,
                int(actual[name]),
                f"Snapshot {label}",
                history_query_id,
            )

        total_snapshot_rows += int(actual["total"])

    check(
        "Historical snapshot total",
        248938,
        total_snapshot_rows,
        "12 month-end snapshots",
        history_query_id,
    )

    check(
        "2016-05-31 Active ticket reference",
        456,
        int(history["2016-05-31"]["active_count"]),
        "2016-05-31 snapshot",
        history_query_id,
    )

    report["snapshot_rows"] = total_snapshot_rows

    section("14. FROZEN V2 REFERENCE METRICS")

    references = {
        "business_units": (5, pnl.height),
        "assets": (1000, assets.height),
        "scanned_assets": (
            850,
            assets.filter(
                pl.col("last_scan_date").is_not_null()
            ).height,
        ),
        "affected_assets": (
            810,
            findings["asset_id"].n_unique(),
        ),
        "findings": (15000, findings.height),
        "distinct_cves": (
            8324,
            findings["cve_id"].n_unique(),
        ),
        "kev_findings": (3000, kev_findings.height),
        "missing_cvss": (
            525,
            findings["cvss_score"].null_count(),
        ),
        "overdue_findings": (6524, overdue.height),
        "unknown_overdue": (525, unknown_overdue.height),
    }

    for name, (expected, actual) in references.items():

        check(
            f"V2 reference: {name}",
            expected,
            actual,
            "Frozen synthetic V2 audit reference",
        )


success = False

try:

    main()

    success = all(
        item["passed"] for item in checks
    )

except Exception as exc:

    report["error"] = str(exc)

    print()
    print(f"[ERROR] {type(exc).__name__}: {exc}")

finally:

    passed = sum(
        item["passed"] for item in checks
    )

    failed = len(checks) - passed

    duration = round(
        time.perf_counter() - started,
        2,
    )

    status = "PASS" if success else "FAIL"

    report["summary"] = {
        "status": status,
        "passed": passed,
        "failed": failed,
        "warnings": len(warnings),
        "total_checks": len(checks),
        "logged_queries": len(queries),
        "duration_seconds": duration,
        "finished_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
    }

    REPORT.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    REPORT.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
        encoding="utf-8",
    )

    section("FINAL BUSINESS METRICS VALIDATION")

    print(f"Passed              : {passed}")
    print(f"Failed              : {failed}")
    print(f"Warnings            : {len(warnings)}")
    print(f"Total checks        : {len(checks)}")
    print(f"Logged queries      : {len(queries)}")

    if "physical_rows" in report:

        print(
            f"Physical rows       : "
            f"{report['physical_rows']:,}"
        )

    if "snapshot_rows" in report:

        print(
            f"Snapshot rows       : "
            f"{report['snapshot_rows']:,}"
        )

    if "mentor_example" in report:

        example = report["mentor_example"]

        print(
            f"All overdue         : "
            f"{example['without_kev_filter']:,}"
        )

        print(
            f"KEV overdue         : "
            f"{example['with_kev_filter']:,}"
        )

        print(
            f"Missing filter delta: "
            f"{example['difference']:,}"
        )

    print(f"Duration            : {duration} seconds")
    print(f"Status              : {status}")
    print(f"Report              : {REPORT}")

    failures = [
        item for item in checks
        if not item["passed"]
    ]

    if failures:

        print()
        print("FAILED CHECKS")

        for item in failures:

            print(
                f"- {item['name']}: "
                f"expected={item['expected']}, "
                f"actual={item['actual']}"
            )

sys.exit(0 if success else 1)