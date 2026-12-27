"""
SOC AI Copilot
Step 9.4 - Historical ticket snapshot verification.
"""

import calendar
import io
import json
import subprocess
import sys
import time

from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import polars as pl
from dotenv import dotenv_values


ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

from scripts.setup_permissions import ClickHouseClient


SOURCE = (
    ROOT / "data" / "processed"
    / "fact_ticket_events.parquet"
)

REPORT = (
    ROOT / "experiments" / "results"
    / "ticket_snapshot_validation.json"
)

DATABASE = "soc_warehouse"

VIEW = "v_ticket_snapshot"

EXPECTED_VIEW_ROWS = 248938


REFERENCE = {
    "2016-02-29": (207, 85, 40, 42, 2, 38, 0),
    "2016-03-31": (9202, 314, 587, 1865, 5856, 580, 0),
    "2016-04-30": (17136, 292, 477, 1759, 14182, 426, 0),
    "2016-05-31": (24643, 351, 456, 857, 22606, 373, 0),
    "2016-06-30": (24649, 100, 101, 78, 24203, 167, 0),
    "2016-07-31": (24663, 73, 60, 13, 24406, 111, 0),
    "2016-08-31": (24678, 37, 37, 19, 24475, 110, 0),
    "2016-09-30": (24690, 28, 15, 9, 24535, 103, 0),
    "2016-10-31": (24706, 10, 11, 19, 24604, 62, 0),
    "2016-11-30": (24732, 7, 7, 18, 24667, 33, 0),
    "2016-12-31": (24769, 7, 9, 10, 24729, 14, 0),
    "2017-01-31": (24863, 14, 14, 14, 24808, 13, 0),
}


FIELDS = [
    "snapshot_date",
    "ticket_id",
    "event_id",
    "status",
    "active",
    "priority",
    "impact",
    "urgency",
    "category",
    "subcategory",
    "assignment_group",
    "assigned_to",
    "reopen_count",
    "reassignment_count",
    "update_count",
    "opened_at",
    "updated_at",
]


checks = []
warnings = []

report = {
    "checks": checks,
    "warnings": warnings,
    "monthly_statistics": {},
}

started = time.perf_counter()


def section(title):
    print()
    print("=" * 90)
    print(title)
    print("=" * 90)


def check(name, condition):

    passed = bool(condition)

    checks.append({
        "name": name,
        "passed": passed,
    })

    print(f"[{'PASS' if passed else 'FAIL'}] {name}")

    return passed


def require(name, condition):

    if not check(name, condition):
        raise RuntimeError(name)


def warn(message):
    warnings.append(message)
    print(f"[WARN] {message}")


def sql(query, binary=False):

    command = [
        "docker",
        "exec",
        "soc-clickhouse",
        "/usr/bin/clickhouse",
        "client",
        "--user",
        "soc_admin",
        "--database",
        DATABASE,
        "--query",
        query,
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        timeout=180,
    )

    if result.returncode != 0:

        raise RuntimeError(
            result.stderr.decode(
                "utf-8",
                errors="replace",
            )[:2000]
        )

    if binary:
        return result.stdout

    return result.stdout.decode("utf-8").strip()


def normalize_datetime(series):

    if isinstance(series.dtype, pl.Datetime):

        if series.dtype.time_zone is not None:
            series = (
                series
                .dt.convert_time_zone("UTC")
                .dt.replace_time_zone(None)
            )

    return series


def build_reference(events):

    ordered = events.sort([
        "ticket_id",
        "updated_at",
        "update_count",
        "event_id",
    ])

    snapshots = []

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
            ordered
            .filter(pl.col("updated_at") < cutoff)
            .unique(
                subset=["ticket_id"],
                keep="last",
                maintain_order=True,
            )
            .with_columns(
                pl.lit(snapshot).alias("snapshot_date")
            )
            .select(FIELDS)
        )

        snapshots.append(frame)

    return pl.concat(snapshots).sort(
        ["snapshot_date", "ticket_id"]
    )


def main():

    section("01. SOURCE DATA VALIDATION")

    require("Source Parquet exists", SOURCE.is_file())

    events = pl.read_parquet(SOURCE)

    require("Source events = 141712", events.height == 141712)

    require(
        "Unique source tickets = 24918",
        events["ticket_id"].n_unique() == 24918,
    )

    require(
        "Unique event IDs",
        events["event_id"].n_unique() == events.height,
    )

    require(
        "No NULL update timestamps",
        events["updated_at"].null_count() == 0,
    )

    timestamp_ties = (
        events
        .group_by(["ticket_id", "updated_at"])
        .len()
        .filter(pl.col("len") > 1)
        .height
    )

    full_ties = (
        events
        .group_by([
            "ticket_id",
            "updated_at",
            "update_count",
        ])
        .len()
        .filter(pl.col("len") > 1)
        .height
    )

    print(
        f"Timestamp tie groups       : {timestamp_ties:,}"
    )

    print(
        f"Full ordering tie groups   : {full_ties:,}"
    )

    report["timestamp_tie_groups"] = timestamp_ties
    report["full_ordering_tie_groups"] = full_ties

    if full_ties:
        warn(
            "Some events require event_id tie-breaking. "
            "Review original event ordering semantics."
        )

    section("02. CLICKHOUSE VIEW CHECK")

    engine = sql(
        "SELECT engine FROM system.tables "
        f"WHERE database='{DATABASE}' AND name='{VIEW}'"
    )

    require("View exists", engine == "View")

    column_count = int(sql(
        "SELECT count() FROM system.columns "
        f"WHERE database='{DATABASE}' AND table='{VIEW}'"
    ))

    require("Expected 17 view columns", column_count == 17)

    print("Reading ClickHouse view...")

    raw = sql(
        f"SELECT * FROM {VIEW} FORMAT Parquet",
        binary=True,
    )

    actual = pl.read_parquet(
        io.BytesIO(raw)
    )

    require(
        "View columns and order",
        actual.columns == FIELDS,
    )

    actual = actual.sort(
        ["snapshot_date", "ticket_id"]
    )

    check(
        "Expected 248938 snapshot rows",
        actual.height == EXPECTED_VIEW_ROWS,
    )

    check(
        "Exactly 12 snapshot dates",
        actual["snapshot_date"].n_unique() == 12,
    )

    check(
        "First snapshot 2016-02-29",
        actual["snapshot_date"].min() == date(2016, 2, 29),
    )

    check(
        "Last snapshot 2017-01-31",
        actual["snapshot_date"].max() == date(2017, 1, 31),
    )

    print(f"View rows       : {actual.height:,}")
    print(f"View columns    : {actual.width}")
    print(
        f"Unique tickets  : "
        f"{actual['ticket_id'].n_unique():,}"
    )

    section("03. GRAIN AND DUPLICATE VALIDATION")

    distinct_pairs = actual.select([
        "snapshot_date",
        "ticket_id",
    ]).unique().height

    duplicates = actual.height - distinct_pairs

    check(
        "Unique snapshot_date and ticket_id pairs",
        duplicates == 0,
    )

    check(
        "No NULL ticket identifiers",
        actual["ticket_id"].null_count() == 0,
    )

    check(
        "No NULL snapshot dates",
        actual["snapshot_date"].null_count() == 0,
    )

    check(
        "No NULL event IDs",
        actual["event_id"].null_count() == 0,
    )

    report["duplicate_pairs"] = duplicates

    section("04. TEMPORAL LEAKAGE VALIDATION")

    future_events = actual.filter(
        pl.col("updated_at").dt.date()
        > pl.col("snapshot_date")
    ).height

    future_opened = actual.filter(
        pl.col("opened_at").dt.date()
        > pl.col("snapshot_date")
    ).height

    check(
        "No future update events",
        future_events == 0,
    )

    check(
        "No future opened tickets",
        future_opened == 0,
    )

    for column in [
        "closed_at",
        "closed_code",
        "resolved_at",
        "made_sla",
    ]:
        check(
            f"Excluded future-sensitive field: {column}",
            column not in actual.columns,
        )

    report["future_events"] = future_events
    report["future_opened"] = future_opened

    section("05. INDEPENDENT PARQUET RECONSTRUCTION")

    expected = build_reference(events)

    print(f"Parquet reconstruction : {expected.height:,}")
    print(f"ClickHouse view        : {actual.height:,}")

    require(
        "Parquet and ClickHouse row counts match",
        expected.height == actual.height,
    )

    section("06. COLUMN-BY-COLUMN COMPARISON")

    for column in FIELDS:

        left = expected[column]

        right = normalize_datetime(actual[column])

        if left.dtype == pl.Boolean and right.dtype != pl.Boolean:

            require(
                f"{column}: valid Boolean values",
                set(right.drop_nulls().unique().to_list())
                <= {0, 1},
            )

        right = right.cast(left.dtype, strict=True)

        check(
            f"{column}: NULL counts match",
            left.null_count() == right.null_count(),
        )

        check(
            f"{column}: complete value comparison",
            left.equals(right, null_equal=True),
        )

    section("07. HISTORICAL STATUS DISTRIBUTION")

    print(
        f"{'Date':<14}"
        f"{'Total':>10}"
        f"{'New':>9}"
        f"{'Active':>9}"
        f"{'Resolved':>11}"
        f"{'Closed':>11}"
        f"{'Awaiting':>11}"
        f"{'Other':>9}"
    )

    print("-" * 84)

    previous_total = 0

    monthly_matches = []

    for date_text, expected_values in REFERENCE.items():

        snapshot = date.fromisoformat(date_text)

        frame = actual.filter(
            pl.col("snapshot_date") == snapshot
        )

        status = frame["status"]

        total = frame.height
        new = (status == "New").sum()
        active = (status == "Active").sum()
        resolved = (status == "Resolved").sum()
        closed = (status == "Closed").sum()

        awaiting = status.str.starts_with(
            "Awaiting"
        ).sum()

        other = (
            total - new - active - resolved
            - closed - awaiting
        )

        values = (
            total, new, active, resolved,
            closed, awaiting, other,
        )

        print(
            f"{date_text:<14}"
            f"{total:>10,}"
            f"{new:>9,}"
            f"{active:>9,}"
            f"{resolved:>11,}"
            f"{closed:>11,}"
            f"{awaiting:>11,}"
            f"{other:>9,}"
        )

        monthly_matches.append(
            (date_text, values == expected_values)
        )

        report["monthly_statistics"][date_text] = {
            "total": total,
            "new": new,
            "active": active,
            "resolved": resolved,
            "closed": closed,
            "awaiting": awaiting,
            "other": other,
            "expected": list(expected_values),
            "matches_reference": values == expected_values,
        }

        if total < previous_total:
            warn(
                f"{date_text}: cumulative ticket count decreased"
            )

        previous_total = total

    section("08. PREVIOUS REFERENCE COMPARISON")

    for date_text, matches in monthly_matches:

        check(
            f"{date_text}: monthly totals and statuses",
            matches,
        )

    section("09. ORIGINAL TABLE INTEGRITY")

    original_tables = {
        "dim_cve": 438469,
        "fact_nvd": 203947,
        "fact_kev": 1867,
        "fact_epss": 434025,
        "fact_tickets": 24918,
        "fact_ticket_events": 141712,
        "dim_pnl": 5,
        "dim_asset": 1000,
        "fact_findings": 15000,
    }

    total_original = 0

    for table, expected_count in original_tables.items():

        actual_count = int(sql(
            f"SELECT count() FROM {table}"
        ))

        total_original += actual_count

        check(
            f"{table}: original row count preserved",
            actual_count == expected_count,
        )

    check(
        "Original warehouse rows = 1260943",
        total_original == 1260943,
    )

    section("10. READ-ONLY AGENT ACCESS")

    env = dotenv_values(
        ROOT / ".env",
        interpolate=False,
    )

    agent = ClickHouseClient(
        env["CLICKHOUSE_HOST"],
        int(env["CLICKHOUSE_HTTP_PORT"]),
        env["CLICKHOUSE_DATABASE"],
        env["CLICKHOUSE_AGENT_USER"],
        env["CLICKHOUSE_AGENT_PASSWORD"],
    )

    require(
        "Agent authentication",
        agent.scalar("SELECT currentUser()") == "soc_agent",
    )

    require(
        "Agent remains read-only",
        agent.scalar("SELECT getSetting('readonly')") == "1",
    )

    agent_rows = agent.rows("""
        SELECT
            toString(snapshot_date) AS snapshot_day,
            count() AS total,
            countIf(status = 'Active') AS active_count
        FROM v_ticket_snapshot
        GROUP BY snapshot_date
        ORDER BY snapshot_date
    """)

    check(
        "Agent can query all 12 snapshot months",
        len(agent_rows) == 12,
    )

    for item in agent_rows:

        snapshot_day = item["snapshot_day"]

        if snapshot_day not in REFERENCE:

            check(
                f"Unexpected snapshot {snapshot_day}",
                False,
            )

            continue

        expected_total = REFERENCE[snapshot_day][0]
        expected_active = REFERENCE[snapshot_day][2]

        check(
            f"Agent {snapshot_day}: correct result",
            int(item["total"]) == expected_total
            and int(item["active_count"]) == expected_active,
        )

    section("11. BUSINESS QUERY DEMO")

    example = agent.scalar("""
        SELECT count()
        FROM v_ticket_snapshot
        WHERE snapshot_date = toDate('2016-05-31')
          AND status = 'Active'
    """)

    print("Question: Active tickets on 2016-05-31?")
    print(f"Expected: 456")
    print(f"Actual  : {example}")

    check(
        "Business query returns 456 Active tickets",
        int(example) == 456,
    )

    report["view_rows"] = actual.height
    report["original_rows"] = total_original
    report["snapshot_months"] = actual["snapshot_date"].n_unique()
    report["unique_tickets"] = actual["ticket_id"].n_unique()
    report["agent_demo_result"] = int(example)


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

    if not success:
        status = "FAIL"
    elif warnings:
        status = "PASS WITH WARNINGS"
    else:
        status = "PASS"

    report["summary"] = {
        "status": status,
        "passed": passed,
        "failed": failed,
        "warnings": len(warnings),
        "total_checks": len(checks),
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
        ),
        encoding="utf-8",
    )

    section("FINAL TICKET SNAPSHOT VALIDATION")

    print(f"Passed             : {passed}")
    print(f"Failed             : {failed}")
    print(f"Warnings           : {len(warnings)}")
    print(f"Total checks       : {len(checks)}")

    if "view_rows" in report:

        print(
            f"Snapshot months    : "
            f"{report['snapshot_months']}"
        )

        print(
            f"Snapshot rows      : "
            f"{report['view_rows']:,}"
        )

        print(
            f"Unique tickets     : "
            f"{report['unique_tickets']:,}"
        )

        print(
            f"Original rows      : "
            f"{report['original_rows']:,}"
        )

        print(
            f"Duplicate pairs    : "
            f"{report['duplicate_pairs']}"
        )

        print(
            f"Future events      : "
            f"{report['future_events']}"
        )

        print(
            f"Agent demo result  : "
            f"{report['agent_demo_result']}"
        )

    print(f"Duration           : {duration} seconds")
    print(f"Status             : {status}")
    print(f"Report             : {REPORT}")

sys.exit(0 if success else 1)