"""Read-only Parquet and warehouse DDL schema inspection."""

import hashlib
import json
import re
import sys
import time

from datetime import datetime, timezone
from pathlib import Path

import polars as pl


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "experiments/results"
DDL = ROOT / "warehouse/schema.sql"

TABLES = {
    "dim_cve": (438469, 5),
    "fact_nvd": (203947, 14),
    "fact_kev": (1867, 12),
    "fact_epss": (434025, 5),
    "fact_tickets": (24918, 20),
    "fact_ticket_events": (141712, 20),
    "dim_pnl": (5, 4),
    "dim_asset": (1000, 10),
    "fact_findings": (15000, 15),
}

V2_HASHES = {
    "dim_pnl":
        "f6fa366097dab01e76de6877b89536effbba195acc1266599fd37c1e2f3e2408",
    "dim_asset":
        "2ce0a55e7c3b9fb066c0a9d1363d20d4ed5d2e13ba098f3da62f1248a1a7af0f",
    "fact_findings":
        "2d5dc762dbad9fce87dfbeee9916b2fcda16f6b0d5bfaaa90bbd8f944a46c9be",
}

DDL_HASH = (
    "5c0896edc79b434a321acccafe692d3f477f2d946edcf452cf95d552af082605"
)


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            result.update(block)
    return result.hexdigest()


def source_path(table):
    directory = (
        "data/synthetic/v2"
        if table in V2_HASHES
        else "data/processed"
    )
    return ROOT / directory / f"{table}.parquet"


def parse_ddl(sql):
    pattern = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
        r"`?soc_warehouse`?\s*\.\s*`?(\w+)`?"
        r"\s*\((.*?)\)\s*ENGINE\s*=\s*MergeTree",
        re.I | re.S,
    )

    tables = {}

    for match in pattern.finditer(sql):
        name, body = match.groups()

        if name in tables:
            raise ValueError("Duplicate DDL table")

        columns = []
        for line in body.splitlines():
            line = line.strip().rstrip(",").strip()

            if not line or line.startswith("--"):
                continue

            column = re.match(r"`?(\w+)`?\s+(.+)$", line)

            if not column:
                raise ValueError(f"Unsupported DDL in {name}")

            field, dtype = column.groups()
            dtype = re.sub(r"\s+", "", dtype)
            columns.append((field, dtype))

        tables[name] = columns

    return tables


def normalize_type(dtype):
    nullable = False
    low_cardinality = False

    while True:
        if dtype.startswith("LowCardinality(") and dtype.endswith(")"):
            low_cardinality = True
            dtype = dtype[len("LowCardinality("):-1]
        elif dtype.startswith("Nullable(") and dtype.endswith(")"):
            nullable = True
            dtype = dtype[len("Nullable("):-1]
        else:
            break

    return dtype, nullable, low_cardinality


def expected_type(dtype):
    mapping = {
        pl.String: "String",
        pl.Boolean: "Bool",
        pl.Int64: "Int64",
        pl.Float64: "Float64",
        pl.Date: "Date",
    }

    if isinstance(dtype, pl.Datetime):
        if dtype.time_unit != "us":
            return None
        if dtype.time_zone not in (None, "UTC"):
            return None
        return "DateTime64(6,'UTC')"

    return mapping.get(dtype)


def main():
    start = time.monotonic()

    checks = []
    tables = {}
    totals = {
        "rows": 0,
        "columns": 0,
        "nullable": 0,
        "low_cardinality": 0,
    }

    def check(condition, name, detail=""):
        item = {
            "name": name,
            "passed": bool(condition),
            "detail": str(detail),
        }
        checks.append(item)

        if not condition:
            print(f"[FAIL] {name} {detail}")

    print("=" * 82)
    print("STEP 10.1.2A - PARQUET AND DDL SCHEMA INSPECTION")
    print("=" * 82)

    ddl_tables = {}

    try:
        check(DDL.is_file(), "warehouse/schema.sql exists")

        if DDL.is_file():
            check(
                digest(DDL) == DDL_HASH,
                "schema.sql matches approved checkpoint",
            )

            ddl_tables = parse_ddl(
                DDL.read_text(encoding="utf-8-sig")
            )

        check(
            set(ddl_tables) == set(TABLES),
            "Exactly nine expected MergeTree tables in schema.sql",
        )

    except Exception as exc:
        check(False, "Read and parse schema.sql", type(exc).__name__)

    print(
        f"{'Table':<26} {'Rows':>12} {'Columns':>9} "
        f"{'Nullable':>10} {'LowCard':>9} {'Status':>8}"
    )
    print("-" * 82)

    for table, (expected_rows, expected_columns) in TABLES.items():
        before = len(checks)
        path = source_path(table)

        try:
            check(path.is_file(), f"{table}: file exists")

            if not path.is_file():
                continue

            check(
                path.resolve() == path,
                f"{table}: no redirected input",
            )

            if path.resolve() != path:
                continue

            check(
                path.stat().st_size > 0,
                f"{table}: non-empty Parquet",
            )

            checksum = digest(path)

            if table in V2_HASHES:
                check(
                    checksum == V2_HASHES[table],
                    f"{table}: approved Synthetic V2 checksum",
                )

            frame = pl.scan_parquet(str(path))
            schema = frame.collect_schema()
            names = list(schema.names())

            statistics = frame.select(
                pl.len().alias("__row_count"),
                *[
                    pl.col(name).null_count().alias(name)
                    for name in names
                ],
            ).collect().row(0, named=True)

            rows = statistics.pop("__row_count")

            check(
                rows == expected_rows,
                f"{table}: expected row count",
                f"actual={rows}, expected={expected_rows}",
            )

            check(
                len(names) == expected_columns,
                f"{table}: expected column count",
            )

            check(
                len(names) == len(set(names)),
                f"{table}: unique column names",
            )

            ddl_columns = ddl_tables.get(table, [])
            ddl_names = [column[0] for column in ddl_columns]

            check(
                names == ddl_names,
                f"{table}: column names and order match DDL",
            )

            check(
                len(ddl_names) == len(set(ddl_names)),
                f"{table}: unique DDL column names",
            )

            ddl_map = dict(ddl_columns)
            nullable_count = 0
            low_count = 0
            column_details = []

            for name, dtype in schema.items():
                sql_type = ddl_map.get(name, "")
                base, nullable, low = normalize_type(sql_type)

                source_type = expected_type(dtype)

                if source_type == "Bool" and base == "UInt8":
                    base = "Bool"

                null_count = int(statistics[name])

                check(
                    source_type is not None and source_type == base,
                    f"{table}.{name}: compatible type",
                    f"Parquet={dtype}, DDL={sql_type}",
                )

                check(
                    nullable == (null_count > 0),
                    f"{table}.{name}: nullable mapping",
                    f"nulls={null_count}, nullable={nullable}",
                )

                check(
                    0 <= null_count <= rows,
                    f"{table}.{name}: valid NULL count",
                )

                nullable_count += int(nullable)
                low_count += int(low)

                column_details.append({
                    "name": name,
                    "parquet_type": str(dtype),
                    "clickhouse_type": sql_type,
                    "null_count": null_count,
                    "nullable": nullable,
                    "low_cardinality": low,
                })

            totals["rows"] += rows
            totals["columns"] += len(names)
            totals["nullable"] += nullable_count
            totals["low_cardinality"] += low_count

            tables[table] = {
                "path": path.relative_to(ROOT).as_posix(),
                "sha256": checksum,
                "rows": rows,
                "columns": len(names),
                "nullable_columns": nullable_count,
                "low_cardinality_columns": low_count,
                "schema": column_details,
            }

            passed = all(
                item["passed"] for item in checks[before:]
            )

            print(
                f"{table:<26} {rows:>12,} {len(names):>9} "
                f"{nullable_count:>10} {low_count:>9} "
                f"{'PASS' if passed else 'FAIL':>8}"
            )

        except Exception as exc:
            check(
                False,
                f"{table}: inspection error",
                type(exc).__name__,
            )

    check(len(tables) == 9, "All nine tables inspected")
    check(totals["rows"] == 1260943, "Total rows = 1,260,943")
    check(totals["columns"] == 105, "Total columns = 105")
    check(totals["nullable"] == 26, "Nullable columns = 26")
    check(
        totals["low_cardinality"] == 34,
        "LowCardinality columns = 34",
    )

    passed = sum(item["passed"] for item in checks)
    failed = len(checks) - passed
    status = "PASS" if failed == 0 else "FAIL"

    report = {
        "report_type": "schema_inspection",
        "report_version": "1.0",
        "reference_snapshot": "soc-week1-v1",
        "reference_synthetic_version": "2.0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "script_sha256": digest(Path(__file__)),
        "ddl_sha256": digest(DDL) if DDL.is_file() else None,
        "summary": {
            "status": status,
            "passed": passed,
            "failed": failed,
            "total": len(checks),
            "warnings": 0,
            "duration_seconds": round(time.monotonic() - start, 3),
        },
        "totals": totals,
        "tables": tables,
        "checks": checks,
    }

    RESULTS.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    output = RESULTS / f"schema_inspection_{stamp}.json"

    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=False)

    print("\n" + "=" * 82)
    print("FINAL SCHEMA INSPECTION SUMMARY")
    print("=" * 82)
    print(f"Tables inspected  : {len(tables)}/9")
    print(f"Physical rows     : {totals['rows']:,}")
    print(f"Physical columns  : {totals['columns']}")
    print(f"Nullable columns  : {totals['nullable']}")
    print(f"LowCardinality    : {totals['low_cardinality']}")
    print(f"Passed            : {passed}")
    print(f"Failed            : {failed}")
    print(f"Total checks      : {len(checks)}")
    print(f"Duration          : {report['summary']['duration_seconds']}s")
    print(f"Status            : {status}")
    print(f"Report            : {output.relative_to(ROOT)}")
    print("SQL executed      : NO")
    print("=" * 82)

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())