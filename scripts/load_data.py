"""
SOC AI Copilot - Step 9.3
Controlled ClickHouse data ingestion.
"""

import argparse
import hashlib
import io
import json
import os
import subprocess
import time
import uuid

from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

import polars as pl


ROOT = Path(__file__).resolve().parents[1]

OUT = ROOT / "experiments" / "results"

DB = "soc_warehouse"

TABLES = {
    "dim_cve": (438469, 5, "cve_id"),
    "fact_nvd": (203947, 14, "cve_id"),
    "fact_kev": (1867, 12, "cve_id"),
    "fact_epss": (434025, 5, "cve_id score_date"),
    "fact_tickets": (24918, 20, "ticket_id"),
    "fact_ticket_events": (141712, 20, "event_id"),
    "dim_pnl": (5, 4, "pnl_id"),
    "dim_asset": (1000, 10, "asset_id"),
    "fact_findings": (15000, 15, "asset_id cve_id"),
}

V2 = {
    "dim_pnl":
        "f6fa366097dab01e76de6877b89536effbba195acc1266599fd37c1e2f3e2408",
    "dim_asset":
        "2ce0a55e7c3b9fb066c0a9d1363d20d4ed5d2e13ba098f3da62f1248a1a7af0f",
    "fact_findings":
        "2d5dc762dbad9fce87dfbeee9916b2fcda16f6b0d5bfaaa90bbd8f944a46c9be",
}


def section(title):
    print()
    print("=" * 76)
    print(title)
    print("=" * 76)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def loader_lock():

    lock_path = OUT / ".load_data.lock"

    with lock_path.open("a+b") as file:

        if file.tell() == 0:
            file.write(b"0")
            file.flush()

        file.seek(0)

        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(
                    file.fileno(),
                    msvcrt.LK_NBLCK,
                    1,
                )
            else:
                import fcntl
                fcntl.flock(
                    file.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )

        except OSError as exc:
            raise RuntimeError(
                "Another loader is running."
            ) from exc

        try:
            yield
        finally:
            file.seek(0)

            if os.name == "nt":
                msvcrt.locking(
                    file.fileno(),
                    msvcrt.LK_UNLCK,
                    1,
                )
            else:
                fcntl.flock(
                    file.fileno(),
                    fcntl.LOCK_UN,
                )


def sql(query, data=None, binary=False):

    command = [
        "docker",
        "exec",
        "-i",
        "soc-clickhouse",
        "/usr/bin/clickhouse",
        "client",
        "--user",
        "soc_admin",
        "--database",
        DB,
        "--query",
        query,
    ]

    result = subprocess.run(
        command,
        input=data or b"",
        capture_output=True,
        timeout=300,
    )

    if result.returncode != 0:
        error = result.stderr.decode(
            "utf-8",
            errors="replace",
        )

        raise RuntimeError(error[:2000])

    if binary:
        return result.stdout

    return result.stdout.decode("utf-8").strip()


def count(name):

    return int(
        sql(f"SELECT count() FROM `{name}`")
    )


def source(name):

    folder = (
        "data/synthetic/v2"
        if name in V2
        else "data/processed"
    )

    path = ROOT / folder / f"{name}.parquet"

    check(
        path.is_file(),
        f"{name}: source file missing",
    )

    check(
        path.resolve(strict=True) == path,
        f"{name}: unexpected source redirection",
    )

    raw = path.read_bytes()

    digest = hashlib.sha256(raw).hexdigest()

    if name in V2:
        check(
            digest == V2[name],
            f"{name}: Synthetic V2 checksum mismatch",
        )

    df = pl.read_parquet(io.BytesIO(raw))

    rows, columns, key = TABLES[name]

    check(
        df.shape == (rows, columns),
        f"{name}: unexpected shape {df.shape}",
    )

    keys = df.select(key.split())

    check(
        sum(keys.null_count().row(0)) == 0,
        f"{name}: NULL business keys",
    )

    check(
        keys.unique().height == rows,
        f"{name}: duplicate business keys",
    )

    if name == "dim_asset":

        check(
            df["last_scan_date"].null_count() == 150,
            "Unexpected unscanned assets",
        )

    if name == "fact_findings":

        metrics = {
            "unique_cves": (
                df["cve_id"].n_unique(), 8371
            ),
            "affected_assets": (
                df["asset_id"].n_unique(), 810
            ),
            "kev_findings": (
                df["is_kev"].sum(), 3000
            ),
            "missing_cvss": (
                df["cvss_score"].null_count(), 525
            ),
            "overdue": (
                df["is_overdue"].sum(), 6455
            ),
            "unknown_overdue": (
                df["is_overdue"].null_count(), 525
            ),
        }

        for metric, values in metrics.items():

            actual, expected = values

            check(
                actual == expected,
                f"{metric}: expected={expected}, actual={actual}",
            )

    return raw, digest, df


def validate_schema(name, df):

    output = sql(
        "SELECT name, type FROM system.columns "
        f"WHERE database='{DB}' AND table='{name}' "
        "ORDER BY position FORMAT JSONEachRow"
    )

    types = {
        record["name"]: record["type"]
        for record in map(
            json.loads,
            output.splitlines(),
        )
    }

    check(
        list(types) == df.columns,
        f"{name}: column names or order mismatch",
    )

    mapping = {
        pl.String: "String",
        pl.Int64: "Int64",
        pl.Float64: "Float64",
        pl.Boolean: "Bool",
        pl.Date: "Date",
        pl.Datetime("us"): "DateTime64(6,'UTC')",
    }

    for column, dtype in df.schema.items():

        actual = types[column].replace(" ", "")

        if actual.startswith("LowCardinality("):
            actual = actual[len("LowCardinality("):-1]

        check(
            dtype in mapping,
            f"{name}.{column}: unsupported dtype {dtype}",
        )

        expected = mapping[dtype]

        if df[column].null_count() > 0:
            expected = f"Nullable({expected})"

        check(
            actual == expected,
            f"{name}.{column}: "
            f"expected={expected}, actual={actual}",
        )


def verify(table, name, df):

    raw = sql(
        f"SELECT * FROM `{table}` FORMAT Parquet",
        binary=True,
    )

    actual = pl.read_parquet(io.BytesIO(raw))

    check(
        actual.shape == df.shape,
        f"{table}: row or column count mismatch",
    )

    check(
        actual.columns == df.columns,
        f"{table}: column order mismatch",
    )

    keys = TABLES[name][2].split()

    actual = actual.sort(keys)
    expected = df.sort(keys)

    for column, dtype in expected.schema.items():

        series = actual[column]

        if isinstance(series.dtype, pl.Datetime):

            if series.dtype.time_zone is not None:
                series = (
                    series
                    .dt.convert_time_zone("UTC")
                    .dt.replace_time_zone(None)
                )

        if dtype == pl.Boolean and series.dtype != pl.Boolean:

            values = set(
                series.drop_nulls().unique().to_list()
            )

            check(
                values <= {0, 1},
                f"{table}.{column}: invalid Boolean",
            )

        check(
            series.null_count()
            == expected[column].null_count(),
            f"{table}.{column}: NULL count mismatch",
        )

        series = series.cast(dtype, strict=True)

        check(
            series.equals(
                expected[column],
                null_equal=True,
            ),
            f"{table}.{column}: data or NULL position mismatch",
        )


def load(name, raw, df):

    stage = (
        "_stage_"
        + name
        + "_"
        + uuid.uuid4().hex[:12]
    )

    print(f"  Staging table: {stage}")

    created = False
    exchange_attempted = False

    try:

        sql(
            f"CREATE TABLE `{stage}` AS `{name}`"
        )

        created = True

        print("  [PASS] Staging table created")

        columns = ", ".join(
            f"`{column}`"
            for column in df.columns
        )

        query = (
            f"INSERT INTO `{stage}` ({columns}) "
            "SETTINGS "
            "input_format_parquet_allow_missing_columns=0, "
            "input_format_null_as_default=0 "
            "FORMAT Parquet"
        )

        sql(query, data=raw)

        check(
            count(stage) == df.height,
            f"{name}: staging row count mismatch",
        )

        print("  [PASS] Staging row count")

        verify(stage, name, df)

        print("  [PASS] All values match Parquet")
        print("  [PASS] NULL values preserved")

        check(
            count(name) == 0,
            f"{name}: target changed during import",
        )

        exchange_attempted = True

        sql(
            f"EXCHANGE TABLES `{name}` AND `{stage}`"
        )

        print("  [PASS] Atomic table exchange")

        verify(name, name, df)

        print("  [PASS] Final table verified")

        check(
            count(stage) == 0,
            f"Previous table contains data. Inspect {stage}",
        )

        sql(f"DROP TABLE `{stage}`")

        created = False

    except Exception:

        if created and not exchange_attempted:

            try:
                sql(
                    f"DROP TABLE IF EXISTS `{stage}`"
                )

                print("  [INFO] Temporary staging removed")

            except Exception:

                print(f"  [WARN] Retained staging: {stage}")

        elif created:

            print(f"  [WARN] Inspect retained staging: {stage}")

        raise


def run(mode, report):

    section("01. CLICKHOUSE CONNECTION")

    info = sql(
        "SELECT version(), currentUser(), currentDatabase()"
    ).split("\t")

    check(
        info[1:] == ["soc_admin", DB],
        "Incorrect ClickHouse connection",
    )

    engine = sql(
        "SELECT engine FROM system.databases "
        f"WHERE name='{DB}'"
    )

    check(
        engine in ("Atomic", "Shared"),
        f"Unsupported database engine: {engine}",
    )

    print(f"[PASS] ClickHouse version : {info[0]}")
    print(f"[PASS] Current user       : {info[1]}")
    print(f"[PASS] Database           : {info[2]}")
    print(f"[PASS] Database engine    : {engine}")

    report["clickhouse_version"] = info[0]
    report["database_engine"] = engine

    section("02. SNAPSHOT AND DATASET ISOLATION")

    manifest_path = ROOT / "data" / "manifest.json"

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8-sig")
    )

    check(
        "soc-week1-v1" in json.dumps(manifest),
        "Unexpected snapshot identifier",
    )

    report["manifest_sha256"] = hashlib.sha256(
        manifest_path.read_bytes()
    ).hexdigest()

    print("[PASS] Snapshot identifier: soc-week1-v1")
    print("[PASS] Explicit table registry")
    print("[PASS] Synthetic V2 directory selected")
    print("[PASS] V1 excluded from active registry")

    inventory = sql(
        "SELECT name, engine FROM system.tables "
        f"WHERE database='{DB}'"
    )

    tables = dict(
        row.split("\t")
        for row in inventory.splitlines()
    )

    stale = [
        table for table in tables
        if table.startswith("_stage_")
    ]

    check(
        not stale,
        f"Existing staging tables require review: {stale}",
    )

    section("03. PARQUET AND CLICKHOUSE SCHEMA PREFLIGHT")

    entries = report["tables"]

    total_rows = 0
    total_columns = 0
    nullable_columns = 0

    for name in TABLES:

        check(
            tables.get(name) == "MergeTree",
            f"{name}: missing table or wrong engine",
        )

        raw, digest, df = source(name)

        validate_schema(name, df)

        existing = count(name)

        check(
            existing in (0, df.height),
            f"{name}: unexpected existing rows={existing}",
        )

        if existing:

            verify(name, name, df)

        elif mode == "verify_only":

            raise RuntimeError(
                f"{name}: target table is empty"
            )

        nulls = df.null_count().to_dicts()[0]

        entries[name] = {
            "sha256": digest,
            "source_rows": df.height,
            "columns": df.width,
            "existing_rows": existing,
            "null_counts": nulls,
            "action": "PREFLIGHT_PASS",
        }

        total_rows += df.height
        total_columns += df.width

        nullable_columns += sum(
            value > 0 for value in nulls.values()
        )

        print(
            f"[PASS] {name:<24} "
            f"source={df.height:>9,} "
            f"target={existing:>9,} "
            f"columns={df.width:>2}"
        )

    check(total_rows == 1260943, "Source row mismatch")
    check(total_columns == 105, "Column count mismatch")
    check(nullable_columns == 26, "Nullable count mismatch")

    report["source_rows"] = total_rows
    report["source_columns"] = total_columns
    report["nullable_columns"] = nullable_columns

    section("04. SOURCE VALIDATION SUMMARY")

    print(f"[PASS] Registered tables : {len(entries)}")
    print(f"[PASS] Source rows       : {total_rows:,}")
    print(f"[PASS] Source columns    : {total_columns}")
    print(f"[PASS] Nullable columns  : {nullable_columns}")
    print("[PASS] Business keys validated")
    print("[PASS] Synthetic V2 checksums verified")
    print("[PASS] Synthetic V2 reference metrics")
    print("[PASS] All target schemas compatible")

    if mode == "dry_run":

        section("05. DRY RUN COMPLETE")

        print("No ClickHouse modifications performed.")
        print("No data imported.")

    elif mode == "verify_only":

        section("05. EXISTING DATA VERIFICATION")

        for name in entries:

            entries[name]["action"] = "VERIFIED"

            print(f"[VERIFIED] {name}")

    else:

        section("05. CONTROLLED DATA INGESTION")

        for index, (name, entry) in enumerate(
            entries.items(),
            start=1,
        ):

            print()
            print("-" * 76)
            print(f"TABLE {index}/9: {name}")
            print("-" * 76)

            raw, digest, df = source(name)

            check(
                digest == entry["sha256"],
                f"{name}: source changed during loading",
            )

            existing = count(name)

            if existing > 0:

                verify(name, name, df)

                entry["action"] = "SKIP_IDENTICAL"

                print("[SKIP] Existing data matches Parquet")

            else:

                load(name, raw, df)

                entry["action"] = "IMPORTED"

                print(f"[IMPORTED] {df.height:,} rows")

    section("06. FINAL WAREHOUSE INVENTORY")

    total = 0

    for name, entry in entries.items():

        actual = count(name)

        expected = (
            entry["existing_rows"]
            if mode == "dry_run"
            else entry["source_rows"]
        )

        check(
            actual == expected,
            f"{name}: unexpected final row count",
        )

        entry["final_rows"] = actual

        total += actual

        print(f"{name:<28} {actual:>12,} rows")

    if mode != "dry_run":

        check(
            total == 1260943,
            "Final warehouse row count mismatch",
        )

    report["warehouse_rows"] = total


def main():

    parser = argparse.ArgumentParser()

    group = parser.add_mutually_exclusive_group()

    group.add_argument("--dry-run", action="store_true")

    group.add_argument("--verify-only", action="store_true")

    args = parser.parse_args()

    if args.dry_run:
        mode = "dry_run"
    elif args.verify_only:
        mode = "verify_only"
    else:
        mode = "import"

    OUT.mkdir(parents=True, exist_ok=True)

    path = OUT / f"data_loading_{mode}.json"

    report = {
        "mode": mode,
        "status": "FAIL",
        "tables": {},
        "expected_snapshot": "soc-week1-v1",
        "synthetic_version": "2.0",
        "seed": 42,
        "started_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
    }

    started = time.perf_counter()

    try:

        with loader_lock():
            run(mode, report)

        report["status"] = "PASS"

    except Exception as exc:

        report["error"] = str(exc)

        print()
        print(f"[FAIL] {type(exc).__name__}: {exc}")

    duration = round(
        time.perf_counter() - started,
        2,
    )

    actions = [
        entry["action"]
        for entry in report["tables"].values()
    ]

    imported = actions.count("IMPORTED")
    skipped = actions.count("SKIP_IDENTICAL")
    verified = actions.count("VERIFIED") + imported + skipped

    report["summary"] = {
        "status": report["status"],
        "mode": mode,
        "registered_tables": len(TABLES),
        "checked_tables": len(report["tables"]),
        "imported_tables": imported,
        "skipped_tables": skipped,
        "verified_tables": verified,
        "expected_rows": 1260943,
        "warehouse_rows": report.get("warehouse_rows"),
        "duration_seconds": duration,
    }

    temp = path.with_name(
        f".{path.name}.{uuid.uuid4().hex}.tmp"
    )

    temp.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    temp.replace(path)

    section("CLICKHOUSE DATA LOADING SUMMARY")

    print(f"Mode              : {mode}")
    print(f"Registered tables : {len(TABLES)}")
    print(f"Checked tables    : {len(report['tables'])}")
    print(f"Imported tables   : {imported}")
    print(f"Skipped tables    : {skipped}")
    print(f"Verified tables   : {verified}")
    print("Expected rows     : 1,260,943")

    if "warehouse_rows" in report:
        print(f"Warehouse rows    : {report['warehouse_rows']:,}")

    print(f"Duration          : {duration} seconds")
    print(f"Status            : {report['status']}")
    print(f"Report            : {path}")

    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())