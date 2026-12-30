"""Read-only compiler integration checks against local ClickHouse."""

import base64
import http.client
import json
import os
import re

from pathlib import Path
from urllib.parse import urlencode

import pytest
from dotenv import dotenv_values

from semantic_layer.catalog_loader import load_catalog
from semantic_layer.compiler import SemanticSQLCompiler
from semantic_layer.models import (
    Filter,
    OrderBy,
    SemanticQuery,
    TimeRange,
)
from semantic_layer.validator import SemanticQueryValidator


pytestmark = pytest.mark.skipif(
    os.environ.get("SOC_RUN_CLICKHOUSE_TESTS") != "1",
    reason="Local ClickHouse integration tests require explicit opt-in",
)

ROOT = Path(__file__).resolve().parents[2]
CATALOG = load_catalog()
VALIDATOR = SemanticQueryValidator(CATALOG)
COMPILER = SemanticSQLCompiler(CATALOG)


def parameter_text(value):
    if type(value) is bool:
        return "true" if value else "false"

    if isinstance(value, str):
        return (
            value.replace("\\", "\\\\")
            .replace("\t", "\\t")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        )

    return str(value)


@pytest.fixture(scope="module")
def execute():
    env = dotenv_values(ROOT / ".env")

    host = env.get("CLICKHOUSE_HOST", "127.0.0.1")
    port = int(env.get("CLICKHOUSE_HTTP_PORT", "8123"))
    user = env.get("CLICKHOUSE_AGENT_USER")
    password = env.get("CLICKHOUSE_AGENT_PASSWORD")
    database = env.get("CLICKHOUSE_DATABASE")

    if host not in {"127.0.0.1", "localhost"}:
        raise RuntimeError("Only local ClickHouse is permitted")

    if (
        user != "soc_agent"
        or database != "soc_warehouse"
        or not password
    ):
        raise RuntimeError("Invalid read-only account configuration")

    credential = base64.b64encode(
        f"{user}:{password}".encode("utf-8")
    ).decode("ascii")

    def select(sql, params):
        if not re.match(r"^SELECT\b", sql.strip(), re.I):
            raise RuntimeError("Only SELECT SQL is permitted")

        if ";" in sql:
            raise RuntimeError("Multiple statements are forbidden")

        options = {"database": database}

        for name, value in params.items():
            if not re.fullmatch(r"p\d+", name):
                raise RuntimeError("Invalid parameter identifier")

            options["param_" + name] = parameter_text(value)

        connection = http.client.HTTPConnection(
            host, port, timeout=20
        )

        try:
            connection.request(
                "POST",
                "/?" + urlencode(options),
                body=(sql + "\nFORMAT JSONEachRow").encode("utf-8"),
                headers={
                    "Authorization": "Basic " + credential,
                    "Content-Type": "text/plain; charset=utf-8",
                },
            )

            response = connection.getresponse()

            body = response.read().decode(
                "utf-8", errors="replace"
            )

            if response.status != 200:
                code = re.search(r"Code:\s*(\d+)", body)

                safe = body[:450].replace(
                    password, "[REDACTED]"
                ).replace(
                    credential, "[REDACTED]"
                )

                raise RuntimeError(
                    f"ClickHouse HTTP {response.status}, "
                    f"code={code.group(1) if code else 'unknown'}: "
                    f"{safe}"
                )

            return [
                json.loads(line)
                for line in body.splitlines()
                if line.strip()
            ]

        finally:
            connection.close()

    info = select(
        "SELECT currentUser() AS username, "
        "getSetting('readonly') AS ro, "
        "currentDatabase() AS db",
        {},
    )[0]

    if (
        info["username"] != "soc_agent"
        or int(info["ro"]) != 1
        or info["db"] != "soc_warehouse"
    ):
        raise RuntimeError("Read-only account verification failed")

    def run(
        fact,
        measures,
        *,
        filters=(),
        dimensions=(),
        time_range=None,
        order_by=(),
        limit=100,
    ):
        query = SemanticQuery(
            fact=fact,
            measures=tuple(measures),
            dimensions=tuple(dimensions),
            filters=tuple(filters),
            time_range=time_range,
            order_by=tuple(order_by),
            limit=limit,
        )

        validated = VALIDATOR.validate(query)
        compiled = COMPILER.compile(validated)

        rows = select(compiled.sql, compiled.parameters)

        print(
            f"[SQL PASS] {fact} "
            f"measures={tuple(measures)} "
            f"rows={len(rows)}"
        )

        return rows

    return run


@pytest.mark.parametrize(
    "fid,mid",
    [
        (fid, mid)
        for fid in CATALOG.list_facts()
        for mid in CATALOG.list_measures(fid)
    ],
)
def test_live_all_43_measure_bindings(execute, fid, mid):
    filters = ()

    if fid == "ticket_snapshot":
        filters = (
            Filter("snapshot_date", "eq", "2016-05-31"),
        )

    rows = execute(fid, (mid,), filters=filters)

    assert len(rows) == 1
    assert mid in rows[0]


@pytest.mark.parametrize(
    "fid,mid,expected",
    [
        ("findings", "finding_count", 15000),
        ("findings", "affected_asset_count", 810),
        ("findings", "distinct_cve_count", 8324),
        ("findings", "kev_finding_count", 3000),
        ("findings", "overdue_finding_count", 6524),
        ("findings", "unknown_overdue_count", 525),
        ("findings", "missing_cvss_count", 525),
        ("findings", "unresolved_finding_count", 8966),
        ("assets", "asset_count", 1000),
        ("assets", "scanned_asset_count", 850),
        ("assets", "unscanned_asset_count", 150),
        ("business_units", "business_unit_count", 5),
        ("tickets", "ticket_count", 24918),
        ("tickets", "active_ticket_count", 0),
        ("ticket_events", "ticket_event_count", 141712),
        ("ticket_events", "distinct_ticket_count", 24918),
        ("vulnerabilities", "nvd_cve_count", 203947),
        ("vulnerabilities", "rejected_cve_count", 4439),
        ("vulnerabilities", "missing_cvss_count", 10784),
        ("known_exploited", "kev_cve_count", 1867),
        ("exploit_probability", "epss_cve_count", 434025),
        ("cve_registry", "registry_cve_count", 438469),
        ("cve_registry", "cve_all_sources_count", 643),
    ],
)
def test_reference_metrics(execute, fid, mid, expected):
    rows = execute(fid, (mid,))

    actual = int(rows[0][mid])

    print(f"[REFERENCE] {fid}.{mid}: {actual} / {expected}")

    assert actual == expected


def test_kev_overdue(execute):
    rows = execute(
        "findings",
        ("finding_count",),
        filters=(
            Filter("is_kev", "eq", True),
            Filter("is_overdue", "eq", True),
        ),
    )

    assert int(rows[0]["finding_count"]) == 1512


def test_missing_filter_delta(execute):
    first = execute(
        "findings",
        ("finding_count",),
        filters=(Filter("is_overdue", "eq", True),),
    )

    second = execute(
        "findings",
        ("finding_count",),
        filters=(
            Filter("is_overdue", "eq", True),
            Filter("is_kev", "eq", True),
        ),
    )

    assert (
        int(first[0]["finding_count"])
        - int(second[0]["finding_count"])
    ) == 5012


def test_shared_measure_conditions(execute):
    rows = execute(
        "findings",
        (
            "finding_count",
            "kev_finding_count",
            "overdue_finding_count",
        ),
    )

    assert int(rows[0]["finding_count"]) == 15000
    assert int(rows[0]["kev_finding_count"]) == 3000
    assert int(rows[0]["overdue_finding_count"]) == 6524


def test_scan_ratio(execute):
    rows = execute(
        "assets",
        ("asset_scan_coverage_rate",),
    )

    assert float(rows[0]["asset_scan_coverage_rate"]) == pytest.approx(0.85)


def test_all_null_aggregation(execute):
    rows = execute(
        "findings",
        ("finding_count", "avg_cvss_score"),
        filters=(Filter("cvss_score", "is_null", None),),
    )

    assert int(rows[0]["finding_count"]) == 525
    assert rows[0]["avg_cvss_score"] is None



def test_empty_aggregation(execute):
    rows = execute(
        "findings",
        ("finding_count", "avg_cvss_score"),
        filters=(Filter("cvss_score", "gt", 10),),
    )

    assert int(rows[0]["finding_count"]) == 0
    assert rows[0]["avg_cvss_score"] is None



def test_nvd_max_score(execute):
    rows = execute(
        "vulnerabilities",
        ("max_cvss_score",),
    )

    assert len(rows) == 1
    assert float(rows[0]["max_cvss_score"]) == pytest.approx(10.0)


def test_nvd_all_null_cvss(execute):
    rows = execute(
        "vulnerabilities",
        ("nvd_cve_count", "avg_cvss_score", "max_cvss_score"),
        filters=(Filter("cvss_score", "is_null", None),),
    )

    assert len(rows) == 1
    assert int(rows[0]["nvd_cve_count"]) == 10784
    assert rows[0]["avg_cvss_score"] is None
    assert rows[0]["max_cvss_score"] is None


def test_nvd_empty_cvss(execute):
    rows = execute(
        "vulnerabilities",
        ("nvd_cve_count", "avg_cvss_score", "max_cvss_score"),
        filters=(Filter("cvss_score", "gt", 10),),
    )

    assert len(rows) == 1
    assert int(rows[0]["nvd_cve_count"]) == 0
    assert rows[0]["avg_cvss_score"] is None
    assert rows[0]["max_cvss_score"] is None



def test_empty_list(execute):
    rows = execute(
        "findings",
        (),
        dimensions=("cve_id",),
        filters=(Filter("cvss_score", "gt", 10),),
    )

    assert rows == []


def test_historical_active_tickets(execute):
    rows = execute(
        "ticket_snapshot",
        ("active_ticket_count",),
        filters=(
            Filter("snapshot_date", "eq", "2016-05-31"),
        ),
    )

    assert int(rows[0]["active_ticket_count"]) == 456


def test_historical_range(execute):
    rows = execute(
        "ticket_snapshot",
        ("active_ticket_count",),
        time_range=TimeRange(
            dimension="snapshot_date",
            start="2016-05-01",
            end_exclusive="2016-06-01",
            grain="month",
        ),
    )

    assert int(rows[0]["active_ticket_count"]) == 456


def test_historical_monthly_groups(execute):
    rows = execute(
        "ticket_snapshot",
        ("snapshot_ticket_count",),
        dimensions=("snapshot_date",),
        time_range=TimeRange(
            dimension="snapshot_date",
            start="2016-02-01",
            end_exclusive="2017-02-01",
            grain="month",
        ),
    )

    assert len(rows) == 12

    assert sum(
        int(row["snapshot_ticket_count"]) for row in rows
    ) == 248938


def test_historical_events(execute):
    rows = execute(
        "ticket_events",
        ("ticket_event_count",),
        time_range=TimeRange(
            dimension="updated_at",
            start="2016-02-01",
            end_exclusive="2017-03-01",
        ),
    )

    assert int(rows[0]["ticket_event_count"]) == 141712


def test_compound_status(execute):
    rows = execute(
        "findings",
        ("finding_count",),
        filters=(Filter("status", "eq", "chưa vá"),),
    )

    assert int(rows[0]["finding_count"]) == 8966


def test_multi_hop_join(execute):
    rows = execute(
        "findings",
        ("finding_count",),
        dimensions=("pnl_name",),
    )

    assert len(rows) == 4

    assert sum(
        int(row["finding_count"]) for row in rows
    ) == 15000


def test_join_prefix_reuse(execute):
    rows = execute(
        "findings",
        ("finding_count",),
        dimensions=("pnl_id", "pnl_name"),
    )

    assert len(rows) == 4

    assert sum(
        int(row["finding_count"]) for row in rows
    ) == 15000


def test_pnl04_critical(execute):
    rows = execute(
        "findings",
        ("finding_count",),
        filters=(
            Filter("pnl_id", "eq", "PNL04"),
            Filter("severity", "eq", "CRITICAL"),
        ),
    )

    assert int(rows[0]["finding_count"]) == 0


def test_pnl05_coverage(execute):
    rows = execute(
        "assets",
        ("asset_count", "scanned_asset_count"),
        filters=(Filter("pnl_id", "eq", "PNL05"),),
    )

    assert int(rows[0]["asset_count"]) == 150
    assert int(rows[0]["scanned_asset_count"]) == 0


def test_top_five(execute):
    rows = execute(
        "findings",
        ("affected_asset_count",),
        dimensions=("cve_id",),
        order_by=(OrderBy("affected_asset_count", "desc"),),
        limit=5,
    )

    counts = [
        int(row["affected_asset_count"])
        for row in rows
    ]

    assert len(rows) == 5
    assert counts == sorted(counts, reverse=True)
    assert counts[0] == 129
