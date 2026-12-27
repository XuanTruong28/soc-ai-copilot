"""Unit tests for SQL generation without database execution."""

from dataclasses import replace
import re

import pytest

from semantic_layer.catalog_loader import load_catalog
from semantic_layer.compiler import (
    CompilationError,
    SemanticSQLCompiler,
    compile_query,
)
from semantic_layer.models import (
    CompiledQuery,
    Filter,
    OrderBy,
    SemanticQuery,
    TimeRange,
)
from semantic_layer.validator import (
    SemanticQueryValidator,
    SemanticValidationError,
)


CATALOG = load_catalog()
VALIDATOR = SemanticQueryValidator(CATALOG)
COMPILER = SemanticSQLCompiler(CATALOG)


def build(
    fact="findings",
    measures=("finding_count",),
    dimensions=(),
    filters=(),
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

    return COMPILER.compile(VALIDATOR.validate(query))


def test_compiled_contract():
    result = build()

    assert isinstance(result, CompiledQuery)
    assert result.catalog_version == CATALOG.catalog_version
    assert result.sql.startswith("SELECT")
    assert "FORMAT " not in result.sql
    assert ";" not in result.sql


def test_raw_query_rejected():
    with pytest.raises(CompilationError):
        COMPILER.compile(
            SemanticQuery(
                fact="findings",
                measures=("finding_count",),
            )
        )


def test_raw_sql_rejected():
    with pytest.raises(CompilationError):
        COMPILER.compile("SELECT 1")


def test_fingerprint_mismatch():
    validated = VALIDATOR.validate(
        SemanticQuery(
            fact="findings",
            measures=("finding_count",),
        )
    )

    changed = replace(
        validated,
        catalog_fingerprint="0" * 64,
    )

    with pytest.raises(CompilationError):
        COMPILER.compile(changed)


def test_wrong_join_metadata():
    validated = VALIDATOR.validate(
        SemanticQuery(
            fact="findings",
            measures=("finding_count",),
        )
    )

    changed = replace(
        validated,
        join_paths=(("findings_to_assets",),),
    )

    with pytest.raises(CompilationError):
        COMPILER.compile(changed)


@pytest.mark.parametrize(
    "fid,mid",
    [
        (fid, mid)
        for fid in CATALOG.list_facts()
        for mid in CATALOG.list_measures(fid)
    ],
)
def test_every_measure_compiles(fid, mid):
    filters = ()

    if fid == "ticket_snapshot":
        filters = (
            Filter("snapshot_date", "eq", "2016-05-31"),
        )

    result = build(
        fact=fid,
        measures=(mid,),
        filters=filters,
    )

    assert f"AS `{mid}`" in result.sql
    assert CATALOG.get_source(fid) in result.sql

    placeholders = set(
        re.findall(r"\{(p\d+):", result.sql)
    )

    assert placeholders == set(result.parameters)


@pytest.mark.parametrize(
    "mid,fragment",
    [
        ("finding_count", "count()"),
        ("affected_asset_count", "uniqExact(t0.`asset_id`)"),
        ("distinct_cve_count", "uniqExact(t0.`cve_id`)"),
        ("avg_cvss_score", "avgOrNull("),
        ("max_cvss_score", "maxOrNull("),
        ("kev_finding_count", "countIf("),
        ("overdue_finding_count", "countIf("),
        ("unknown_overdue_count", "isNull("),
        ("missing_cvss_count", "isNull("),
        ("unresolved_finding_count", " IN ("),
    ],
)
def test_finding_aggregations(mid, fragment):
    fact = "vulnerabilities" if mid == "max_cvss_score" else "findings"
    assert fragment in build(fact=fact, measures=(mid,)).sql


def test_max_cvss_unavailable_on_findings():
    with pytest.raises(SemanticValidationError):
        build(
            fact="findings",
            measures=("max_cvss_score",),
        )



def test_counting_grain():
    result = build(
        measures=(
            "finding_count",
            "affected_asset_count",
            "distinct_cve_count",
        )
    )

    assert "count()" in result.sql
    assert result.sql.count("uniqExact(") == 2


def test_no_implicit_kev_filter():
    result = build(
        filters=(Filter("is_overdue", "eq", True),)
    )

    assert "is_overdue" in result.sql
    assert "is_kev" not in result.sql


def test_complete_kev_filter():
    result = build(
        filters=(
            Filter("is_overdue", "eq", True),
            Filter("is_kev", "eq", True),
        )
    )

    assert "is_overdue" in result.sql
    assert "is_kev" in result.sql
    assert result.sql.count(":Bool}") == 2


def test_measure_filter_is_local():
    result = build(
        measures=("finding_count", "kev_finding_count")
    )

    assert "countIf(" in result.sql
    assert "WHERE" not in result.sql


def test_parameterized_string():
    result = build(
        filters=(Filter("severity", "eq", "CRITICAL"),)
    )

    assert "CRITICAL" not in result.sql
    assert "CRITICAL" in result.parameters.values()


def test_compound_status():
    result = build(
        filters=(Filter("status", "eq", "chưa vá"),)
    )

    assert " IN (" in result.sql
    assert "OPEN" in result.parameters.values()
    assert "IN_PROGRESS" in result.parameters.values()
    assert "OPEN" not in result.sql


def test_null_filter():
    result = build(
        filters=(Filter("cvss_score", "is_null", None),)
    )

    assert "isNull(" in result.sql
    assert None not in result.parameters.values()


def test_float_parameter():
    result = build(
        filters=(Filter("cvss_score", "gte", 9.8),)
    )

    assert ":Float64}" in result.sql
    assert "9.8" not in result.sql


def test_distinct_list():
    result = build(
        measures=(),
        dimensions=("cve_id",),
    )

    assert result.sql.startswith("SELECT DISTINCT")
    assert "GROUP BY" not in result.sql


def test_grouping():
    result = build(dimensions=("severity",))

    assert "GROUP BY" in result.sql


def test_order_and_limit():
    result = build(
        dimensions=("severity",),
        order_by=(OrderBy("finding_count", "desc"),),
        limit=5,
    )

    assert "ORDER BY `finding_count` DESC" in result.sql
    assert ":UInt64}" in result.sql
    assert 5 in result.parameters.values()


@pytest.mark.parametrize(
    "did,joins",
    [
        ("severity", 0),
        ("hostname", 1),
        ("pnl_id", 1),
        ("pnl_name", 2),
    ],
)
def test_join_depth(did, joins):
    result = build(dimensions=(did,))

    assert result.sql.count("ALL LEFT JOIN") == joins


def test_join_prefix_reuse():
    result = build(
        dimensions=("hostname", "pnl_id", "pnl_name")
    )

    assert result.sql.count("ALL LEFT JOIN") == 2


def test_join_null_marker():
    result = build(dimensions=("pnl_name",))

    assert "_matched" in result.sql
    assert "NULL" in result.sql


def test_join_in_filter():
    result = build(
        filters=(Filter("pnl_id", "eq", "PNL01"),)
    )

    assert result.sql.count("ALL LEFT JOIN") == 1
    assert "PNL01" not in result.sql


def test_half_open_time_range():
    result = build(
        fact="ticket_snapshot",
        measures=("active_ticket_count",),
        time_range=TimeRange(
            dimension="snapshot_date",
            start="2016-05-01",
            end_exclusive="2016-06-01",
            grain="month",
        ),
    )

    assert ">=" in result.sql
    assert " < " in result.sql
    assert "2016-05-01" in result.parameters.values()
    assert "2016-06-01" in result.parameters.values()


def test_final_ticket_source():
    result = build(
        fact="tickets",
        measures=("active_ticket_count",),
    )

    assert "`fact_tickets`" in result.sql
    assert "v_ticket_snapshot" not in result.sql


def test_duration():
    result = build(
        fact="tickets",
        measures=("avg_ticket_resolution_hours",),
    )

    assert "dateDiff(" in result.sql
    assert "avgOrNullIf(" in result.sql
    assert "3600000000.0" in result.sql


def test_ratio():
    result = build(
        fact="assets",
        measures=("asset_scan_coverage_rate",),
    )

    assert "nullIf(" in result.sql
    assert "toFloat64(" in result.sql


def test_compiler_determinism():
    a = build(dimensions=("pnl_name",))
    b = build(dimensions=("pnl_name",))

    assert a.sql == b.sql
    assert a.parameters == b.parameters


def test_parameter_reset():
    build(filters=(Filter("severity", "eq", "HIGH"),))

    result = build()

    assert set(result.parameters) == {"p0"}
    assert result.parameters["p0"] == 100


def test_wrong_measure_blocked():
    with pytest.raises(SemanticValidationError):
        build(
            fact="tickets",
            measures=("finding_count",),
        )


def test_convenience_function():
    validated = VALIDATOR.validate(
        SemanticQuery(
            fact="findings",
            measures=("finding_count",),
        )
    )

    assert (
        compile_query(validated, CATALOG).sql
        == COMPILER.compile(validated).sql
    )
