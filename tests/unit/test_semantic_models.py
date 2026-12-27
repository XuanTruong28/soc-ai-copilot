"""Unit tests for semantic contracts. No database access required."""

import json

from datetime import date

import pytest

from semantic_layer.models import (
    CONTRACT_VERSION,
    MAX_RESULT_ROWS,
    ContractError,
    Filter,
    FilterOperator,
    OrderBy,
    SemanticQuery,
    SemanticResult,
    CompiledQuery,
    QueryEvidence,
    RetrievalCandidate,
    RetrievalTrace,
    Diagnostic,
    DiagnosticCode,
    ExecutionStatus,
    AnswerStatus,
    CoverageStatus,
    TimeRange,
    TimeGrain,
)


def query():
    return SemanticQuery(
        fact="findings",
        measures=["finding_count"],
        filters=[
            Filter("is_kev", "eq", True),
            Filter("is_overdue", "eq", True),
        ],
    )


def evidence(controls=()):
    return QueryEvidence(
        query_id="query_001",
        dataset_version="synthetic-v2",
        catalog_version="1.0.0",
        counting_scope="One asset and CVE pair",
        sql="SELECT count() AS finding_count FROM fact_findings",
        control_query_ids=controls,
        snapshot_date="2026-12-25",
    )


def test_contract_version():
    assert CONTRACT_VERSION == "1.0.0"


def test_valid_query():
    q = query()
    assert q.fact == "findings"
    assert q.measures == ("finding_count",)
    assert len(q.filters) == 2


def test_query_serialization_roundtrip():
    original = query()
    restored = SemanticQuery.from_json(original.to_json())
    assert restored == original


def test_dimension_only_list():
    q = SemanticQuery(
        fact="assets",
        dimensions=["asset_id", "hostname"],
    )
    assert q.measures == ()


def test_grouped_query():
    q = SemanticQuery(
        fact="findings",
        measures=["finding_count"],
        dimensions=["severity"],
        order_by=[OrderBy("finding_count", "desc")],
        limit=5,
    )
    assert q.limit == 5


@pytest.mark.parametrize("fact", [
    "",
    "   ",
    "invalid-name",
    "db.table",
    "SELECT * FROM findings",
    "findings; DROP TABLE x",
    "123fact",
    None,
    123,
])
def test_invalid_fact_identifier(fact):
    with pytest.raises(ContractError):
        SemanticQuery(fact=fact, measures=["finding_count"])


def test_no_output_fields():
    with pytest.raises(ContractError):
        SemanticQuery(fact="findings")


def test_duplicate_measures():
    with pytest.raises(ContractError):
        SemanticQuery(
            fact="findings",
            measures=["finding_count", "finding_count"],
        )


def test_duplicate_dimensions():
    with pytest.raises(ContractError):
        SemanticQuery(
            fact="findings",
            dimensions=["severity", "severity"],
        )


def test_measure_dimension_collision():
    with pytest.raises(ContractError):
        SemanticQuery(
            fact="findings",
            measures=["total"],
            dimensions=["total"],
        )


@pytest.mark.parametrize("limit", [
    0, -1, 1001, True, False, 3.5, "100", None,
])
def test_invalid_limit(limit):
    with pytest.raises(ContractError):
        SemanticQuery(
            fact="findings",
            measures=["finding_count"],
            limit=limit,
        )


def test_limit_boundary():
    q = SemanticQuery(
        fact="findings",
        measures=["finding_count"],
        limit=MAX_RESULT_ROWS,
    )
    assert q.limit == 1000


@pytest.mark.parametrize("operator", [
    "eq", "ne", "gt", "gte", "lt", "lte",
])
def test_comparison_operators(operator):
    f = Filter("cvss_score", operator, 8.5)
    assert f.operator.value == operator


def test_invalid_operator():
    with pytest.raises(ContractError):
        Filter("severity", "execute_sql", "HIGH")


def test_boolean_filter():
    f = Filter("is_kev", "eq", True)
    assert f.value is True


def test_null_operator():
    f = Filter("severity", "is_null")
    assert f.value is None


def test_not_null_operator():
    f = Filter("severity", "is_not_null")
    assert f.operator == FilterOperator.IS_NOT_NULL


def test_null_equality_rejected():
    with pytest.raises(ContractError):
        Filter("severity", "eq", None)


def test_null_operator_with_value_rejected():
    with pytest.raises(ContractError):
        Filter("severity", "is_null", "HIGH")


def test_in_operator():
    f = Filter("severity", "in", ["HIGH", "CRITICAL"])
    assert f.value == ("HIGH", "CRITICAL")


@pytest.mark.parametrize("value", [
    [],
    [None],
    ["HIGH", 1],
    "HIGH",
    list(range(101)),
])
def test_invalid_in_values(value):
    with pytest.raises(ContractError):
        Filter("severity", "in", value)


@pytest.mark.parametrize("value", [
    float("nan"),
    float("inf"),
    float("-inf"),
])
def test_invalid_numeric_values(value):
    with pytest.raises(ContractError):
        Filter("cvss_score", "gt", value)


def test_contains():
    f = Filter("hostname", "contains", "server")
    assert f.value == "server"


def test_value_preserved_as_data():
    value = "example' OR '1'='1"
    f = Filter("hostname", "eq", value)
    assert f.value == value


def test_time_range():
    t = TimeRange(
        dimension="snapshot_date",
        start="2016-05-01",
        end_exclusive="2016-06-01",
        grain="month",
    )

    assert t.start == date(2016, 5, 1)
    assert t.grain == TimeGrain.MONTH


@pytest.mark.parametrize("start,end", [
    ("2016-06-01", "2016-05-01"),
    ("2016-05-01", "2016-05-01"),
    ("2016-02-31", "2016-03-01"),
    ("01/05/2016", "2016-06-01"),
])
def test_invalid_time_range(start, end):
    with pytest.raises(ContractError):
        TimeRange("snapshot_date", start, end)


def test_time_range_roundtrip():
    q = SemanticQuery(
        fact="ticket_snapshot",
        measures=["ticket_count"],
        filters=[Filter("status", "eq", "Active")],
        time_range=TimeRange(
            "snapshot_date",
            "2016-05-01",
            "2016-06-01",
        ),
    )
    assert SemanticQuery.from_json(q.to_json()) == q


def test_order_field_not_selected():
    with pytest.raises(ContractError):
        SemanticQuery(
            fact="findings",
            measures=["finding_count"],
            order_by=[OrderBy("severity")],
        )


def test_invalid_sort_direction():
    with pytest.raises(ContractError):
        OrderBy("finding_count", "random")


@pytest.mark.parametrize("field", [
    "sql",
    "raw_sql",
    "database",
    "table",
    "join",
    "gold_fact",
    "expected_answer",
    "ground_truth",
    "retrieval_trace",
])
def test_unknown_query_fields_rejected(field):
    with pytest.raises(ContractError):
        SemanticQuery.from_dict({
            "fact": "findings",
            "measures": ["finding_count"],
            field: "not_allowed",
        })


def test_invalid_json():
    with pytest.raises(ContractError):
        SemanticQuery.from_json("{invalid")


def test_duplicate_json_fields():
    with pytest.raises(ContractError):
        SemanticQuery.from_json(
            '{"fact":"findings","fact":"tickets","measures":["total"]}'
        )


def test_query_version_rejected():
    with pytest.raises(ContractError):
        SemanticQuery(
            fact="findings",
            measures=["finding_count"],
            contract_version="999.0",
        )


def test_compiled_query():
    compiled = CompiledQuery(
        query=query(),
        sql="SELECT count() AS finding_count FROM fact_findings",
        parameters={"p0": True, "p1": True},
    )
    assert compiled.parameters["p0"] is True


def test_result_success():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        coverage_status="COMPLETE",
        answer_status="ANSWERED",
        rows=[{"finding_count": 1562}],
        evidence=evidence(),
    )

    assert result.row_count == 1
    assert not result.is_empty
    assert not result.is_zero_scalar


def test_result_unassessed_zero():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        rows=[{"finding_count": 0}],
    )

    assert result.is_zero_scalar
    assert not result.is_empty
    assert result.answer_status == AnswerStatus.UNASSESSED


def test_empty_result_not_numeric_zero():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        rows=[],
    )

    assert result.is_empty
    assert not result.is_zero_scalar


def test_null_not_numeric_zero():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        rows=[{"finding_count": None}],
    )

    assert not result.is_zero_scalar
    assert result.rows[0]["finding_count"] is None


def test_false_not_numeric_zero():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        rows=[{"finding_count": False}],
    )

    assert not result.is_zero_scalar


def test_verified_zero():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        coverage_status="COMPLETE",
        answer_status="VERIFIED_ZERO",
        rows=[{"finding_count": 0}],
        evidence=evidence(["control_001"]),
    )

    assert result.is_zero_scalar
    assert result.answer_status == AnswerStatus.VERIFIED_ZERO


def test_zero_without_control_rejected():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            coverage_status="COMPLETE",
            answer_status="VERIFIED_ZERO",
            rows=[{"finding_count": 0}],
            evidence=evidence(),
        )


@pytest.mark.parametrize("coverage", [
    "UNKNOWN", "PARTIAL", "NO_COVERAGE", "NOT_APPLICABLE",
])
def test_zero_with_missing_coverage_rejected(coverage):
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            coverage_status=coverage,
            answer_status="VERIFIED_ZERO",
            rows=[{"finding_count": 0}],
            evidence=evidence(["control_001"]),
        )


def test_zero_cannot_bypass_verification():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            coverage_status="COMPLETE",
            answer_status="ANSWERED",
            rows=[{"finding_count": 0}],
            evidence=evidence(),
        )


def test_no_scan_coverage():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        coverage_status="NO_COVERAGE",
        answer_status="INSUFFICIENT_DATA",
        rows=[{"finding_count": 0}],
        evidence=evidence(),
    )

    assert result.answer_status == AnswerStatus.INSUFFICIENT_DATA


def test_partial_data():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        coverage_status="PARTIAL",
        answer_status="PARTIAL",
        rows=[{"finding_count": 25}],
        evidence=evidence(),
    )

    assert result.coverage_status == CoverageStatus.PARTIAL


def test_partial_cannot_be_complete():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            coverage_status="PARTIAL",
            answer_status="ANSWERED",
            rows=[{"finding_count": 25}],
            evidence=evidence(),
        )


def test_permission_denied():
    result = SemanticResult(
        query=query(),
        execution_status="PERMISSION_DENIED",
        answer_status="PERMISSION_DENIED",
    )
    assert result.is_empty


def test_timeout_is_not_missing_data():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="TIMEOUT",
            answer_status="INSUFFICIENT_DATA",
        )


def test_timeout_error():
    result = SemanticResult(
        query=query(),
        execution_status="TIMEOUT",
        answer_status="ERROR",
    )

    assert result.execution_status == ExecutionStatus.TIMEOUT


def test_failed_query_cannot_return_rows():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="EXECUTION_ERROR",
            rows=[{"finding_count": 123}],
        )


def test_complete_answer_requires_evidence():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            coverage_status="COMPLETE",
            answer_status="ANSWERED",
            rows=[{"finding_count": 1562}],
        )


def test_truncated_answer_rejected():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            coverage_status="COMPLETE",
            answer_status="ANSWERED",
            rows=[{"finding_count": 1562}],
            evidence=evidence(),
            truncated=True,
        )


def test_result_schema_mismatch():
    with pytest.raises(ContractError):
        SemanticResult(
            query=query(),
            execution_status="SUCCESS",
            rows=[{"wrong_column": 1562}],
        )


def test_result_serialization():
    result = SemanticResult(
        query=query(),
        execution_status="SUCCESS",
        rows=[{"finding_count": 1562}],
        evidence=evidence(),
    )

    obj = json.loads(result.to_json())

    assert obj["row_count"] == 1
    assert obj["execution_status"] == "SUCCESS"
    assert obj["evidence"]["snapshot_date"] == "2026-12-25"


def test_control_query_independence():
    with pytest.raises(ContractError):
        evidence(["query_001"])


@pytest.mark.parametrize("code", [
    "WRONG_FACT",
    "WRONG_MEASURE",
    "WRONG_FILTER",
    "WRONG_TIME_RANGE",
    "NO_DATA_COVERAGE",
    "TRUE_ZERO",
])
def test_research_diagnostic_codes(code):
    d = Diagnostic(code=code, message="Diagnostic example")
    assert d.code.value == code


def test_retrieval_trace():
    trace = RetrievalTrace(
        method="embedding",
        catalog_version="catalog-v1",
        catalog_size=200,
        candidates=[
            RetrievalCandidate("ticket_snapshot", 1, 0.95),
            RetrievalCandidate("tickets", 2, 0.90),
        ],
        selected_fact="ticket_snapshot",
        latency_ms=15.8,
        input_tokens=100,
        output_tokens=20,
    )

    assert trace.selected_in_candidates is True


@pytest.mark.parametrize("method", [
    "full_catalog",
    "bm25",
    "embedding",
    "doc2query_embedding",
    "hybrid_rrf",
    "cross_encoder",
    "metadata_reranking",
])
def test_retrieval_method_extensible(method):
    trace = RetrievalTrace(
        method=method,
        catalog_version="v1",
        catalog_size=1000,
    )

    assert trace.method == method


def test_retrieval_negative_score_allowed():
    item = RetrievalCandidate("findings", 1, -0.25)
    assert item.score == -0.25


def test_retrieval_nan_rejected():
    with pytest.raises(ContractError):
        RetrievalCandidate("findings", 1, float("nan"))


def test_retrieval_duplicate_candidate():
    with pytest.raises(ContractError):
        RetrievalTrace(
            method="embedding",
            catalog_version="v1",
            catalog_size=200,
            candidates=[
                RetrievalCandidate("findings", 1),
                RetrievalCandidate("findings", 2),
            ],
        )


def test_retrieval_invalid_rank():
    with pytest.raises(ContractError):
        RetrievalTrace(
            method="embedding",
            catalog_version="v1",
            catalog_size=200,
            candidates=[
                RetrievalCandidate("findings", 2),
            ],
        )


def test_selected_fact_outside_candidates_is_observable():
    trace = RetrievalTrace(
        method="embedding",
        catalog_version="v1",
        catalog_size=200,
        candidates=[RetrievalCandidate("findings", 1)],
        selected_fact="tickets",
    )

    assert trace.selected_in_candidates is False


def test_retrieval_negative_latency():
    with pytest.raises(ContractError):
        RetrievalTrace(
            method="embedding",
            catalog_version="v1",
            catalog_size=200,
            latency_ms=-1,
        )


def test_retrieval_negative_tokens():
    with pytest.raises(ContractError):
        RetrievalTrace(
            method="embedding",
            catalog_version="v1",
            catalog_size=200,
            input_tokens=-1,
        )


def test_no_gold_answers_in_query_contract():
    keys = set(query().to_dict())

    assert "gold_fact" not in keys
    assert "gold_sql" not in keys
    assert "expected_answer" not in keys
    assert "ground_truth" not in keys
    assert "retrieval_trace" not in keys
