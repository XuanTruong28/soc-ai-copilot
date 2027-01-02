from unittest.mock import Mock
import pytest
from semantic_layer.compiler import SemanticSQLCompiler
from semantic_layer.executor import QueryExecutor
from semantic_layer.models import SemanticQuery, Filter, TimeRange

C = SemanticSQLCompiler()


def reject(q):
    agent = object.__new__(QueryExecutor)
    agent._compiler = C
    agent._post = Mock()
    result = agent.execute(q)
    agent._post.assert_not_called()
    assert result.execution_status.value == "VALIDATION_ERROR"
    assert not result.rows and result.diagnostics
    return result


@pytest.mark.parametrize("grain", ["day", "month", "quarter", "year"])
def test_grain_needs_dimension(grain):
    q = SemanticQuery("vulnerabilities", ("nvd_cve_count",),
        time_range=TimeRange("published_at","2026-01-01","2026-07-01",grain))
    r = reject(q)
    assert r.diagnostics[0].field == "published_at"
    assert "INVALID_TIME" in r.diagnostics[0].message


def test_monthly_grouping():
    q = SemanticQuery("vulnerabilities", ("nvd_cve_count",), ("published_at",),
        time_range=TimeRange("published_at","2026-01-01","2026-07-01","month"))
    sql = C.compile(C.validator.validate(q)).sql
    assert "GROUP BY toStartOfMonth(" in sql


def test_month_end_exception():
    q = SemanticQuery("ticket_snapshot", ("active_ticket_count",),
        time_range=TimeRange("snapshot_date","2016-05-01","2016-06-01","month"))
    assert "GROUP BY" not in C.compile(C.validator.validate(q)).sql


def test_ambiguous_ticket():
    q = SemanticQuery("tickets", ("ticket_count",), filters=(Filter("status","eq","đang mở"),))
    r = reject(q)
    assert r.answer_status.value == "NEED_CLARIFICATION"
    note = r.diagnostics[0]
    assert note.field == "status" and note.code.value == "AMBIGUOUS_QUERY"
    assert "AMBIGUOUS_VALUE" in note.message and "Active" in note.message


def test_unknown_measure():
    r = reject(SemanticQuery("findings", ("bad_measure",)))
    assert r.answer_status.value == "ERROR"
    assert "INVALID_MEASURE" in r.diagnostics[0].message
