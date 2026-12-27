"""Query Executor integration regression against local ClickHouse."""

import os
import pytest

from semantic_layer.executor import QueryExecutor
from semantic_layer.models import (
    SemanticQuery,
    ExecutionStatus,
    AnswerStatus,
    CoverageStatus,
)

from tests.integration import test_compiler_clickhouse as reference


pytestmark = pytest.mark.skipif(
    os.environ.get("SOC_RUN_CLICKHOUSE_TESTS") != "1",
    reason="Requires explicit local ClickHouse opt-in",
)


@pytest.fixture(scope="module")
def executor_instance():
    return QueryExecutor(
        dataset_version="soc-week1-v1",
        catalog=reference.CATALOG,
    )


@pytest.fixture
def execute(executor_instance):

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

        result = executor_instance.execute(query)

        assert result.execution_status == ExecutionStatus.SUCCESS, (
            f"Execution failed: fact={fact}, "
            f"measures={measures}, "
            f"status={result.execution_status.value}"
        )

        assert result.answer_status == AnswerStatus.UNASSESSED
        assert result.coverage_status == CoverageStatus.UNKNOWN

        assert result.evidence is not None
        assert result.evidence.query_id
        assert result.evidence.dataset_version == "soc-week1-v1"
        assert result.evidence.catalog_version
        assert result.evidence.sql.strip().upper().startswith("SELECT")

        assert result.execution_ms >= 0
        assert result.row_count <= limit
        assert result.row_count == len(result.rows)

        expected_columns = set(measures) | set(dimensions)

        for row in result.rows:
            assert set(row.keys()) == expected_columns

        print(
            f"[EXECUTOR PASS] fact={fact} "
            f"measures={measures} "
            f"rows={result.row_count} "
            f"time={result.execution_ms:.2f}ms"
        )

        return [dict(row) for row in result.rows]

    return run


# Reuse the original business assertions and parametrized cases.
for name in dir(reference):
    if name.startswith("test_"):
        function = getattr(reference, name)

        if callable(function):
            globals()[name] = function
