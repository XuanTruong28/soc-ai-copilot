import os
import pytest
from semantic_layer.executor import QueryExecutor
from semantic_layer.models import SemanticQuery, TimeRange


@pytest.mark.skipif(os.getenv("SOC_RUN_CLICKHOUSE_TESTS")!="1",reason="local ClickHouse opt-in")
def test_nvd_monthly():
    e = QueryExecutor(dataset_version=os.getenv("SOC_FILTER_DATASET","synthetic-v2-primary-first"))
    def query(monthly):
        span = TimeRange("published_at","2026-01-01","2026-07-01","month" if monthly else None)
        q = SemanticQuery("vulnerabilities", ("nvd_cve_count",),
                          ("published_at",) if monthly else (), time_range=span)
        r = e.execute(q)
        assert r.execution_status.value=="SUCCESS" and r.evidence and not r.truncated
        return r.rows
    rows=query(True)
    assert len(rows)==6
    assert sorted(str(row["published_at"])[:7] for row in rows)==[f"2026-{i:02d}" for i in range(1,7)]
    assert sum(int(row["nvd_cve_count"]) for row in rows)==int(query(False)[0]["nvd_cve_count"])
