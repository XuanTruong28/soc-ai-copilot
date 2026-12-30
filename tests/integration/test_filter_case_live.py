import os
import pytest
from semantic_layer.executor import QueryExecutor
from semantic_layer.models import SemanticQuery, Filter

pytestmark=pytest.mark.skipif(os.getenv("SOC_RUN_CLICKHOUSE_TESTS")!="1",reason="local ClickHouse opt-in")


@pytest.fixture(scope="module")
def agent():
    return QueryExecutor(dataset_version=os.getenv("SOC_FILTER_DATASET","synthetic-v2-primary-first"))


def count(agent,fact,measure,*items):
    result=agent.execute(SemanticQuery(fact=fact,measures=(measure,),filters=items))
    assert result.execution_status.value=="SUCCESS" and result.evidence, result.diagnostics
    return int(result.rows[0][measure])


def test_vendor(agent):
    scores=[count(agent,"known_exploited","kev_cve_count",Filter("vendor","eq",s))
            for s in ("Microsoft","microsoft","MICROSOFT")]
    assert scores[0]>0 and len(set(scores))==1
    print("Microsoft / microsoft / MICROSOFT:",scores)


def test_true_zero(agent):
    unit=Filter("pnl_id","eq","pnl04")
    assert count(agent,"findings","finding_count",unit)==2500
    assert count(agent,"findings","finding_count",unit,Filter("severity","eq","CRITICAL"))==0
    assert count(agent,"findings","finding_count",Filter("pnl_id","eq","pnl05"))==0


def test_unknown(agent):
    q=SemanticQuery(fact="findings",measures=("finding_count",),
                    filters=(Filter("pnl_id","in",("PNL04","PNL_DOES_NOT_EXIST")),))
    result=agent.execute(q)
    assert result.answer_status.value=="NEED_CLARIFICATION" and not result.rows
    assert result.diagnostics[0].field=="pnl_id"
    print(result.diagnostics[0].message)


@pytest.mark.parametrize("fact,measure,field",[("known_exploited","kev_cve_count","product"),("assets","asset_count","hostname")])
def test_case_from_data(agent,fact,measure,field):
    r=agent.execute(SemanticQuery(fact=fact,dimensions=(field,),limit=100))
    val=next(row[field] for row in r.rows if row[field] and row[field].isascii() and row[field].swapcase()!=row[field] and row[field].strip()==row[field])
    for op in ("eq","contains","in"):
        def f(v):
            return Filter(field,op,(v,) if op=="in" else v)
        assert count(agent,fact,measure,f(val))==count(agent,fact,measure,f(val.swapcase()))>0
