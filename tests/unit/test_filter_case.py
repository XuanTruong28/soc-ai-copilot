from unittest.mock import Mock
import pytest
from semantic_layer.compiler import SemanticSQLCompiler
from semantic_layer.executor import QueryExecutor
from semantic_layer.models import SemanticQuery, Filter
from semantic_layer.validator import SemanticValidationError

C = SemanticSQLCompiler()
INFO = dict(u="soc_agent",db="soc_warehouse",ro=1,cap=1000,mode="throw",tm="throw")


def query(*items):
    return SemanticQuery(fact="known_exploited",measures=("kev_cve_count",),filters=items)


def execute(q,*responses):
    e=object.__new__(QueryExecutor)
    e._compiler=C
    e._version="unit"
    e._post=Mock(side_effect=[(INFO,),*responses])
    return e.execute(q)


@pytest.mark.parametrize("op",["eq","ne","contains","in","not_in"])
def test_operator(op):
    text="MiCroSOFT"
    value=(text,text.lower()) if op in ("in","not_in") else text
    v=C.validator.validate(query(Filter("vendor",op,value)))
    plan=C.compile(v)
    assert "lowerUTF8(" in plan.sql and text not in plan.sql
    assert plan.parameters["p0"]=="microsoft"
    assert len(list(C.value_probes(v))[0][2])==1


def test_conflict():
    with pytest.raises(SemanticValidationError):
        C.validator.validate(query(Filter("vendor","eq","Microsoft"),Filter("vendor","ne","microsoft")))


def test_partial_list():
    q=query(Filter("product","in",("Windows","NOT_HERE")))
    r=execute(q,({"total":"100","v0":1,"v1":0},))
    assert not r.rows and r.answer_status.value=="NEED_CLARIFICATION"
    assert r.diagnostics[0].field=="product" and r.diagnostics[0].code.value=="INVALID_VALUE"


def test_zero_is_preserved():
    q=query(Filter("vendor","eq"," Microsoft "))
    r=execute(q,({"total":5,"v0":1},),({"kev_cve_count":0},))
    assert r.is_zero_scalar and r.evidence and r.answer_status.value=="UNASSESSED"


def test_reference_table_empty():
    r=execute(query(Filter("vendor","eq","X")),({"total":0,"v0":0},))
    assert r.answer_status.value=="INSUFFICIENT_DATA" and not r.rows


def test_probe_timeout():
    r=execute(query(Filter("vendor","eq","X")),TimeoutError())
    assert r.execution_status.value=="TIMEOUT" and not r.rows


def test_unrelated_field():
    q=SemanticQuery(fact="findings",measures=("finding_count",),filters=(Filter("severity","eq","CRITICAL"),))
    v=C.validator.validate(q)
    assert not list(C.value_probes(v)) and "lowerUTF8" not in C.compile(v).sql


def test_bound_parameters():
    q=query(Filter("vendor","eq","A'B"))
    v=C.validator.validate(q)
    _,sql,params=next(C.value_probes(v))
    assert "a'b" not in sql and params["p0"]=="a'b"
