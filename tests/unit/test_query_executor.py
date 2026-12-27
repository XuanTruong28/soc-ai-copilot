import unittest
from unittest.mock import patch, Mock
from semantic_layer import executor as ex
from semantic_layer.models import CompiledQuery, SemanticQuery, ExecutionStatus as S

class TestExecutor(unittest.TestCase):
    def setUp(self):
        self.e = object.__new__(ex.QueryExecutor)
        self.e._compiler = Mock()
        self.e._version = "test"
        self.info = dict(u="soc_agent", db="soc_warehouse", ro=1, cap=1000,
                         mode="throw", tm="throw")

    def run_rows(self, values, limit=2):
        q = SemanticQuery(fact="findings", measures=("finding_count",), limit=limit)
        self.e._compiler.compile.return_value = CompiledQuery(
            q, "SELECT 1 AS finding_count LIMIT {p0:UInt64}", {"p0":limit})
        self.e._post = Mock(side_effect=[(self.info,),values])
        return self.e.execute(q)

    def test_empty(self):
        self.assertTrue(self.run_rows(()).is_empty)
    def test_zero(self):
        r = self.run_rows((dict(finding_count=0),))
        self.assertTrue(r.is_zero_scalar)
        self.assertEqual(r.answer_status.value,"UNASSESSED")
    def test_null(self):
        r = self.run_rows((dict(finding_count=None),))
        self.assertIsNone(r.rows[0]["finding_count"])
        self.assertFalse(r.is_zero_scalar)
    def test_extra(self):
        r = self.run_rows((dict(finding_count=1),)*3)
        self.assertTrue(r.truncated)
        self.assertEqual(r.row_count,2)
        self.assertEqual(r.evidence.parameters["p0"],3)
    def test_exact(self):
        r = self.run_rows((dict(finding_count=1),)*2)
        self.assertEqual(r.row_count,2)
        self.assertFalse(r.truncated)
    def test_cap(self):
        r = self.run_rows((dict(finding_count=1),)*1000,1000)
        self.assertEqual(r.diagnostics[0].code.value,"UNVERIFIED_RESULT")
        self.assertEqual(r.evidence.parameters["p0"],1000)
    def test_wrong_columns(self):
        self.assertEqual(self.run_rows((dict(x=1),)).execution_status,S.EXECUTION_ERROR)
    def test_no_raw_sql(self):
        with self.assertRaises(TypeError):
            self.e.execute("SELECT 1")
    def test_denied(self):
        self.info["ro"]=0
        self.assertEqual(self.run_rows(()).execution_status,S.PERMISSION_DENIED)
        self.assertEqual(self.e._post.call_count,1)
    def test_timeout(self):
        self.assertEqual(self.run_rows(TimeoutError()).execution_status,S.TIMEOUT)
    def test_resource(self):
        r=self.run_rows(ex._Failure(S.RESOURCE_LIMIT))
        self.assertEqual(r.execution_status,S.RESOURCE_LIMIT)
    def test_http(self):
        self.e._host,self.e._port,self.e._auth="localhost",8123,"dummy"
        with patch.object(ex.http.client,"HTTPConnection") as conn:
            response=conn.return_value.getresponse.return_value
            response.status,response.length=200,0
            response.read.return_value=b'{"n":0}\n'
            self.assertEqual(self.e._post("SELECT 0 AS n",{}, "test"),({"n":0},))
            conn.return_value.close.assert_called_once()
    def test_bad_params(self):
        with self.assertRaises(ex._Failure):
            self.e._post("SELECT 1",{"other":"x"},"test")
