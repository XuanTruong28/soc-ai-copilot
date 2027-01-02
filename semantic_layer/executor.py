"""Local, read-only execution. Evidence is internal, never a public response."""
import base64
import http.client
import json
import re
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode

from dotenv import dotenv_values

from .compiler import SemanticSQLCompiler, CompilationError
from .validator import SemanticValidationError, ClarificationRequired
from .models import (SemanticQuery, SemanticResult, QueryEvidence, Diagnostic,
                     DiagnosticCode, ExecutionStatus as Status, AnswerStatus)


class _Failure(Exception):
    pass


def _param(value):
    if type(value) is bool:
        return str(value).lower()
    return (str(value).replace("\\", "\\\\").replace("\t", "\\t")
            .replace("\n", "\\n").replace("\r", "\\r"))


def _status(http, code):
    if http in (401, 403) or code in (164, 497, 516):
        return Status.PERMISSION_DENIED
    if http in (408, 504) or code in (159, 209):
        return Status.TIMEOUT
    if code in (158, 192, 202, 241, 307, 396):
        return Status.RESOURCE_LIMIT
    return Status.EXECUTION_ERROR


class QueryExecutor:
    def __init__(self, *, dataset_version, catalog=None):
        if not isinstance(dataset_version, str) or not dataset_version.strip():
            raise ValueError("Supply the actual dataset version")
        self._version = dataset_version
        self._compiler = SemanticSQLCompiler(catalog)
        env = dotenv_values(Path(__file__).resolve().parents[1] / ".env")
        self._host = env.get("CLICKHOUSE_HOST", "127.0.0.1")
        self._port = int(env.get("CLICKHOUSE_HTTP_PORT", "8123"))
        password = env.get("CLICKHOUSE_AGENT_PASSWORD")
        if (self._host not in ("127.0.0.1", "localhost")
                or not 1 <= self._port <= 65535 or not password
                or env.get("CLICKHOUSE_AGENT_USER") != "soc_agent"
                or env.get("CLICKHOUSE_DATABASE") != "soc_warehouse"):
            raise ValueError("Invalid local agent configuration")
        self._auth = "Basic " + base64.b64encode(
            ("soc_agent:" + password).encode()).decode()

    def _post(self, sql, params, qid):
        if not re.match(r"^SELECT\b", sql.strip(), re.I) or ";" in sql:
            raise _Failure(Status.COMPILATION_ERROR)
        opts = dict(database="soc_warehouse", query_id=qid, wait_end_of_query=1)
        for name, value in params.items():
            if not re.fullmatch(r"p[0-9]+", name):
                raise _Failure(Status.COMPILATION_ERROR)
            opts["param_" + name] = _param(value)
        conn = http.client.HTTPConnection(self._host, self._port, timeout=15)
        try:
            conn.request("POST", "/?" + urlencode(opts),
                         body=(sql + "\nFORMAT JSONEachRow").encode(),
                         headers={"Authorization": self._auth,
                                  "Content-Type": "text/plain; charset=utf-8"})
            res = conn.getresponse()
            cap = 8 * 1024 * 1024
            data = res.read(cap + 1)
            if len(data) > cap:
                raise _Failure(Status.RESOURCE_LIMIT)
            if res.length:
                raise _Failure(Status.EXECUTION_ERROR)
            if res.status != 200:
                match = re.search(rb"Code:\s*(\d+)", data[:256])
                raise _Failure(_status(res.status, int(match[1]) if match else 0))
            return tuple(json.loads(line) for line in data.splitlines() if line.strip())
        finally:
            conn.close()

    def execute(self, query):
        if type(query) is not SemanticQuery:
            raise TypeError("Only SemanticQuery input is accepted")
        start = time.monotonic()

        def elapsed():
            return (time.monotonic() - start) * 1000

        try:
            valid = self._compiler.validator.validate(query)
            plan = self._compiler.compile(valid)
            query = plan.query
            identity = self._post(
                "SELECT currentUser() AS u, currentDatabase() AS db, "
                "toUInt8(getSetting('readonly')) AS ro, "
                "getSetting('result_overflow_mode') AS mode, "
                "getSetting('timeout_overflow_mode') AS tm, "
                "toUInt64(getSetting('max_result_rows')) AS cap",
                {}, str(uuid.uuid4()))
            if len(identity) != 1 or not isinstance(identity[0], dict):
                raise _Failure(Status.PERMISSION_DENIED)
            info = identity[0]
            if (info["u"], info["db"], info["ro"], info["mode"], info["tm"]) != (
                    "soc_agent", "soc_warehouse", 1, "throw", "throw"):
                raise _Failure(Status.PERMISSION_DENIED)
            cap = min(1000, int(info["cap"]))
            if not 1 <= query.limit <= cap:
                raise _Failure(Status.RESOURCE_LIMIT)
            if query.filters:
                for field, sql, values in self._compiler.value_probes(valid):
                    probe = self._post(sql, values, str(uuid.uuid4()))
                    if len(probe) != 1 or not isinstance(probe[0], dict):
                        raise _Failure(Status.EXECUTION_ERROR)
                    row = probe[0]
                    total = int(row["total"])
                    flags = [row[f"v{i}"] for i in range(len(values))]
                    if total < 0 or any(v not in (0, 1) for v in flags):
                        raise _Failure(Status.EXECUTION_ERROR)
                    if not total:
                        note = Diagnostic(DiagnosticCode.NO_DATA_COVERAGE,
                                          "Không có dữ liệu để kiểm tra giá trị lọc.", field)
                        return SemanticResult(query, Status.NOT_EXECUTED,
                            answer_status=AnswerStatus.INSUFFICIENT_DATA,
                            diagnostics=(note,), execution_ms=elapsed())
                    if not all(flags):
                        missing = values[f"p{flags.index(0)}"]
                        note = Diagnostic(DiagnosticCode.INVALID_VALUE,
                            f"Không tìm thấy giá trị cho {field} trong dữ liệu tham chiếu. "
                            f"Vui lòng kiểm tra lại {missing[:80]!r}.", field)
                        return SemanticResult(query, Status.VALIDATION_ERROR,
                            answer_status=AnswerStatus.NEED_CLARIFICATION,
                            diagnostics=(note,), execution_ms=elapsed())
            params = dict(plan.parameters)
            tail = re.search(r"LIMIT \{(p[0-9]+):UInt64\}\s*$", plan.sql)
            if not tail or params.get(tail[1]) != query.limit:
                raise _Failure(Status.COMPILATION_ERROR)
            # Probe one extra row only when permitted by the live profile.
            params[tail[1]] = min(query.limit + 1, cap)
            qid = str(uuid.uuid4())
            rows = self._post(plan.sql, params, qid)
            if len(rows) > params[tail[1]]:
                raise _Failure(Status.EXECUTION_ERROR)
            extra = len(rows) > query.limit
            notes = ()
            if len(rows) == cap == query.limit:
                notes = (Diagnostic(DiagnosticCode.UNVERIFIED_RESULT,
                                    "At server cap. Additional rows unknown."),)
            elif extra:
                notes = (Diagnostic(DiagnosticCode.RESULT_LIMIT,
                                    "Additional rows exist."),)
            evidence = QueryEvidence(
                query_id=qid, dataset_version=self._version,
                catalog_version=plan.catalog_version,
                counting_scope=json.dumps({"fact": query.fact,
                    "measures": query.measures, "group_by": query.dimensions}),
                sql=plan.sql, parameters=params)
            return SemanticResult(query, Status.SUCCESS, rows=rows[:query.limit],
                                  truncated=extra, diagnostics=notes,
                                  evidence=evidence, execution_ms=elapsed())
        except SemanticValidationError as exc:
            clarify = isinstance(exc, ClarificationRequired)
            code = exc.code.value
            category = {
                "INVALID_MEASURE": "UNKNOWN_MEASURE",
                "INVALID_DIMENSION": "UNKNOWN_DIMENSION",
                "INVALID_JOIN": "INVALID_RELATIONSHIP",
                "INVALID_TIME": "WRONG_TIME_RANGE",
                "CONFLICTING_FILTERS": "WRONG_FILTER",
            }.get(code, code)
            diagnostic = (DiagnosticCode.AMBIGUOUS_QUERY if clarify else
                          DiagnosticCode.__members__.get(category, DiagnosticCode.INVALID_VALUE))
            message = exc.message
            if clarify and exc.field == "status" and query.fact in {
                    "tickets", "ticket_events", "ticket_snapshot"}:
                message = "Bạn muốn tính ticket New, Active hay một trạng thái Awaiting cụ thể?"
            note = Diagnostic(diagnostic, f"[{code}] {message}", exc.field)
            return SemanticResult(query, Status.VALIDATION_ERROR,
                answer_status=AnswerStatus.NEED_CLARIFICATION if clarify else AnswerStatus.ERROR,
                diagnostics=(note,), execution_ms=elapsed())
        except CompilationError:
            status = Status.COMPILATION_ERROR
        except _Failure as exc:
            status = exc.args[0]
        except TimeoutError:
            status = Status.TIMEOUT
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            status = Status.EXECUTION_ERROR
        answer = (AnswerStatus.PERMISSION_DENIED if status == Status.PERMISSION_DENIED
                  else AnswerStatus.ERROR)
        return SemanticResult(query, status, answer_status=answer, execution_ms=elapsed())
