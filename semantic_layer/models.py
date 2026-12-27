"""Typed contracts for governed semantic analytics.

The query contract accepts semantic identifiers and typed values.
Physical SQL is restricted to the internal compilation boundary.
"""

from __future__ import annotations

import json
import math
import re

from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from typing import Any, Mapping


CONTRACT_VERSION = "1.0.0"

MAX_RESULT_ROWS = 1000
DEFAULT_LIMIT = 100
MAX_FILTERS = 32
MAX_MEASURES = 16
MAX_DIMENSIONS = 16
MAX_ORDER_FIELDS = 8
MAX_IN_VALUES = 100
MAX_VALUE_LENGTH = 2048

IDENTIFIER_PATTERN = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]{0,127}$"
)

Scalar = str | int | float | bool | None


class ContractError(ValueError):
    """Raised when a semantic contract is structurally invalid."""


class FilterOperator(str, Enum):
    EQ = "eq"
    NE = "ne"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IN = "in"
    NOT_IN = "not_in"
    IS_NULL = "is_null"
    IS_NOT_NULL = "is_not_null"
    CONTAINS = "contains"


class SortDirection(str, Enum):
    ASC = "asc"
    DESC = "desc"


class TimeGrain(str, Enum):
    DAY = "day"
    WEEK = "week"
    MONTH = "month"
    QUARTER = "quarter"
    YEAR = "year"


class ExecutionStatus(str, Enum):
    NOT_EXECUTED = "NOT_EXECUTED"
    SUCCESS = "SUCCESS"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    COMPILATION_ERROR = "COMPILATION_ERROR"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    TIMEOUT = "TIMEOUT"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    EXECUTION_ERROR = "EXECUTION_ERROR"


class CoverageStatus(str, Enum):
    UNKNOWN = "UNKNOWN"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    NO_COVERAGE = "NO_COVERAGE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class AnswerStatus(str, Enum):
    UNASSESSED = "UNASSESSED"
    ANSWERED = "ANSWERED"
    VERIFIED_ZERO = "VERIFIED_ZERO"
    PARTIAL = "PARTIAL"
    NEED_CLARIFICATION = "NEED_CLARIFICATION"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
    UNSUPPORTED = "UNSUPPORTED"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    ERROR = "ERROR"


class DiagnosticCode(str, Enum):
    WRONG_FACT = "WRONG_FACT"
    WRONG_MEASURE = "WRONG_MEASURE"
    WRONG_FILTER = "WRONG_FILTER"
    WRONG_TIME_RANGE = "WRONG_TIME_RANGE"
    NO_DATA_COVERAGE = "NO_DATA_COVERAGE"
    TRUE_ZERO = "TRUE_ZERO"

    UNKNOWN_FACT = "UNKNOWN_FACT"
    UNKNOWN_MEASURE = "UNKNOWN_MEASURE"
    UNKNOWN_DIMENSION = "UNKNOWN_DIMENSION"
    INVALID_OPERATOR = "INVALID_OPERATOR"
    INVALID_VALUE = "INVALID_VALUE"
    INVALID_RELATIONSHIP = "INVALID_RELATIONSHIP"
    AMBIGUOUS_QUERY = "AMBIGUOUS_QUERY"
    PARTIAL_COVERAGE = "PARTIAL_COVERAGE"
    QUERY_TIMEOUT = "QUERY_TIMEOUT"
    RESULT_LIMIT = "RESULT_LIMIT"
    ACCESS_DENIED = "ACCESS_DENIED"
    DATABASE_ERROR = "DATABASE_ERROR"
    UNVERIFIED_RESULT = "UNVERIFIED_RESULT"


def _identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ContractError(f"{field_name} must be a string")

    if not IDENTIFIER_PATTERN.fullmatch(value):
        raise ContractError(f"Invalid semantic identifier: {field_name}")

    return value


def _nonempty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{field_name} must be non-empty")

    return value


def _positive_int(
    value: int,
    field_name: str,
    maximum: int | None = None,
) -> int:
    if type(value) is not int or value <= 0:
        raise ContractError(f"{field_name} must be a positive integer")

    if maximum is not None and value > maximum:
        raise ContractError(f"{field_name} exceeds maximum {maximum}")

    return value


def _nonnegative_int(value: int, field_name: str) -> int:
    if type(value) is not int or value < 0:
        raise ContractError(f"{field_name} must be a nonnegative integer")

    return value


def _finite_number(value: float, field_name: str) -> float:
    if type(value) not in (int, float):
        raise ContractError(f"{field_name} must be numeric")

    if not math.isfinite(value):
        raise ContractError(f"{field_name} must be finite")

    return value


def _duration(value: float, field_name: str) -> float:
    _finite_number(value, field_name)

    if value < 0:
        raise ContractError(f"{field_name} cannot be negative")

    return value


def _enum(enum_type, value, field_name):
    try:
        return enum_type(value)
    except (ValueError, TypeError) as exc:
        raise ContractError(f"Invalid {field_name}") from exc


def _sequence(value, field_name):
    if not isinstance(value, (list, tuple)):
        raise ContractError(f"{field_name} must be a list or tuple")

    return tuple(value)


def _identifiers(values, field_name, maximum):
    items = _sequence(values, field_name)

    if len(items) > maximum:
        raise ContractError(f"Too many {field_name}")

    for item in items:
        _identifier(item, field_name)

    if len(set(items)) != len(items):
        raise ContractError(f"Duplicate {field_name}")

    return items


def _scalar(value, allow_null=False):
    if value is None:
        if allow_null:
            return value
        raise ContractError("NULL requires an explicit NULL operator")

    if type(value) not in (str, int, float, bool):
        raise ContractError("Unsupported scalar value")

    if isinstance(value, str):
        if len(value) > MAX_VALUE_LENGTH:
            raise ContractError("String value exceeds maximum length")

    if type(value) is float and not math.isfinite(value):
        raise ContractError("Non-finite numeric value")

    return value


def _strict_keys(payload, allowed, required=()):
    if not isinstance(payload, Mapping):
        raise ContractError("Expected a JSON object")

    unknown = set(payload) - set(allowed)

    if unknown:
        raise ContractError("Unknown contract fields")

    missing = set(required) - set(payload)

    if missing:
        raise ContractError("Missing required contract fields")


def _iso_date(value, field_name):
    if type(value) is date:
        return value

    if not isinstance(value, str):
        raise ContractError(f"{field_name} must be an ISO date")

    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ContractError(f"{field_name} must use YYYY-MM-DD")

    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ContractError(f"Invalid {field_name}") from exc


def _serialize(value):
    if isinstance(value, Enum):
        return value.value

    if isinstance(value, (datetime, date)):
        return value.isoformat()

    if isinstance(value, Contract):
        return {
            key: _serialize(item)
            for key, item in vars(value).items()
        }

    if isinstance(value, Mapping):
        return {
            key: _serialize(item)
            for key, item in value.items()
        }

    if isinstance(value, (tuple, list)):
        return [_serialize(item) for item in value]

    return value


class Contract:
    """Shared JSON serialization interface."""

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)

    def to_json(self, indent: int | None = None) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            allow_nan=False,
            indent=indent,
        )


@dataclass(frozen=True)
class Filter(Contract):
    dimension: str
    operator: FilterOperator
    value: Any = None

    def __post_init__(self):
        _identifier(self.dimension, "dimension")

        operator = _enum(
            FilterOperator,
            self.operator,
            "filter operator",
        )

        object.__setattr__(self, "operator", operator)

        if operator in (
            FilterOperator.IS_NULL,
            FilterOperator.IS_NOT_NULL,
        ):
            if self.value is not None:
                raise ContractError("NULL operators cannot contain a value")

        elif operator in (
            FilterOperator.IN,
            FilterOperator.NOT_IN,
        ):
            values = _sequence(self.value, "filter values")

            if not values or len(values) > MAX_IN_VALUES:
                raise ContractError("Invalid IN list size")

            for item in values:
                _scalar(item)

            if len({type(item) for item in values}) != 1:
                raise ContractError("IN values must share a type")

            object.__setattr__(self, "value", values)

        elif operator == FilterOperator.CONTAINS:
            _nonempty(self.value, "contains value")
            _scalar(self.value)

        else:
            _scalar(self.value)

    @classmethod
    def from_dict(cls, payload):
        _strict_keys(
            payload,
            {"dimension", "operator", "value"},
            {"dimension", "operator"},
        )
        return cls(**payload)


@dataclass(frozen=True)
class TimeRange(Contract):
    """Half-open time interval: start inclusive, end exclusive."""

    dimension: str
    start: date
    end_exclusive: date
    grain: TimeGrain | None = None

    def __post_init__(self):
        _identifier(self.dimension, "time dimension")

        start = _iso_date(self.start, "start")
        end = _iso_date(self.end_exclusive, "end_exclusive")

        if start >= end:
            raise ContractError("Time range must have positive duration")

        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end_exclusive", end)

        if self.grain is not None:
            object.__setattr__(
                self,
                "grain",
                _enum(TimeGrain, self.grain, "time grain"),
            )

    @classmethod
    def from_dict(cls, payload):
        _strict_keys(
            payload,
            {"dimension", "start", "end_exclusive", "grain"},
            {"dimension", "start", "end_exclusive"},
        )
        return cls(**payload)


@dataclass(frozen=True)
class OrderBy(Contract):
    field: str
    direction: SortDirection = SortDirection.ASC

    def __post_init__(self):
        _identifier(self.field, "order field")

        object.__setattr__(
            self,
            "direction",
            _enum(SortDirection, self.direction, "sort direction"),
        )

    @classmethod
    def from_dict(cls, payload):
        _strict_keys(
            payload,
            {"field", "direction"},
            {"field"},
        )
        return cls(**payload)


@dataclass(frozen=True)
class SemanticQuery(Contract):
    """Public semantic query contract.

    All filters are combined using AND.
    Dimension-only requests represent distinct value lists.
    """

    fact: str
    measures: tuple[str, ...] = ()
    dimensions: tuple[str, ...] = ()
    filters: tuple[Filter, ...] = ()
    time_range: TimeRange | None = None
    order_by: tuple[OrderBy, ...] = ()
    limit: int = DEFAULT_LIMIT
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self):
        _identifier(self.fact, "fact")

        if self.contract_version != CONTRACT_VERSION:
            raise ContractError("Unsupported contract version")

        measures = _identifiers(
            self.measures,
            "measures",
            MAX_MEASURES,
        )

        dimensions = _identifiers(
            self.dimensions,
            "dimensions",
            MAX_DIMENSIONS,
        )

        if not measures and not dimensions:
            raise ContractError("At least one measure or dimension is required")

        if set(measures) & set(dimensions):
            raise ContractError("Ambiguous output identifiers")

        filters = _sequence(self.filters, "filters")
        orders = _sequence(self.order_by, "order_by")

        if len(filters) > MAX_FILTERS:
            raise ContractError("Too many filters")

        if len(orders) > MAX_ORDER_FIELDS:
            raise ContractError("Too many sort fields")

        if not all(isinstance(item, Filter) for item in filters):
            raise ContractError("Invalid filter object")

        if not all(isinstance(item, OrderBy) for item in orders):
            raise ContractError("Invalid order object")

        if len({item.field for item in orders}) != len(orders):
            raise ContractError("Duplicate sort fields")

        output_fields = set(measures) | set(dimensions)

        for item in orders:
            if item.field not in output_fields:
                raise ContractError("Sort field must be selected")

        if self.time_range is not None:
            if not isinstance(self.time_range, TimeRange):
                raise ContractError("Invalid time_range")

        _positive_int(self.limit, "limit", MAX_RESULT_ROWS)

        object.__setattr__(self, "measures", measures)
        object.__setattr__(self, "dimensions", dimensions)
        object.__setattr__(self, "filters", filters)
        object.__setattr__(self, "order_by", orders)

    @classmethod
    def from_dict(cls, payload):
        _strict_keys(
            payload,
            {
                "fact",
                "measures",
                "dimensions",
                "filters",
                "time_range",
                "order_by",
                "limit",
                "contract_version",
            },
            {"fact"},
        )

        values = dict(payload)

        values["filters"] = tuple(
            Filter.from_dict(item)
            for item in _sequence(values.get("filters", ()), "filters")
        )

        values["order_by"] = tuple(
            OrderBy.from_dict(item)
            for item in _sequence(values.get("order_by", ()), "order_by")
        )

        if values.get("time_range") is not None:
            values["time_range"] = TimeRange.from_dict(
                values["time_range"]
            )

        return cls(**values)

    @classmethod
    def from_json(cls, text):
        def reject_duplicate_keys(pairs):
            result = {}

            for key, value in pairs:
                if key in result:
                    raise ContractError("Duplicate JSON field")
                result[key] = value

            return result

        try:
            payload = json.loads(
                text,
                object_pairs_hook=reject_duplicate_keys,
            )
        except (json.JSONDecodeError, TypeError) as exc:
            raise ContractError("Invalid JSON") from exc

        return cls.from_dict(payload)


@dataclass(frozen=True)
class CompiledQuery(Contract):
    """Internal compiler output. Never accepted as agent input."""

    query: SemanticQuery
    sql: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    catalog_version: str = CONTRACT_VERSION

    def __post_init__(self):
        if not isinstance(self.query, SemanticQuery):
            raise ContractError("Missing semantic query")

        _nonempty(self.sql, "compiled SQL")
        _nonempty(self.catalog_version, "catalog_version")

        if not isinstance(self.parameters, Mapping):
            raise ContractError("Parameters must be a mapping")

        copied = {}

        for key, value in self.parameters.items():
            _identifier(key, "parameter name")

            if isinstance(value, (tuple, list)):
                copied[key] = tuple(
                    _scalar(item, allow_null=True)
                    for item in value
                )
            elif isinstance(value, (date, datetime)):
                copied[key] = value
            else:
                copied[key] = _scalar(value, allow_null=True)

        object.__setattr__(self, "parameters", copied)


@dataclass(frozen=True)
class RetrievalCandidate(Contract):
    """One ranked semantic fact candidate."""

    fact_id: str
    rank: int
    score: float | None = None

    def __post_init__(self):
        _identifier(self.fact_id, "candidate fact")
        _positive_int(self.rank, "rank")

        if self.score is not None:
            _finite_number(self.score, "retrieval score")


@dataclass(frozen=True)
class RetrievalTrace(Contract):
    """Evaluation metadata kept separate from query semantics."""

    method: str
    catalog_version: str
    catalog_size: int
    candidates: tuple[RetrievalCandidate, ...] = ()
    selected_fact: str | None = None
    latency_ms: float = 0.0
    input_tokens: int | None = None
    output_tokens: int | None = None
    retrieval_model: str | None = None
    reranker_model: str | None = None

    def __post_init__(self):
        _nonempty(self.method, "retrieval method")
        _nonempty(self.catalog_version, "catalog_version")
        _positive_int(self.catalog_size, "catalog_size")
        _duration(self.latency_ms, "retrieval latency")

        items = _sequence(self.candidates, "candidates")

        if len(items) > self.catalog_size:
            raise ContractError("Candidate count exceeds catalog size")

        if not all(isinstance(x, RetrievalCandidate) for x in items):
            raise ContractError("Invalid retrieval candidate")

        ids = [item.fact_id for item in items]
        ranks = [item.rank for item in items]

        if len(ids) != len(set(ids)):
            raise ContractError("Duplicate candidate fact")

        if ranks != list(range(1, len(items) + 1)):
            raise ContractError("Candidate ranks must be sequential")

        if self.selected_fact is not None:
            _identifier(self.selected_fact, "selected_fact")

        for name in ("input_tokens", "output_tokens"):
            value = getattr(self, name)

            if value is not None:
                _nonnegative_int(value, name)

        for name in ("retrieval_model", "reranker_model"):
            value = getattr(self, name)

            if value is not None:
                _nonempty(value, name)

        object.__setattr__(self, "candidates", items)

    @property
    def selected_in_candidates(self):
        if self.selected_fact is None:
            return None

        return any(
            candidate.fact_id == self.selected_fact
            for candidate in self.candidates
        )


@dataclass(frozen=True)
class QueryEvidence(Contract):
    """Internal evidence for reproducible result interpretation."""

    query_id: str
    dataset_version: str
    catalog_version: str
    counting_scope: str
    sql: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    control_query_ids: tuple[str, ...] = ()
    snapshot_date: date | None = None

    def __post_init__(self):
        for name in (
            "query_id",
            "dataset_version",
            "catalog_version",
            "counting_scope",
            "sql",
        ):
            _nonempty(getattr(self, name), name)

        if not isinstance(self.parameters, Mapping):
            raise ContractError("Evidence parameters must be a mapping")

        object.__setattr__(self, "parameters", dict(self.parameters))

        controls = _sequence(
            self.control_query_ids,
            "control_query_ids",
        )

        for item in controls:
            _nonempty(item, "control query ID")

        if len(set(controls)) != len(controls):
            raise ContractError("Duplicate control query IDs")

        if self.query_id in controls:
            raise ContractError("Control query must be independent")

        object.__setattr__(self, "control_query_ids", controls)

        if self.snapshot_date is not None:
            object.__setattr__(
                self,
                "snapshot_date",
                _iso_date(self.snapshot_date, "snapshot_date"),
            )


@dataclass(frozen=True)
class Diagnostic(Contract):
    code: DiagnosticCode
    message: str
    field: str | None = None

    def __post_init__(self):
        object.__setattr__(
            self,
            "code",
            _enum(DiagnosticCode, self.code, "diagnostic code"),
        )

        _nonempty(self.message, "diagnostic message")

        if self.field is not None:
            _identifier(self.field, "diagnostic field")


@dataclass(frozen=True)
class SemanticResult(Contract):
    """Structured result with independent execution and coverage status."""

    query: SemanticQuery
    execution_status: ExecutionStatus
    coverage_status: CoverageStatus = CoverageStatus.UNKNOWN
    answer_status: AnswerStatus = AnswerStatus.UNASSESSED
    rows: tuple[Mapping[str, Any], ...] = ()
    evidence: QueryEvidence | None = None
    diagnostics: tuple[Diagnostic, ...] = ()
    execution_ms: float = 0.0
    truncated: bool = False
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self):
        if not isinstance(self.query, SemanticQuery):
            raise ContractError("Invalid result query")

        if self.contract_version != CONTRACT_VERSION:
            raise ContractError("Unsupported result contract version")

        execution = _enum(
            ExecutionStatus,
            self.execution_status,
            "execution status",
        )

        coverage = _enum(
            CoverageStatus,
            self.coverage_status,
            "coverage status",
        )

        answer = _enum(
            AnswerStatus,
            self.answer_status,
            "answer status",
        )

        object.__setattr__(self, "execution_status", execution)
        object.__setattr__(self, "coverage_status", coverage)
        object.__setattr__(self, "answer_status", answer)

        _duration(self.execution_ms, "execution_ms")

        if type(self.truncated) is not bool:
            raise ContractError("truncated must be boolean")

        rows = _sequence(self.rows, "rows")
        diagnostics = _sequence(self.diagnostics, "diagnostics")

        if len(rows) > self.query.limit:
            raise ContractError("Returned rows exceed requested limit")

        expected_fields = (
            set(self.query.measures) | set(self.query.dimensions)
        )

        normalized_rows = []

        for row in rows:
            if not isinstance(row, Mapping):
                raise ContractError("Result rows must be mappings")

            if set(row) != expected_fields:
                raise ContractError("Unexpected result columns")

            normalized = {}

            for key, value in row.items():
                if isinstance(value, (date, datetime)):
                    normalized[key] = value
                else:
                    normalized[key] = _scalar(value, allow_null=True)

            normalized_rows.append(normalized)

        if not all(isinstance(item, Diagnostic) for item in diagnostics):
            raise ContractError("Invalid diagnostic object")

        object.__setattr__(self, "rows", tuple(normalized_rows))
        object.__setattr__(self, "diagnostics", diagnostics)

        if self.evidence is not None:
            if not isinstance(self.evidence, QueryEvidence):
                raise ContractError("Invalid query evidence")

        if execution != ExecutionStatus.SUCCESS and rows:
            raise ContractError("Failed execution cannot contain result rows")

        answered_states = {
            AnswerStatus.ANSWERED,
            AnswerStatus.VERIFIED_ZERO,
            AnswerStatus.PARTIAL,
        }

        if answer in answered_states:
            if execution != ExecutionStatus.SUCCESS:
                raise ContractError("Answer requires successful execution")

            if self.evidence is None:
                raise ContractError("Answer requires query evidence")

        if answer == AnswerStatus.ANSWERED:
            if not rows:
                raise ContractError("Answered result cannot be empty")

            if coverage not in (
                CoverageStatus.COMPLETE,
                CoverageStatus.NOT_APPLICABLE,
            ):
                raise ContractError("Answer requires adequate coverage")

            if self.truncated:
                raise ContractError("Truncated results cannot be complete")

            if self.is_zero_scalar:
                raise ContractError("Zero requires explicit verification")

        if answer == AnswerStatus.VERIFIED_ZERO:
            if coverage != CoverageStatus.COMPLETE:
                raise ContractError("Verified zero requires complete coverage")

            if self.truncated:
                raise ContractError("Truncated results cannot verify zero")

            if not self.evidence.control_query_ids:
                raise ContractError("Verified zero requires a control query")

            if not self.is_zero_scalar:
                raise ContractError("Expected one numeric zero result")

        if answer == AnswerStatus.PARTIAL:
            if coverage != CoverageStatus.PARTIAL and not self.truncated:
                raise ContractError("Partial answer requires partial evidence")

            if not rows:
                raise ContractError("Partial answer requires returned data")

        if answer == AnswerStatus.INSUFFICIENT_DATA:
            if execution not in (
                ExecutionStatus.SUCCESS,
                ExecutionStatus.NOT_EXECUTED,
            ):
                raise ContractError("Execution failure is not missing data")

            if coverage == CoverageStatus.COMPLETE:
                raise ContractError("Complete coverage contradicts missing data")

        if answer == AnswerStatus.PERMISSION_DENIED:
            if execution != ExecutionStatus.PERMISSION_DENIED:
                raise ContractError("Permission status mismatch")

        if answer == AnswerStatus.ERROR:
            if execution in (
                ExecutionStatus.SUCCESS,
                ExecutionStatus.NOT_EXECUTED,
                ExecutionStatus.PERMISSION_DENIED,
            ):
                raise ContractError("Invalid error classification")

    @property
    def row_count(self) -> int:
        return len(self.rows)

    @property
    def is_empty(self) -> bool:
        return self.row_count == 0

    @property
    def is_zero_scalar(self) -> bool:
        if self.query.dimensions:
            return False

        if len(self.query.measures) != 1 or self.row_count != 1:
            return False

        value = self.rows[0][self.query.measures[0]]

        return type(value) in (int, float) and value == 0

    def to_dict(self):
        output = super().to_dict()
        output["row_count"] = self.row_count
        output["is_empty"] = self.is_empty
        output["is_zero_scalar"] = self.is_zero_scalar
        return output
