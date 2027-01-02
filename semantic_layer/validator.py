"""Validate structured semantic queries before SQL compilation."""

from __future__ import annotations

import math
import re
import unicodedata

from calendar import monthrange
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone
from enum import Enum

from .catalog_loader import (
    CatalogError,
    SemanticCatalog,
    load_catalog,
)
from .models import (
    SemanticQuery,
    FilterOperator,
)


# Use the same comparison rules before conflict / IN checks and in SQL.
CASE_INSENSITIVE_FIELDS = frozenset({"vendor", "product", "hostname", "pnl_id"})


class ValidationCode(str, Enum):
    INVALID_QUERY = "INVALID_QUERY"
    CONTRACT_VERSION = "CONTRACT_VERSION"
    UNKNOWN_FACT = "UNKNOWN_FACT"
    INVALID_MEASURE = "INVALID_MEASURE"
    INVALID_DIMENSION = "INVALID_DIMENSION"
    INVALID_OPERATOR = "INVALID_OPERATOR"
    INVALID_VALUE = "INVALID_VALUE"
    INVALID_NULL = "INVALID_NULL"
    OUT_OF_RANGE = "OUT_OF_RANGE"
    AMBIGUOUS_VALUE = "AMBIGUOUS_VALUE"
    INVALID_TIME = "INVALID_TIME"
    TIME_SCOPE_REQUIRED = "TIME_SCOPE_REQUIRED"
    SNAPSHOT_SCOPE_REQUIRED = "SNAPSHOT_SCOPE_REQUIRED"
    CONFLICTING_FILTERS = "CONFLICTING_FILTERS"
    INVALID_ORDER = "INVALID_ORDER"
    INVALID_LIMIT = "INVALID_LIMIT"
    INVALID_JOIN = "INVALID_JOIN"


class SemanticValidationError(ValueError):
    """A structured query failed a semantic rule."""

    def __init__(self, code, message, *, field=None):
        self.code = ValidationCode(code)
        self.field = field
        self.message = message
        super().__init__(f"{self.code.value}: {message}")

    def to_dict(self):
        return {
            "code": self.code.value,
            "message": self.message,
            "field": self.field,
            "requires_clarification": isinstance(
                self,
                ClarificationRequired,
            ),
        }


class ClarificationRequired(SemanticValidationError):
    """The question needs a more precise semantic scope."""


@dataclass(frozen=True, slots=True)
class NormalizationRecord:
    dimension: str
    original_operator: str
    normalized_operator: str
    original_value: object
    normalized_value: object


@dataclass(frozen=True, slots=True)
class ValidatedQuery:
    query: SemanticQuery
    catalog_version: str
    catalog_fingerprint: str
    join_paths: tuple[tuple[str, ...], ...]
    normalizations: tuple[NormalizationRecord, ...]
    coverage_check_required: bool
    warnings: tuple[str, ...]


def _fail(code, message, field=None):
    raise SemanticValidationError(
        code,
        message,
        field=field,
    )


def _clarify(code, message, field=None):
    raise ClarificationRequired(
        code,
        message,
        field=field,
    )


def _text(value):
    return " ".join(
        unicodedata.normalize("NFC", str(value))
        .strip()
        .casefold()
        .split()
    )


def _enum_value(value):
    return value.value if isinstance(value, Enum) else value


def _date(value):
    if isinstance(value, datetime):
        _fail(
            ValidationCode.INVALID_TIME,
            "Expected a date without a timestamp",
        )

    if type(value) is date:
        return value

    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}", value
    ):
        _fail(
            ValidationCode.INVALID_TIME,
            "Expected YYYY-MM-DD",
        )

    try:
        return date.fromisoformat(value)
    except ValueError:
        _fail(
            ValidationCode.INVALID_TIME,
            "Invalid calendar date",
        )


def _datetime(value):
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        try:
            result = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError:
            _fail(
                ValidationCode.INVALID_TIME,
                "Invalid ISO-8601 timestamp",
            )
    else:
        _fail(
            ValidationCode.INVALID_TIME,
            "Expected a timezone-aware timestamp",
        )

    if result.tzinfo is None or result.utcoffset() is None:
        _fail(
            ValidationCode.INVALID_TIME,
            "Timestamp must include a timezone",
        )

    return result.astimezone(timezone.utc).isoformat()


def _month_end(value):
    return value.day == monthrange(
        value.year,
        value.month,
    )[1]


def _snapshot_count(start, end):
    first = start.replace(
        day=monthrange(start.year, start.month)[1]
    )

    if first >= end:
        return 0

    months = (
        (end.year - start.year) * 12
        + end.month
        - start.month
    )

    return months


def _alias_map(binding):
    aliases = {}

    for canonical, synonyms in (
        binding.get("value_aliases") or {}
    ).items():
        target = canonical

        if binding["logical_type"] == "boolean":
            token = _text(canonical)

            if token not in {"true", "false"}:
                _fail(
                    ValidationCode.INVALID_VALUE,
                    "Invalid boolean alias configuration",
                )

            target = token == "true"

        if isinstance(synonyms, str):
            synonyms = (synonyms,)

        for value in (canonical, *synonyms):
            key = _text(value)

            if key in aliases and aliases[key] != target:
                _clarify(
                    ValidationCode.AMBIGUOUS_VALUE,
                    "Alias maps to multiple canonical values",
                )

            aliases[key] = target

    return aliases


def _scalar(binding, value, dimension):
    kind = binding["logical_type"]

    if value is None:
        _fail(
            ValidationCode.INVALID_NULL,
            "Use is_null or is_not_null for missing values",
            dimension,
        )

    if isinstance(value, str):
        token = _text(value)

        if not token:
            _fail(
                ValidationCode.INVALID_VALUE,
                "Empty filter value",
                dimension,
            )

        ambiguous = {
            _text(x)
            for x in binding.get("ambiguous_terms", ())
        }

        if token in ambiguous:
            _clarify(
                ValidationCode.AMBIGUOUS_VALUE,
                f"Ambiguous value for {dimension}",
                dimension,
            )

        aliases = _alias_map(binding)

        if token in aliases:
            value = aliases[token]

    if kind == "boolean":
        if type(value) is not bool:
            _fail(
                ValidationCode.INVALID_VALUE,
                "Expected a boolean or a declared boolean alias",
                dimension,
            )

        return value

    if kind in {"float", "integer"}:
        if type(value) not in {int, float}:
            _fail(
                ValidationCode.INVALID_VALUE,
                "Expected a numeric value",
                dimension,
            )

        if kind == "integer" and type(value) is not int:
            _fail(
                ValidationCode.INVALID_VALUE,
                "Expected an integer",
                dimension,
            )

        if isinstance(value, float) and not math.isfinite(value):
            _fail(
                ValidationCode.INVALID_VALUE,
                "Expected a finite number",
                dimension,
            )

        bounds = binding.get("bounds") or {}

        if (
            ("min" in bounds and value < bounds["min"])
            or ("max" in bounds and value > bounds["max"])
        ):
            _fail(
                ValidationCode.OUT_OF_RANGE,
                f"Value outside declared bounds for {dimension}",
                dimension,
            )

        return value

    if kind == "date":
        return _date(value).isoformat()

    if kind == "datetime":
        return _datetime(value)

    if kind != "string" or not isinstance(value, str):
        _fail(
            ValidationCode.INVALID_VALUE,
            "Expected a string value",
            dimension,
        )

    if dimension in CASE_INSENSITIVE_FIELDS and binding.get("value_mode") == "open":
        value = value.strip().lower()

    if binding.get("normalization") == "uppercase":
        value = value.strip().upper()

    if binding.get("value_mode") == "enum":
        allowed = binding.get("allowed_values", ())

        if value not in allowed:
            matches = [
                item for item in allowed
                if _text(item) == _text(value)
            ]

            if len(matches) != 1:
                _fail(
                    ValidationCode.INVALID_VALUE,
                    f"Unsupported value for {dimension}",
                    dimension,
                )

            value = matches[0]

    pattern = binding.get("pattern")

    if pattern and not re.fullmatch(pattern, value):
        _fail(
            ValidationCode.INVALID_VALUE,
            f"Invalid format for {dimension}",
            dimension,
        )

    return value


def normalize_filter_value(binding, operator, value, dimension):
    """Normalize a value within its fact-specific dimension binding."""

    operator = _enum_value(operator)

    if not binding.get("filterable"):
        _fail(
            ValidationCode.INVALID_DIMENSION,
            f"Filtering is disabled for {dimension}",
            dimension,
        )

    if operator not in binding["allowed_operators"]:
        _fail(
            ValidationCode.INVALID_OPERATOR,
            f"Operator {operator!r} is not permitted for {dimension}",
            dimension,
        )

    if operator in {"is_null", "is_not_null"}:
        if not binding.get("nullable") or value is not None:
            _fail(
                ValidationCode.INVALID_NULL,
                "Invalid NULL predicate",
                dimension,
            )

        return operator, None

    compound = {
        _text(term): tuple(values)
        for term, values in (
            binding.get("compound_terms") or {}
        ).items()
    }

    if operator in {"in", "not_in"}:
        if not isinstance(value, (list, tuple)) or not value:
            _fail(
                ValidationCode.INVALID_VALUE,
                "IN requires a non-empty sequence",
                dimension,
            )

        normalized = []

        for item in value:
            values = (
                compound.get(_text(item), (item,))
                if isinstance(item, str)
                else (item,)
            )

            for raw in values:
                result = _scalar(binding, raw, dimension)

                if result not in normalized:
                    normalized.append(result)

        return operator, tuple(normalized)

    if isinstance(value, (list, tuple, dict)):
        _fail(
            ValidationCode.INVALID_VALUE,
            "Scalar operator requires a scalar value",
            dimension,
        )

    if isinstance(value, str) and _text(value) in compound:
        if operator not in {"eq", "ne"}:
            _fail(
                ValidationCode.INVALID_OPERATOR,
                "Compound values require equality or membership",
                dimension,
            )

        expanded = "in" if operator == "eq" else "not_in"

        if expanded not in binding["allowed_operators"]:
            _fail(
                ValidationCode.INVALID_OPERATOR,
                "Compound expansion is not permitted",
                dimension,
            )

        return expanded, tuple(
            _scalar(binding, item, dimension)
            for item in compound[_text(value)]
        )

    return operator, _scalar(binding, value, dimension)


def _check_conflicts(filters):
    groups = {}

    for item in filters:
        groups.setdefault(item.dimension, []).append(item)

    for did, items in groups.items():
        allowed = None
        excluded = set()
        null_only = False
        non_null = False
        lower = None
        upper = None

        for item in items:
            op = _enum_value(item.operator)
            value = item.value

            if op == "is_null":
                null_only = True
                continue

            non_null = True

            if op in {"eq", "in"}:
                values = {value} if op == "eq" else set(value)

                allowed = (
                    values if allowed is None
                    else allowed.intersection(values)
                )

            elif op == "ne":
                excluded.add(value)

            elif op == "not_in":
                excluded.update(value)

            elif op in {"gt", "gte"}:
                candidate = (value, op == "gt")

                if lower is None or candidate > lower:
                    lower = candidate

            elif op in {"lt", "lte"}:
                candidate = (value, op == "lt")

                if (
                    upper is None
                    or value < upper[0]
                    or (value == upper[0] and candidate[1])
                ):
                    upper = candidate

        def inside(v):
            if lower is not None:
                if v < lower[0] or (v == lower[0] and lower[1]):
                    return False

            if upper is not None:
                if v > upper[0] or (v == upper[0] and upper[1]):
                    return False

            return True

        conflict = null_only and non_null

        if allowed is not None:
            conflict = conflict or not any(
                v not in excluded and inside(v)
                for v in allowed
            )

        if lower is not None and upper is not None:
            conflict = conflict or (
                lower[0] > upper[0]
                or (
                    lower[0] == upper[0]
                    and (lower[1] or upper[1])
                )
            )

        if conflict:
            _fail(
                ValidationCode.CONFLICTING_FILTERS,
                f"Contradictory filters for {did}",
                did,
            )


class SemanticQueryValidator:
    """Validate catalog compatibility without compiling or running SQL."""

    def __init__(self, catalog=None, *, max_limit=1000):
        self.catalog = (
            catalog if catalog is not None
            else load_catalog()
        )

        if not isinstance(self.catalog, SemanticCatalog):
            raise TypeError("Expected SemanticCatalog")

        if type(max_limit) is not int or not 1 <= max_limit <= 1000:
            raise ValueError("max_limit must be between 1 and 1000")

        self.max_limit = max_limit

    def _dimension(self, fid, did):
        try:
            return self.catalog.get_dimension_binding(fid, did)
        except CatalogError as exc:
            raise SemanticValidationError(
                ValidationCode.INVALID_DIMENSION,
                str(exc),
                field=did,
            ) from exc

    def _time_scope(self, query, fact, filters, measures):
        span = query.time_range
        coverage = fact.get("coverage", {})
        snapshot = coverage.get("date_dimension")
        monthly = fact.get("temporal_scope") == "monthly_snapshot"

        start = None
        end = None

        if span is not None:
            did = span.dimension
            binding = self._dimension(query.fact, did)

            if (
                did not in fact.get("time_dimensions", ())
                or binding["logical_type"] not in {"date", "datetime"}
                or not binding.get("filterable")
            ):
                _fail(
                    ValidationCode.INVALID_TIME,
                    f"Invalid time dimension: {did}",
                    did,
                )

            start = _date(span.start)
            end = _date(span.end_exclusive)

            if start >= end:
                _fail(
                    ValidationCode.INVALID_TIME,
                    "Time range must have start < end_exclusive",
                    did,
                )

            # A single month-end snapshot is already at the requested grain.
            if (span.grain is not None and did not in query.dimensions
                    and not (monthly and did == snapshot)):
                _fail(ValidationCode.INVALID_TIME,
                      f"Thêm {did} vào dimensions để nhóm theo {_enum_value(span.grain)}, "
                      "hoặc bỏ grain nếu chỉ cần tổng.", did)

            if monthly and did == snapshot:
                grain = _enum_value(getattr(span, "grain", None))
                allowed_grains = coverage.get("allowed_grains", ())

                if grain is not None and allowed_grains and grain not in allowed_grains:
                    _fail(
                        ValidationCode.INVALID_TIME,
                        "Snapshot grouping must use an approved grain",
                        did,
                    )

            for item in filters:
                if item.dimension != did:
                    continue

                if binding["logical_type"] != "date":
                    continue

                op = _enum_value(item.operator)

                if op == "eq":
                    selected = _date(item.value)

                    if not start <= selected < end:
                        _fail(
                            ValidationCode.CONFLICTING_FILTERS,
                            "Date filter lies outside the time range",
                            did,
                        )

        if not monthly:
            return

        grouped = snapshot in query.dimensions
        snapshot_range = span is not None and span.dimension == snapshot

        selected_dates = []

        for item in filters:
            if item.dimension != snapshot:
                continue

            if _enum_value(item.operator) == "eq":
                selected = _date(item.value)

                if not _month_end(selected):
                    _fail(
                        ValidationCode.INVALID_TIME,
                        "Ticket snapshots require a month-end date",
                        snapshot,
                    )

                selected_dates.append(selected)

        explicit = bool(selected_dates) or snapshot_range

        policies = {
            binding.get("time_scope_policy")
            for binding in measures
        }

        if (
            "explicit_snapshot_scope" in policies
            and not explicit
        ):
            _clarify(
                ValidationCode.TIME_SCOPE_REQUIRED,
                "Specify a snapshot date or snapshot time range",
                snapshot,
            )

        if coverage.get("requires_time_scope") and not explicit and not grouped:
            _clarify(
                ValidationCode.TIME_SCOPE_REQUIRED,
                "Specify a month or group by snapshot_date",
                snapshot,
            )

        if (
            "single_snapshot_or_group_by_snapshot" in policies
            and not grouped
            and not selected_dates
        ):
            if not snapshot_range or _snapshot_count(start, end) != 1:
                _clarify(
                    ValidationCode.SNAPSHOT_SCOPE_REQUIRED,
                    "Select one month-end snapshot or group by snapshot_date",
                    snapshot,
                )

    def validate(self, query):
        if not isinstance(query, SemanticQuery):
            _fail(
                ValidationCode.INVALID_QUERY,
                "Expected a SemanticQuery instance",
            )

        if getattr(query, "contract_version", None) != self.catalog.contract_version:
            _fail(
                ValidationCode.CONTRACT_VERSION,
                "Query and catalog contract versions differ",
            )

        try:
            fact = self.catalog.get_fact(query.fact)
        except CatalogError as exc:
            raise SemanticValidationError(
                ValidationCode.UNKNOWN_FACT,
                str(exc),
                field="fact",
            ) from exc

        if not query.measures and not query.dimensions:
            _fail(
                ValidationCode.INVALID_QUERY,
                "At least one measure or dimension is required",
            )

        if (
            type(query.limit) is not int
            or not 1 <= query.limit <= self.max_limit
        ):
            _fail(
                ValidationCode.INVALID_LIMIT,
                "Query limit exceeds configured bounds",
                "limit",
            )

        measure_bindings = []

        for mid in query.measures:
            try:
                measure_bindings.append(
                    self.catalog.get_measure_binding(
                        query.fact,
                        mid,
                    )
                )
            except CatalogError as exc:
                raise SemanticValidationError(
                    ValidationCode.INVALID_MEASURE,
                    str(exc),
                    field=mid,
                ) from exc

        if len(set(query.measures)) != len(query.measures):
            _fail(
                ValidationCode.INVALID_MEASURE,
                "Duplicate measure identifiers",
            )

        if len(set(query.dimensions)) != len(query.dimensions):
            _fail(
                ValidationCode.INVALID_DIMENSION,
                "Duplicate dimension identifiers",
            )

        paths = []

        def register_path(did):
            try:
                path = self.catalog.get_join_path(
                    query.fact,
                    did,
                )
            except CatalogError as exc:
                raise SemanticValidationError(
                    ValidationCode.INVALID_JOIN,
                    str(exc),
                    field=did,
                ) from exc

            if path and path not in paths:
                paths.append(path)

        for did in query.dimensions:
            binding = self._dimension(query.fact, did)

            if not binding.get("selectable"):
                _fail(
                    ValidationCode.INVALID_DIMENSION,
                    f"Dimension cannot be selected: {did}",
                    did,
                )

            if query.measures and not binding.get("groupable"):
                _fail(
                    ValidationCode.INVALID_DIMENSION,
                    f"Dimension cannot be grouped: {did}",
                    did,
                )

            register_path(did)

        normalized_filters = []
        records = []

        for item in query.filters:
            binding = self._dimension(
                query.fact,
                item.dimension,
            )

            register_path(item.dimension)

            original_operator = _enum_value(item.operator)

            operator, value = normalize_filter_value(
                binding,
                original_operator,
                item.value,
                item.dimension,
            )

            if operator != original_operator or value != item.value:
                records.append(
                    NormalizationRecord(
                        dimension=item.dimension,
                        original_operator=original_operator,
                        normalized_operator=operator,
                        original_value=item.value,
                        normalized_value=value,
                    )
                )

            normalized_filters.append(
                replace(
                    item,
                    operator=FilterOperator(operator),
                    value=value,
                )
            )

        _check_conflicts(normalized_filters)

        self._time_scope(
            query,
            fact,
            normalized_filters,
            measure_bindings,
        )

        outputs = set(query.measures) | set(query.dimensions)
        ordered = set()

        for item in query.order_by:
            if item.field not in outputs or item.field in ordered:
                _fail(
                    ValidationCode.INVALID_ORDER,
                    "Order field must be a unique selected output",
                    item.field,
                )

            if _enum_value(item.direction) not in {"asc", "desc"}:
                _fail(
                    ValidationCode.INVALID_ORDER,
                    "Invalid sort direction",
                    item.field,
                )

            ordered.add(item.field)

        warnings = []

        if fact.get("temporal_scope") == "final_recorded_state":
            warnings.append("FINAL_RECORDED_STATE")

        if any(
            self._dimension(query.fact, item.dimension).get("nullable")
            for item in normalized_filters
        ):
            warnings.append("NULLABLE_FILTER_SCOPE")

        normalized = replace(
            query,
            filters=tuple(normalized_filters),
        )

        return ValidatedQuery(
            query=normalized,
            catalog_version=self.catalog.catalog_version,
            catalog_fingerprint=self.catalog.fingerprint,
            join_paths=tuple(paths),
            normalizations=tuple(records),
            coverage_check_required=bool(
                fact.get("coverage", {}).get(
                    "zero_requires_control",
                    True,
                )
            ),
            warnings=tuple(warnings),
        )


def validate_query(query, catalog=None, *, max_limit=1000):
    """Validate and normalize a query against a semantic catalog."""

    return SemanticQueryValidator(
        catalog,
        max_limit=max_limit,
    ).validate(query)
