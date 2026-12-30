"""Compile validated semantic queries into parameterized ClickHouse SQL."""

from __future__ import annotations

import re

from datetime import date, datetime, timezone
from enum import Enum

from .catalog_loader import SemanticCatalog, load_catalog
from .models import CompiledQuery
from .validator import (
    SemanticQueryValidator,
    ValidatedQuery,
    normalize_filter_value,
    CASE_INSENSITIVE_FIELDS,
)


class CompilationError(ValueError):
    """A validated semantic operation cannot be compiled safely."""


_IDENTIFIER = re.compile(r"[a-z][a-z0-9_]*")

_TYPES = {
    "string": "String",
    "boolean": "Bool",
    "integer": "Int64",
    "float": "Float64",
    "date": "Date",
    "datetime": "DateTime64(6, 'UTC')",
}

_COMPARISONS = {
    "eq": "=",
    "ne": "!=",
    "gt": ">",
    "gte": ">=",
    "lt": "<",
    "lte": "<=",
}

_GRAINS = {
    "day": "toStartOfDay",
    "week": "toMonday",
    "month": "toStartOfMonth",
    "quarter": "toStartOfQuarter",
    "year": "toStartOfYear",
}


def _id(value):
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise CompilationError(f"Invalid SQL identifier: {value!r}")

    return f"`{value}`"


def _value(value):
    return value.value if isinstance(value, Enum) else value


def _path(binding):
    path = binding.get("join_path") or ()

    return (path,) if isinstance(path, str) else tuple(path)


class _Builder:
    """Keep compilation state local to a single query."""

    def __init__(self, catalog, validated):
        self.catalog = catalog
        self.validated = validated
        self.query = validated.query
        self.fact = self.query.fact
        self.parameters = {}
        self.aliases = {(): "t0"}
        self.joins = []
        self.active_measures = set()

    def parameter(self, value, logical_type):
        if logical_type not in _TYPES:
            raise CompilationError(
                f"Unsupported parameter type: {logical_type}"
            )

        if value is None:
            raise CompilationError(
                "NULL requires an explicit NULL predicate"
            )

        if logical_type == "datetime":
            if isinstance(value, date) and not isinstance(value, datetime):
                value = datetime.combine(
                    value,
                    datetime.min.time(),
                    tzinfo=timezone.utc,
                )

            if isinstance(value, str):
                value = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )

            if not isinstance(value, datetime) or value.tzinfo is None:
                raise CompilationError("Timezone-aware datetime required")

            value = value.astimezone(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            )

        elif logical_type == "date" and isinstance(value, date):
            value = value.isoformat()

        key = f"p{len(self.parameters)}"
        self.parameters[key] = value

        return "{" + key + ":" + _TYPES[logical_type] + "}"

    def table(self, fid):
        return (
            _id(self.catalog.database)
            + "."
            + _id(self.catalog.get_source(fid))
        )

    def ensure_join(self, path):
        prefix = ()

        for rid in path:
            current = prefix + (rid,)

            if current not in self.aliases:
                relationship = self.catalog.get_relationship(rid)

                if (
                    relationship["cardinality"]
                    not in {"many_to_one", "one_to_one"}
                    or relationship["join_type"] != "left"
                    or relationship.get("allow_fanout")
                    or relationship.get("allow_reverse")
                    or relationship.get("historical_leakage_guard")
                ):
                    raise CompilationError("Unsafe JOIN relationship")

                left = self.aliases[prefix]
                right = f"t{len(self.aliases)}"

                self.aliases[current] = right

                source = self.table(relationship["to_fact"])
                left_key = _id(relationship["from_column"])
                right_key = _id(relationship["to_column"])

                condition = (
                    f"{left}.{left_key} = {right}.{right_key}"
                )

                if prefix:
                    condition += f" AND ifNull({left}._matched, 0) = 1"

                self.joins.append(
                    "ALL LEFT JOIN "
                    f"(SELECT *, toUInt8(1) AS _matched FROM {source}) "
                    f"AS {right} ON {condition}"
                )

            prefix = current

        return self.aliases[prefix]

    def column(self, did):
        binding = self.catalog.get_dimension_binding(
            self.fact,
            did,
        )

        path = self.catalog.get_join_path(self.fact, did)

        if path != _path(binding):
            raise CompilationError("Inconsistent JOIN path")

        alias = self.ensure_join(path)
        column = f"{alias}.{_id(binding['column'])}"

        if path:
            return (
                f"if(ifNull({alias}._matched, 0) = 1, "
                f"{column}, NULL)"
            )

        return column

    def dimension(self, did):
        expression = self.column(did)
        span = self.query.time_range

        if (
            span is not None
            and span.dimension == did
            and span.grain is not None
        ):
            grain = _value(span.grain)

            if grain not in _GRAINS:
                raise CompilationError("Unsupported time grain")

            fact = self.catalog.get_fact(self.fact)

            if (
                fact.get("temporal_scope") == "monthly_snapshot"
                and grain == "month"
                and did == fact.get("default_time_dimension")
            ):
                return expression

            if grain == "day":
                return f"toDate({expression})"

            return f"{_GRAINS[grain]}({expression})"

        return expression

    def predicate(self, did, operator, value=None):
        binding = self.catalog.get_dimension_binding(
            self.fact,
            did,
        )

        operator, value = normalize_filter_value(
            binding,
            _value(operator),
            value,
            did,
        )

        column = self.column(did)
        kind = binding["logical_type"]

        # Keep original values in projections, grouping and JOIN keys.
        if did in CASE_INSENSITIVE_FIELDS and binding.get("value_mode") == "open":
            column = f"lowerUTF8({column})"

        if operator == "is_null":
            return f"isNull({column})"

        if operator == "is_not_null":
            return f"isNotNull({column})"

        if operator in _COMPARISONS:
            parameter = self.parameter(value, kind)

            return (
                f"{column} "
                f"{_COMPARISONS[operator]} "
                f"{parameter}"
            )

        if operator in {"in", "not_in"}:
            values = ", ".join(
                self.parameter(item, kind)
                for item in value
            )

            membership = "IN" if operator == "in" else "NOT IN"

            expression = f"{column} {membership} ({values})"

            if binding.get("nullable") or _path(binding):
                expression = (
                    f"isNotNull({column}) AND ({expression})"
                )

            return expression

        if operator == "contains":
            parameter = self.parameter(value, "string")

            return f"positionUTF8({column}, {parameter}) > 0"

        raise CompilationError(
            f"Unsupported filter operator: {operator}"
        )

    def measure(self, mid):
        if mid in self.active_measures:
            raise CompilationError("Cyclic measure dependency")

        self.active_measures.add(mid)

        try:
            return self._measure(mid)
        finally:
            self.active_measures.remove(mid)

    def _measure(self, mid):
        binding = self.catalog.get_measure_binding(
            self.fact,
            mid,
        )

        aggregation = binding["aggregation"]

        conditions = [
            self.predicate(
                item["dimension"],
                item["operator"],
                item.get("value"),
            )
            for item in binding.get("filters", ())
        ]

        condition = " AND ".join(
            f"({item})" for item in conditions
        )

        if aggregation == "count_rows":
            if condition:
                return f"countIf({condition})"

            return "count()"

        if aggregation == "count_distinct":
            column = self.column(binding["column"])

            if condition:
                return f"uniqExactIf({column}, {condition})"

            return f"uniqExact({column})"

        if aggregation in {"avg", "max"}:
            column = self.column(binding["column"])
            function = {
                "avg": "avgOrNull",
                "max": "maxOrNull",
            }[aggregation]

            if condition:
                return f"{function}If({column}, {condition})"

            return f"{function}({column})"

        if aggregation == "avg_duration_hours":
            start = self.column(binding["start_column"])
            end = self.column(binding["end_column"])

            required = [
                f"isNotNull({start})",
                f"isNotNull({end})",
            ]

            if binding.get("exclude_negative"):
                required.append(f"{end} >= {start}")

            if condition:
                required.append(f"({condition})")

            duration = (
                f"dateDiff('microsecond', {start}, {end}) "
                "/ 3600000000.0"
            )

            return (
                f"avgOrNullIf({duration}, "
                + " AND ".join(required)
                + ")"
            )

        if aggregation == "ratio":
            if conditions:
                raise CompilationError(
                    "Filtered ratio requires explicit component semantics"
                )

            numerator = binding["numerator"]
            denominator = binding["denominator"]

            if not isinstance(numerator, str) or not isinstance(denominator, str):
                raise CompilationError("Invalid ratio component")

            top = self.measure(numerator)
            bottom = self.measure(denominator)

            return f"toFloat64({top}) / nullIf({bottom}, 0)"

        raise CompilationError(
            f"Unsupported aggregation: {aggregation}"
        )

    def build(self):
        query = self.query

        dimensions = [
            (did, self.dimension(did))
            for did in query.dimensions
        ]

        projections = [
            f"{expression} AS {_id(did)}"
            for did, expression in dimensions
        ]

        for mid in query.measures:
            projections.append(
                f"{self.measure(mid)} AS {_id(mid)}"
            )

        if not projections:
            raise CompilationError("Empty projection")

        predicates = [
            self.predicate(
                item.dimension,
                item.operator,
                item.value,
            )
            for item in query.filters
        ]

        if query.time_range is not None:
            span = query.time_range

            column = self.column(span.dimension)

            binding = self.catalog.get_dimension_binding(
                self.fact, span.dimension
            )

            logical = binding["logical_type"]

            start = self.parameter(span.start, logical)
            end = self.parameter(span.end_exclusive, logical)

            predicates.extend([
                f"{column} >= {start}",
                f"{column} < {end}",
            ])

        select = "SELECT" if query.measures else "SELECT DISTINCT"

        lines = [
            select,
            "    " + ",\n    ".join(projections),
            f"FROM {self.table(self.fact)} AS t0",
            *self.joins,
        ]

        if predicates:
            lines.append(
                "WHERE "
                + "\n  AND ".join(
                    f"({item})" for item in predicates
                )
            )

        if dimensions and query.measures:
            lines.append(
                "GROUP BY "
                + ", ".join(
                    expression for _, expression in dimensions
                )
            )

        if query.order_by:
            ordering = []

            for item in query.order_by:
                direction = _value(item.direction)

                if direction not in {"asc", "desc"}:
                    raise CompilationError("Invalid ordering direction")

                ordering.append(
                    f"{_id(item.field)} {direction.upper()}"
                )

            lines.append("ORDER BY " + ", ".join(ordering))

        limit_key = f"p{len(self.parameters)}"
        self.parameters[limit_key] = query.limit

        lines.append("LIMIT {" + limit_key + ":UInt64}")

        return CompiledQuery(
            query=query,
            sql="\n".join(lines),
            parameters=self.parameters,
            catalog_version=self.catalog.catalog_version,
        )


class SemanticSQLCompiler:
    """Generate ClickHouse SQL from a validated semantic query."""

    def __init__(self, catalog=None):
        self.catalog = catalog if catalog is not None else load_catalog()

        if not isinstance(self.catalog, SemanticCatalog):
            raise TypeError("Expected SemanticCatalog")

        self.validator = SemanticQueryValidator(self.catalog)

    def value_probes(self, validated):
        """Check each literal in its reference domain, independently of other filters."""
        domains = {"pnl_id": "business_units", "hostname": "assets",
                   "vendor": "known_exploited", "product": "known_exploited"}
        groups = {}
        for item in validated.query.filters:
            did = item.dimension
            op = _value(item.operator)
            if did not in domains or op not in {"eq", "ne", "in", "not_in", "contains"}:
                continue
            values = item.value if op in {"in", "not_in"} else (item.value,)
            for value in values:
                groups.setdefault(did, {})[("contains" if op == "contains" else "eq", value)] = None

        for did, terms in groups.items():
            domain = domains[did]
            binding = self.catalog.get_dimension_binding(domain, did)
            if _path(binding) or binding["logical_type"] != "string" or not binding.get("filterable"):
                raise CompilationError("Invalid reference binding")
            builder = _Builder(self.catalog, validated)
            table = builder.table(domain)
            col = "lowerUTF8(" + _id(binding["column"]) + ")"
            keys = list(terms)
            # Keep URL-bound parameters small even for long Unicode literals.
            while keys:
                params, clauses, size = {}, [], 0
                while keys and len(params) < 64:
                    op, value = keys[0]
                    cost = len(value.encode("utf-8")) * 3 + 32
                    if params and size + cost > 12000:
                        break
                    keys.pop(0)
                    size += cost
                    idx = len(params)
                    params[f"p{idx}"] = value
                    param = "{p" + str(idx) + ":String}"
                    expr = (f"positionUTF8({col}, {param}) > 0" if op == "contains"
                            else f"{col} = {param}")
                    clauses.append(f"toUInt8(countIf({expr}) > 0) AS v{idx}")
                sql = "SELECT count() AS total, " + ", ".join(clauses) + " FROM " + table
                yield did, sql, params

    def compile(self, validated):
        if not isinstance(validated, ValidatedQuery):
            raise CompilationError("ValidatedQuery is required")

        if validated.catalog_fingerprint != self.catalog.fingerprint:
            raise CompilationError("Catalog fingerprint mismatch")

        if validated.catalog_version != self.catalog.catalog_version:
            raise CompilationError("Catalog version mismatch")

        checked = self.validator.validate(validated.query)

        if (
            checked.query != validated.query
            or checked.join_paths != validated.join_paths
        ):
            raise CompilationError(
                "Validated query metadata is inconsistent"
            )

        return _Builder(self.catalog, checked).build()


def compile_query(validated, catalog=None):
    """Compile without executing SQL."""
    return SemanticSQLCompiler(catalog).compile(validated)
