"""Semantic validator tests using the frozen local catalog."""

from datetime import date
from enum import Enum

import pytest

from semantic_layer.catalog_loader import load_catalog
from semantic_layer.models import (
    SemanticQuery,
    FilterOperator,
    TimeRange,
    Filter as QueryFilter,
)

from semantic_layer.validator import (
    ClarificationRequired,
    SemanticQueryValidator,
    SemanticValidationError,
    ValidationCode,
    ValidatedQuery,
    normalize_filter_value,
    validate_query,
)


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


@pytest.fixture(scope="module")
def validator(catalog):
    return SemanticQueryValidator(catalog)


def query(
    fact="findings",
    measures=("finding_count",),
    dimensions=(),
    filters=(),
    time_range=None,
    limit=100,
):
    return SemanticQuery(
        fact=fact,
        measures=tuple(measures),
        dimensions=tuple(dimensions),
        filters=tuple(filters),
        time_range=time_range,
        limit=limit,
    )


def predicate(did, operator, value):
    return QueryFilter(
        dimension=did,
        operator=FilterOperator(operator),
        value=value,
    )


def normalize(catalog, fid, did, op, value):
    return normalize_filter_value(
        catalog.get_dimension_binding(fid, did),
        op,
        value,
        did,
    )


def span(start, end):
    import inspect
    from semantic_layer import models

    kwargs = {
        "dimension": "snapshot_date",
        "start": start,
        "end_exclusive": end,
    }

    if "grain" in inspect.signature(TimeRange).parameters:
        grain_class = getattr(models, "TimeGrain", None)

        kwargs["grain"] = (
            grain_class("month")
            if grain_class is not None
            else "month"
        )

    try:
        return TimeRange(**kwargs)
    except (TypeError, ValueError):
        kwargs["start"] = date.fromisoformat(start)
        kwargs["end_exclusive"] = date.fromisoformat(end)

        return TimeRange(**kwargs)


def test_valid_query(validator):
    result = validator.validate(query())

    assert isinstance(result, ValidatedQuery)
    assert result.query.fact == "findings"
    assert result.coverage_check_required is True


def test_fingerprint(validator, catalog):
    result = validator.validate(query())

    assert result.catalog_fingerprint == catalog.fingerprint
    assert result.catalog_version == "1.0.0"


def test_convenience_function(catalog):
    result = validate_query(query(), catalog)

    assert result.query.measures == ("finding_count",)


def test_wrong_query_type(validator):
    with pytest.raises(SemanticValidationError):
        validator.validate({"fact": "findings"})


def test_unknown_fact(validator):
    with pytest.raises(SemanticValidationError) as err:
        validator.validate(query(fact="unknown_fact"))

    assert err.value.code == ValidationCode.UNKNOWN_FACT


@pytest.mark.parametrize(
    "fid,mid",
    [
        ("tickets", "finding_count"),
        ("findings", "ticket_count"),
        ("assets", "kev_finding_count"),
        ("ticket_events", "avg_cvss_score"),
        ("business_units", "overdue_finding_count"),
        ("findings", "unknown_measure"),
    ],
)
def test_wrong_measure(validator, fid, mid):
    with pytest.raises(SemanticValidationError) as err:
        validator.validate(query(fact=fid, measures=(mid,)))

    assert err.value.code == ValidationCode.INVALID_MEASURE


@pytest.mark.parametrize(
    "fid,mid",
    [
        ("findings", "finding_count"),
        ("findings", "affected_asset_count"),
        ("findings", "distinct_cve_count"),
        ("findings", "avg_cvss_score"),
        ("vulnerabilities", "avg_cvss_score"),
        ("tickets", "ticket_count"),
        ("tickets", "active_ticket_count"),
        ("ticket_events", "ticket_event_count"),
        ("ticket_events", "distinct_ticket_count"),
        ("assets", "asset_count"),
        ("business_units", "business_unit_count"),
        ("cve_registry", "registry_cve_count"),
    ],
)
def test_supported_measures(validator, fid, mid):
    result = validator.validate(
        query(fact=fid, measures=(mid,))
    )

    assert result.query.measures == (mid,)


@pytest.mark.parametrize(
    "dimension",
    [
        "unknown_dimension",
        "ticket_id",
        "opened_at",
    ],
)
def test_wrong_dimension(validator, dimension):
    with pytest.raises(SemanticValidationError) as err:
        validator.validate(
            query(dimensions=(dimension,))
        )

    assert err.value.code == ValidationCode.INVALID_DIMENSION


@pytest.mark.parametrize(
    "fid,mid",
    [
        ("tickets", "ticket_count"),
        ("ticket_events", "ticket_event_count"),
    ],
)
def test_restricted_selection(validator, fid, mid):
    with pytest.raises(SemanticValidationError):
        validator.validate(
            query(
                fact=fid,
                measures=(mid,),
                dimensions=("assigned_to",),
            )
        )


def test_non_groupable_description(validator):
    with pytest.raises(SemanticValidationError):
        validator.validate(
            query(
                fact="vulnerabilities",
                measures=("nvd_cve_count",),
                dimensions=("description",),
            )
        )


def test_dimensions_only(validator):
    result = validator.validate(
        query(measures=(), dimensions=("cve_id",))
    )

    assert result.query.dimensions == ("cve_id",)


@pytest.mark.parametrize(
    "did,raw,expected",
    [
        ("severity", "critical", "CRITICAL"),
        ("severity", "nghiêm trọng", "CRITICAL"),
        ("severity", "rất nghiêm trọng", "CRITICAL"),
        ("severity", "tới hạn", "CRITICAL"),
        ("severity", "cao", "HIGH"),
        ("severity", "mức cao", "HIGH"),
        ("severity", "trung bình", "MEDIUM"),
        ("severity", "thấp", "LOW"),
        ("severity", "none", "NONE"),
        ("status", "New", "OPEN"),
        ("status", "Working", "IN_PROGRESS"),
        ("status", "Fixed", "RESOLVED"),
        ("is_kev", "có", True),
        ("is_kev", "không", False),
        ("is_kev", "yes", True),
        ("is_kev", "no", False),
        ("is_overdue", "quá hạn", True),
        ("is_overdue", "chưa quá hạn", False),
        ("is_overdue", "trễ hạn", True),
        ("cve_id", "cve-2024-1234", "CVE-2024-1234"),
    ],
)
def test_aliases(catalog, did, raw, expected):
    op, value = normalize(catalog, "findings", did, "eq", raw)

    assert op == "eq"
    assert value == expected
    assert type(value) is type(expected)


def test_case_insensitive_alias(catalog):
    op, value = normalize(
        catalog,
        "findings",
        "severity",
        "eq",
        "  NGHIÊM   TRỌNG  ",
    )

    assert value == "CRITICAL"


def test_fact_specific_status(catalog):
    assert normalize(
        catalog, "findings", "status", "eq", "New"
    )[1] == "OPEN"

    assert normalize(
        catalog, "ticket_events", "status", "eq", "New"
    )[1] == "New"


@pytest.mark.parametrize(
    "term",
    [
        "chưa vá",
        "chưa khắc phục",
        "chưa xử lý xong",
    ],
)
def test_compound_terms(catalog, term):
    op, values = normalize(
        catalog, "findings", "status", "eq", term
    )

    assert op == "in"
    assert set(values) == {"OPEN", "IN_PROGRESS"}


def test_compound_negation(catalog):
    op, values = normalize(
        catalog,
        "findings",
        "status",
        "ne",
        "chưa vá",
    )

    assert op == "not_in"
    assert set(values) == {"OPEN", "IN_PROGRESS"}


def test_compound_query(validator):
    original = query(
        filters=(predicate("status", "eq", "chưa vá"),)
    )

    result = validator.validate(original)

    assert original.filters[0].value == "chưa vá"
    assert result.query.filters[0].operator == FilterOperator("in")
    assert set(result.query.filters[0].value) == {
        "OPEN", "IN_PROGRESS"
    }

    assert len(result.normalizations) == 1


@pytest.mark.parametrize(
    "fid",
    ["tickets", "ticket_events", "ticket_snapshot"],
)
@pytest.mark.parametrize(
    "term",
    ["đang mở", "ticket mở", "chưa đóng", "đang xử lý"],
)
def test_ambiguous_ticket_status(catalog, fid, term):
    with pytest.raises(ClarificationRequired) as err:
        normalize(catalog, fid, "status", "eq", term)

    assert err.value.code == ValidationCode.AMBIGUOUS_VALUE
    assert err.value.to_dict()["requires_clarification"] is True


@pytest.mark.parametrize(
    "value",
    [0, 0.0, 4.5, 9.8, 10, 10.0],
)
def test_cvss_valid(catalog, value):
    assert normalize(
        catalog, "findings", "cvss_score", "gte", value
    )[1] == value


@pytest.mark.parametrize(
    "value",
    [-1, -0.01, 10.01, 11, 100, True, "9.8", float("inf"), float("nan")],
)
def test_cvss_invalid(catalog, value):
    with pytest.raises(SemanticValidationError):
        normalize(
            catalog,
            "findings",
            "cvss_score",
            "gte",
            value,
        )


@pytest.mark.parametrize(
    "value",
    [
        "CVE-2024-1234",
        "CVE-2025-123456",
        "CVE-2002-0367",
    ],
)
def test_cve_format(catalog, value):
    assert normalize(
        catalog, "findings", "cve_id", "eq", value
    )[1] == value


@pytest.mark.parametrize(
    "value",
    [
        "2024-1234",
        "CVE-123-1234",
        "CVE-2024-123",
        "CVE-2024-ABCD",
        "CVE-2024-",
        "",
    ],
)
def test_invalid_cve(catalog, value):
    with pytest.raises(SemanticValidationError):
        normalize(
            catalog, "findings", "cve_id", "eq", value
        )


@pytest.mark.parametrize(
    "did,op,value",
    [
        ("is_kev", "gt", True),
        ("is_kev", "contains", "true"),
        ("is_kev", "eq", 1),
        ("is_kev", "eq", "unknown"),
        ("is_kev", "is_null", None),
        ("is_overdue", "eq", None),
        ("cvss_score", "contains", "9"),
        ("cvss_score", "eq", None),
        ("cvss_score", "is_null", 0),
        ("status", "eq", "Closed"),
        ("status", "in", []),
        ("status", "in", "OPEN"),
        ("status", "eq", ["OPEN"]),
        ("severity", "eq", "UNKNOWN"),
    ],
)
def test_invalid_filter(catalog, did, op, value):
    with pytest.raises(SemanticValidationError):
        normalize(catalog, "findings", did, op, value)


@pytest.mark.parametrize(
    "did",
    ["is_overdue", "cvss_score"],
)
@pytest.mark.parametrize(
    "op",
    ["is_null", "is_not_null"],
)
def test_null_operators(catalog, did, op):
    assert normalize(
        catalog, "findings", did, op, None
    ) == (op, None)


def test_enum_deduplication(catalog):
    op, values = normalize(
        catalog,
        "findings",
        "status",
        "in",
        ["OPEN", "New", "OPEN"],
    )

    assert values == ("OPEN",)


def test_kev_overdue_query(validator):
    result = validator.validate(
        query(
            filters=(
                predicate("is_kev", "eq", True),
                predicate("is_overdue", "eq", True),
            )
        )
    )

    assert len(result.query.filters) == 2
    assert result.coverage_check_required
    assert "NULLABLE_FILTER_SCOPE" in result.warnings


def test_no_invented_filter(validator):
    original = query(
        filters=(predicate("is_overdue", "eq", True),)
    )

    result = validator.validate(original)

    assert len(result.query.filters) == 1
    assert result.query.filters[0].dimension == "is_overdue"


def test_conflicting_status(validator):
    filters = (
        predicate("status", "eq", "OPEN"),
        predicate("status", "eq", "RESOLVED"),
    )

    with pytest.raises(SemanticValidationError) as err:
        validator.validate(query(filters=filters))

    assert err.value.code == ValidationCode.CONFLICTING_FILTERS


def test_conflicting_numeric_range(validator):
    filters = (
        predicate("cvss_score", "gte", 9),
        predicate("cvss_score", "lt", 5),
    )

    with pytest.raises(SemanticValidationError) as err:
        validator.validate(query(filters=filters))

    assert err.value.code == ValidationCode.CONFLICTING_FILTERS


def test_valid_numeric_range(validator):
    result = validator.validate(
        query(
            filters=(
                predicate("cvss_score", "gte", 7),
                predicate("cvss_score", "lt", 9),
            )
        )
    )

    assert len(result.query.filters) == 2


@pytest.mark.parametrize(
    "value",
    ["2016-05-31", "2016-02-29", "2024-02-29"],
)
def test_valid_dates(catalog, value):
    assert normalize(
        catalog,
        "ticket_snapshot",
        "snapshot_date",
        "eq",
        value,
    )[1] == value


@pytest.mark.parametrize(
    "value",
    ["2016-02-30", "2016-13-01", "31/05/2016", "invalid"],
)
def test_invalid_dates(catalog, value):
    with pytest.raises(SemanticValidationError):
        normalize(
            catalog,
            "ticket_snapshot",
            "snapshot_date",
            "eq",
            value,
        )


def test_datetime_timezone(catalog):
    op, value = normalize(
        catalog,
        "ticket_events",
        "updated_at",
        "gte",
        "2016-05-01T07:00:00+07:00",
    )

    assert value == "2016-05-01T00:00:00+00:00"


def test_datetime_without_timezone(catalog):
    with pytest.raises(SemanticValidationError):
        normalize(
            catalog,
            "ticket_events",
            "updated_at",
            "gte",
            "2016-05-01T07:00:00",
        )


def test_snapshot_requires_scope(validator):
    with pytest.raises(ClarificationRequired):
        validator.validate(
            query(
                fact="ticket_snapshot",
                measures=("active_ticket_count",),
            )
        )


def test_snapshot_single_date(validator):
    result = validator.validate(
        query(
            fact="ticket_snapshot",
            measures=("active_ticket_count",),
            filters=(
                predicate("snapshot_date", "eq", "2016-05-31"),
            ),
        )
    )

    assert result.query.fact == "ticket_snapshot"


def test_snapshot_wrong_day(validator):
    with pytest.raises(SemanticValidationError):
        validator.validate(
            query(
                fact="ticket_snapshot",
                measures=("active_ticket_count",),
                filters=(
                    predicate("snapshot_date", "eq", "2016-05-15"),
                ),
            )
        )


def test_snapshot_single_month_range(validator):
    result = validator.validate(
        query(
            fact="ticket_snapshot",
            measures=("active_ticket_count",),
            time_range=span("2016-05-01", "2016-06-01"),
        )
    )

    assert result.query.time_range is not None


def test_snapshot_multiple_months(validator):
    with pytest.raises(ClarificationRequired):
        validator.validate(
            query(
                fact="ticket_snapshot",
                measures=("active_ticket_count",),
                time_range=span("2016-03-01", "2016-06-01"),
            )
        )


def test_snapshot_group_by_month(validator):
    result = validator.validate(
        query(
            fact="ticket_snapshot",
            measures=("active_ticket_count",),
            dimensions=("snapshot_date",),
            time_range=span("2016-03-01", "2016-06-01"),
        )
    )

    assert result.query.dimensions == ("snapshot_date",)


def test_snapshot_distinct_requires_explicit_scope(validator):
    with pytest.raises(ClarificationRequired):
        validator.validate(
            query(
                fact="ticket_snapshot",
                measures=("distinct_ticket_count",),
            )
        )


def test_snapshot_date_outside_range(validator):
    with pytest.raises(SemanticValidationError) as err:
        validator.validate(
            query(
                fact="ticket_snapshot",
                measures=("active_ticket_count",),
                filters=(
                    predicate("snapshot_date", "eq", "2016-07-31"),
                ),
                time_range=span("2016-05-01", "2016-06-01"),
            )
        )

    assert err.value.code == ValidationCode.CONFLICTING_FILTERS


def test_joined_dimension(validator):
    result = validator.validate(
        query(dimensions=("pnl_name",))
    )

    assert result.join_paths == (
        ("findings_to_assets", "assets_to_business_units"),
    )


def test_local_dimension_no_join(validator):
    result = validator.validate(
        query(dimensions=("severity",))
    )

    assert result.join_paths == ()


def test_joined_filter(validator):
    result = validator.validate(
        query(
            filters=(
                predicate("pnl_id", "eq", "PNL01"),
            )
        )
    )

    assert ("findings_to_assets",) in result.join_paths


def test_lower_limit(catalog):
    validator = SemanticQueryValidator(catalog, max_limit=50)

    with pytest.raises(SemanticValidationError) as err:
        validator.validate(query(limit=100))

    assert err.value.code == ValidationCode.INVALID_LIMIT


@pytest.mark.parametrize("limit", [0, -1, 1001, True])
def test_invalid_validator_limit(catalog, limit):
    with pytest.raises(ValueError):
        SemanticQueryValidator(catalog, max_limit=limit)


def test_validation_idempotent(validator):
    first = validator.validate(
        query(
            filters=(
                predicate("severity", "eq", "nghiêm trọng"),
            )
        )
    )

    second = validator.validate(first.query)

    assert first.query == second.query
    assert not second.normalizations


def test_final_ticket_warning(validator):
    result = validator.validate(
        query(
            fact="tickets",
            measures=("ticket_count",),
        )
    )

    assert "FINAL_RECORDED_STATE" in result.warnings
