"""Tests for immutable semantic catalog loading and metadata resolution."""

import json
import shutil

from dataclasses import FrozenInstanceError

import pytest
import yaml

from semantic_layer.catalog_loader import (
    DEFAULT_CATALOG_DIR,
    CatalogBindingError,
    CatalogIntegrityError,
    CatalogLoadError,
    CatalogLookupError,
    CatalogValidationError,
    SemanticCatalog,
    catalog_cache_info,
    clear_catalog_cache,
    load_catalog,
)


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


@pytest.fixture
def copied_catalog(tmp_path):
    for name in (
        "facts",
        "measures",
        "dimensions",
        "relationships",
    ):
        shutil.copyfile(
            DEFAULT_CATALOG_DIR / f"{name}.yaml",
            tmp_path / f"{name}.yaml",
        )

    return tmp_path


def change(directory, name, mutate):
    path = directory / f"{name}.yaml"

    doc = yaml.safe_load(
        path.read_text(encoding="utf-8-sig")
    )

    mutate(doc)

    path.write_text(
        yaml.safe_dump(
            doc,
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )


def test_catalog_type(catalog):
    assert isinstance(catalog, SemanticCatalog)


@pytest.mark.parametrize(
    "field,expected",
    [
        ("catalog_version", "1.0.0"),
        ("contract_version", "1.0.0"),
        ("database", "soc_warehouse"),
        ("objects", 10),
        ("enabled_objects", 10),
        ("domains", 4),
        ("measures", 38),
        ("measure_bindings", 43),
        ("dimensions", 68),
        ("dimension_bindings", 136),
        ("relationships", 8),
    ],
)
def test_inventory(catalog, field, expected):
    assert catalog.summary()[field] == expected


def test_fingerprint(catalog):
    assert len(catalog.fingerprint) == 64
    assert int(catalog.fingerprint, 16) > 0


def test_file_hashes(catalog):
    assert len(catalog.file_hashes) == 4

    for value in catalog.file_hashes.values():
        assert len(value) == 64


def test_catalog_immutable(catalog):
    with pytest.raises(FrozenInstanceError):
        catalog.database = "other"


def test_facts_immutable(catalog):
    with pytest.raises(TypeError):
        catalog.facts["invalid"] = {}


def test_nested_fact_immutable(catalog):
    with pytest.raises(TypeError):
        catalog.facts["findings"]["grain"] = "changed"


def test_nested_measure_immutable(catalog):
    binding = catalog.get_measure_binding(
        "findings", "finding_count"
    )

    with pytest.raises(TypeError):
        binding["aggregation"] = "other"


def test_nested_dimension_immutable(catalog):
    binding = catalog.get_dimension_binding(
        "findings", "is_kev"
    )

    assert isinstance(binding["allowed_operators"], tuple)


def test_immutable_retrieval_document(catalog):
    document = catalog.get_retrieval_document("findings")

    with pytest.raises(FrozenInstanceError):
        document.fact_id = "other"


@pytest.mark.parametrize(
    "fid,source",
    [
        ("findings", "fact_findings"),
        ("vulnerabilities", "fact_nvd"),
        ("known_exploited", "fact_kev"),
        ("exploit_probability", "fact_epss"),
        ("tickets", "fact_tickets"),
        ("ticket_events", "fact_ticket_events"),
        ("ticket_snapshot", "v_ticket_snapshot"),
        ("assets", "dim_asset"),
        ("business_units", "dim_pnl"),
        ("cve_registry", "dim_cve"),
    ],
)
def test_source_mapping(catalog, fid, source):
    assert catalog.get_source(fid) == source


@pytest.mark.parametrize(
    "fid",
    [
        "findings",
        "vulnerabilities",
        "known_exploited",
        "exploit_probability",
        "tickets",
        "ticket_events",
        "ticket_snapshot",
        "assets",
        "business_units",
        "cve_registry",
    ],
)
def test_fact_metadata(catalog, fid):
    fact = catalog.get_fact(fid)

    assert fact["grain"]
    assert fact["description"]
    assert fact["primary_key"]
    assert catalog.get_default_measure(fid) in catalog.list_measures(fid)
    assert catalog.get_coverage(fid)["zero_requires_control"] is True


@pytest.mark.parametrize(
    "fid,mid",
    [
        ("findings", "avg_cvss_score"),
        ("vulnerabilities", "avg_cvss_score"),
        ("findings", "missing_cvss_count"),
        ("vulnerabilities", "missing_cvss_count"),
        ("tickets", "active_ticket_count"),
        ("ticket_snapshot", "active_ticket_count"),
        ("tickets", "closed_ticket_count"),
        ("ticket_snapshot", "closed_ticket_count"),
        ("ticket_events", "distinct_ticket_count"),
        ("ticket_snapshot", "distinct_ticket_count"),
    ],
)
def test_shared_measure_resolution(catalog, fid, mid):
    assert catalog.supports_measure(fid, mid)

    assert (
        catalog.get_measure_binding(fid, mid)
        == catalog.measures[mid]["bindings"][fid]
    )


@pytest.mark.parametrize(
    "fid,mid",
    [
        ("assets", "finding_count"),
        ("tickets", "finding_count"),
        ("findings", "ticket_count"),
        ("ticket_events", "avg_cvss_score"),
        ("business_units", "overdue_finding_count"),
        ("cve_registry", "ticket_count"),
    ],
)
def test_invalid_measure_binding(catalog, fid, mid):
    assert not catalog.supports_measure(fid, mid)

    with pytest.raises(CatalogBindingError):
        catalog.get_measure_binding(fid, mid)


@pytest.mark.parametrize(
    "fid,did",
    [
        ("tickets", "is_kev"),
        ("assets", "cvss_score"),
        ("business_units", "is_overdue"),
        ("ticket_events", "is_kev"),
        ("cve_registry", "asset_id"),
    ],
)
def test_invalid_dimension_binding(catalog, fid, did):
    assert not catalog.supports_dimension(fid, did)

    with pytest.raises(CatalogBindingError):
        catalog.get_dimension_binding(fid, did)


@pytest.mark.parametrize(
    "method",
    [
        "get_fact",
        "get_measure",
        "get_dimension",
        "get_relationship",
        "get_retrieval_document",
    ],
)
def test_unknown_identifiers(catalog, method):
    with pytest.raises(CatalogLookupError):
        getattr(catalog, method)("missing_identifier")


@pytest.mark.parametrize(
    "fid,did,expected",
    [
        ("findings", "asset_id", ()),
        ("findings", "is_kev", ()),
        ("findings", "is_overdue", ()),
        ("findings", "hostname", ("findings_to_assets",)),
        ("findings", "pnl_id", ("findings_to_assets",)),
        (
            "findings",
            "pnl_name",
            ("findings_to_assets", "assets_to_business_units"),
        ),
        ("assets", "pnl_name", ("assets_to_business_units",)),
        (
            "vulnerabilities",
            "has_kev",
            ("vulnerabilities_to_cve_registry",),
        ),
        (
            "known_exploited",
            "has_nvd",
            ("known_exploited_to_cve_registry",),
        ),
        (
            "exploit_probability",
            "has_kev",
            ("exploit_probability_to_cve_registry",),
        ),
    ],
)
def test_join_paths(catalog, fid, did, expected):
    assert catalog.get_join_path(fid, did) == expected

    assert tuple(
        rel["id"]
        for rel in catalog.resolve_join_path(fid, did)
    ) == expected


def test_all_measure_bindings(catalog):
    count = 0

    for fid in catalog.list_facts():
        for mid in catalog.list_measures(fid):
            assert catalog.get_measure_binding(fid, mid)
            count += 1

    assert count == 43


def test_all_dimension_bindings(catalog):
    count = 0

    for fid in catalog.list_facts():
        for did in catalog.list_dimensions(fid):
            assert catalog.get_dimension_binding(fid, did)
            count += 1

    assert count == 136


def test_local_dimensions(catalog):
    assert sum(
        len(catalog.list_dimensions(fid, include_joined=False))
        for fid in catalog.list_facts()
    ) == 122


def test_joined_dimensions(catalog):
    assert sum(
        bool(catalog.get_join_path(fid, did))
        for fid in catalog.list_facts()
        for did in catalog.list_dimensions(fid)
    ) == 14


def test_active_ticket_scope(catalog):
    assert catalog.get_default_time_dimension("tickets") is None

    assert (
        catalog.get_default_time_dimension("ticket_snapshot")
        == "snapshot_date"
    )

    assert (
        catalog.get_default_time_dimension("ticket_events")
        == "updated_at"
    )


def test_counting_grain(catalog):
    assert catalog.get_measure_binding(
        "findings", "finding_count"
    )["aggregation"] == "count_rows"

    assert catalog.get_measure_binding(
        "findings", "affected_asset_count"
    )["column"] == "asset_id"

    assert catalog.get_measure_binding(
        "findings", "distinct_cve_count"
    )["column"] == "cve_id"


def test_nullable_semantics(catalog):
    for did in ("cvss_score", "is_overdue"):
        binding = catalog.get_dimension_binding(
            "findings", did
        )

        assert binding["nullable"] is True


def test_filter_scope(catalog):
    for fid in ("findings", "ticket_events"):
        assert catalog.supports_dimension(fid, "status")

    findings = catalog.get_dimension_binding(
        "findings", "status"
    )

    events = catalog.get_dimension_binding(
        "ticket_events", "status"
    )

    assert findings["allowed_values"] != events["allowed_values"]


def test_historical_projection_guards(catalog):
    for rid in (
        "ticket_events_to_tickets",
        "ticket_snapshot_to_tickets",
    ):
        rel = catalog.get_relationship(rid)

        assert rel["historical_leakage_guard"] is True
        assert not rel["allowed_paths"]
        assert not rel["allowed_dimensions"]


def test_domain_index(catalog):
    domains = catalog.list_domains()

    assert len(domains) == 4

    ids = [
        fid
        for domain in domains
        for fid in catalog.list_facts(domain=domain)
    ]

    assert set(ids) == set(catalog.list_facts())
    assert len(ids) == len(set(ids))


def test_unknown_domain(catalog):
    assert catalog.list_facts(domain="invalid_domain") == ()


def test_kind_filter(catalog):
    assert len(catalog.list_facts(kind="fact")) == 7
    assert len(catalog.list_facts(kind="dimension_entity")) == 3


def test_retrieval_documents(catalog):
    docs = catalog.retrieval_documents()

    assert len(docs) == 10
    assert len({doc.fact_id for doc in docs}) == 10

    assert sum(len(doc.aliases) for doc in docs) == 60
    assert sum(len(doc.keywords) for doc in docs) == 66
    assert sum(len(doc.example_queries) for doc in docs) == 32


def test_retrieval_text(catalog):
    for doc in catalog.retrieval_documents():
        text = doc.to_text()

        assert doc.fact_id in text
        assert doc.description in text
        assert doc.grain in text


def test_retrieval_examples_optional(catalog):
    doc = catalog.get_retrieval_document("findings")

    assert len(doc.to_text(include_examples=False)) < len(
        doc.to_text(include_examples=True)
    )


def test_retrieval_serializable(catalog):
    for doc in catalog.retrieval_documents():
        encoded = json.dumps(doc.to_dict(), ensure_ascii=False)

        assert doc.fact_id in encoded


def test_candidate_order(catalog):
    ids = (
        "findings",
        "assets",
        "vulnerabilities",
        "known_exploited",
        "cve_registry",
    )

    candidates = catalog.candidate_metadata(ids)

    assert tuple(doc.fact_id for doc in candidates) == ids


def test_empty_candidates(catalog):
    assert catalog.candidate_metadata([]) == ()


def test_duplicate_candidates(catalog):
    with pytest.raises(CatalogBindingError):
        catalog.candidate_metadata(["tickets", "tickets"])


def test_unknown_candidate(catalog):
    with pytest.raises(CatalogLookupError):
        catalog.candidate_metadata(["findings", "unknown"])


def test_candidate_string_rejected(catalog):
    with pytest.raises(CatalogBindingError):
        catalog.candidate_metadata("findings")


def test_cache_identity():
    clear_catalog_cache()

    first = load_catalog()
    second = load_catalog()

    assert first is second
    assert catalog_cache_info().hits >= 1


def test_cache_disabled():
    first = load_catalog(use_cache=False)
    second = load_catalog(use_cache=False)

    assert first is not second
    assert first.fingerprint == second.fingerprint


def test_cache_clearing():
    first = load_catalog()

    clear_catalog_cache()

    assert catalog_cache_info().currsize == 0

    second = load_catalog()

    assert first is not second
    assert first.fingerprint == second.fingerprint


def test_expected_fingerprint(catalog):
    result = load_catalog(
        expected_fingerprint=catalog.fingerprint
    )

    assert result.fingerprint == catalog.fingerprint


def test_wrong_fingerprint():
    with pytest.raises(CatalogIntegrityError):
        load_catalog(expected_fingerprint="0" * 64)


def test_expected_hashes(catalog):
    result = load_catalog(expected_hashes=catalog.file_hashes)

    assert result.file_hashes == catalog.file_hashes


def test_wrong_hashes(catalog):
    hashes = dict(catalog.file_hashes)
    hashes["facts.yaml"] = "0" * 64

    with pytest.raises(CatalogIntegrityError):
        load_catalog(expected_hashes=hashes)


@pytest.mark.parametrize(
    "name",
    ["facts", "measures", "dimensions", "relationships"],
)
def test_missing_file(copied_catalog, name):
    (copied_catalog / f"{name}.yaml").unlink()

    with pytest.raises(CatalogLoadError):
        load_catalog(copied_catalog)


def test_empty_yaml(copied_catalog):
    (copied_catalog / "facts.yaml").write_text(
        "", encoding="utf-8"
    )

    with pytest.raises(CatalogLoadError):
        load_catalog(copied_catalog)


def test_duplicate_yaml_key(copied_catalog):
    path = copied_catalog / "facts.yaml"

    with path.open("a", encoding="utf-8") as f:
        f.write("\ncatalog_version: '9.9.9'\n")

    with pytest.raises(CatalogLoadError):
        load_catalog(copied_catalog)


def test_malformed_yaml(copied_catalog):
    (copied_catalog / "facts.yaml").write_text(
        "facts: [unclosed",
        encoding="utf-8",
    )

    with pytest.raises(CatalogLoadError):
        load_catalog(copied_catalog)


def test_version_mismatch(copied_catalog):
    change(
        copied_catalog,
        "facts",
        lambda doc: doc.update(catalog_version="9.9.9"),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_contract_mismatch(copied_catalog):
    change(
        copied_catalog,
        "measures",
        lambda doc: doc.update(contract_version="9.9.9"),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_missing_measure(copied_catalog):
    change(
        copied_catalog,
        "measures",
        lambda doc: doc["measures"].pop("finding_count"),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_invalid_default_measure(copied_catalog):
    change(
        copied_catalog,
        "facts",
        lambda doc: doc["facts"]["findings"].update(
            default_measure="ticket_count"
        ),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_invalid_dimension_type(copied_catalog):
    change(
        copied_catalog,
        "dimensions",
        lambda doc: doc["dimensions"]["is_kev"]["bindings"][
            "findings"
        ].update(logical_type="unknown"),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_invalid_aggregation(copied_catalog):
    change(
        copied_catalog,
        "measures",
        lambda doc: doc["measures"]["finding_count"]["bindings"][
            "findings"
        ].update(aggregation="invalid"),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_invalid_fanout(copied_catalog):
    change(
        copied_catalog,
        "relationships",
        lambda doc: doc["relationships"][
            "findings_to_assets"
        ].update(cardinality="one_to_many"),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_invalid_join_path(copied_catalog):
    change(
        copied_catalog,
        "dimensions",
        lambda doc: doc["dimensions"]["pnl_name"]["bindings"][
            "findings"
        ].update(join_path=["assets_to_business_units"]),
    )

    with pytest.raises(CatalogValidationError):
        load_catalog(copied_catalog)


def test_modified_catalog_invalidates_cache(copied_catalog):
    first = load_catalog(copied_catalog)

    change(
        copied_catalog,
        "facts",
        lambda doc: doc["facts"]["findings"].update(
            description="Updated test-only description"
        ),
    )

    second = load_catalog(copied_catalog)

    assert first is not second
    assert first.fingerprint != second.fingerprint

    assert (
        second.get_fact("findings")["description"]
        == "Updated test-only description"
    )


def test_disabled_fact(copied_catalog):
    change(
        copied_catalog,
        "facts",
        lambda doc: doc["facts"]["findings"].update(
            enabled=False
        ),
    )

    result = load_catalog(copied_catalog)

    assert "findings" not in result.list_facts()

    with pytest.raises(CatalogBindingError):
        result.get_fact("findings")


def test_disabled_fact_not_retrieved(copied_catalog):
    change(
        copied_catalog,
        "facts",
        lambda doc: doc["facts"]["findings"].update(
            enabled=False
        ),
    )

    result = load_catalog(copied_catalog)

    assert "findings" not in {
        document.fact_id
        for document in result.retrieval_documents()
    }
