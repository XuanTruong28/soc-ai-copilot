"""Load, validate and index semantic metadata without executing SQL."""

from __future__ import annotations

import hashlib
import re

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml


DEFAULT_CATALOG_DIR = Path(__file__).resolve().parent / "catalog"

SUPPORTED_CONTRACT_VERSION = "1.0.0"

CATALOG_FILES = (
    "facts",
    "measures",
    "dimensions",
    "relationships",
)

IDENTIFIER = re.compile(r"^[a-z][a-z0-9_]*$")

ALLOWED_AGGREGATIONS = frozenset({
    "count_rows",
    "count_distinct",
    "avg",
    "max",
    "avg_duration_hours",
    "ratio",
})

ALLOWED_TYPES = frozenset({
    "string",
    "integer",
    "float",
    "boolean",
    "date",
    "datetime",
})

ALLOWED_OPERATORS = frozenset({
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "is_null",
    "is_not_null",
    "contains",
})


class CatalogError(ValueError):
    """Base error for semantic catalog operations."""


class CatalogLoadError(CatalogError):
    """A catalog document cannot be read or parsed."""


class CatalogValidationError(CatalogError):
    """Catalog content is inconsistent or unsupported."""


class CatalogLookupError(CatalogError):
    """A requested identifier does not exist."""


class CatalogBindingError(CatalogError):
    """A semantic object is incompatible with the selected fact."""


class CatalogIntegrityError(CatalogError):
    """Catalog content differs from the expected fingerprint."""


class _StrictLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _mapping(loader, node, deep=False):
    result = {}

    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)

        try:
            duplicate = key in result
        except TypeError as exc:
            raise CatalogLoadError("Invalid YAML mapping key") from exc

        if duplicate:
            raise CatalogLoadError(
                f"Duplicate YAML key {key!r} "
                f"at line {key_node.start_mark.line + 1}"
            )

        result[key] = loader.construct_object(value_node, deep=deep)

    return result


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _mapping,
)


def _require(condition, message):
    if not condition:
        raise CatalogValidationError(message)


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({
            key: _freeze(item)
            for key, item in value.items()
        })

    if isinstance(value, (tuple, list)):
        return tuple(_freeze(item) for item in value)

    if isinstance(value, set):
        return frozenset(_freeze(item) for item in value)

    return value


def _ids(value):
    if isinstance(value, Mapping):
        return tuple(value)

    _require(
        isinstance(value, (tuple, list)),
        "Expected an identifier list or mapping",
    )

    result = []

    for item in value:
        if isinstance(item, str):
            result.append(item)
        elif isinstance(item, Mapping):
            result.append(item.get("id") or item.get("name"))
        else:
            raise CatalogValidationError("Invalid identifier entry")

    _require(
        all(isinstance(x, str) and IDENTIFIER.fullmatch(x) for x in result),
        "Invalid semantic identifier",
    )

    _require(
        len(result) == len(set(result)),
        "Duplicate semantic identifier",
    )

    return tuple(result)


def _path(binding):
    value = binding.get("join_path") or ()

    if isinstance(value, str):
        return (value,)

    return tuple(value)


def _physical_source(spec):
    value = spec.get("source")

    if isinstance(value, Mapping):
        value = (
            value.get("table")
            or value.get("name")
            or value.get("object")
        )

    _require(isinstance(value, str), "Missing physical source")

    parts = value.replace("`", "").split(".")

    _require(
        len(parts) in {1, 2}
        and all(IDENTIFIER.fullmatch(part) for part in parts),
        f"Invalid physical source: {value!r}",
    )

    if len(parts) == 2:
        _require(
            parts[0] == "soc_warehouse",
            "Unexpected source database",
        )

    return parts[-1]


def _digest(payloads):
    h = hashlib.sha256()

    for name, payload in payloads:
        h.update(name.encode("utf-8"))
        h.update(b"\x00")
        h.update(len(payload).to_bytes(8, "big"))
        h.update(payload)

    return h.hexdigest()


@dataclass(frozen=True, slots=True)
class RetrievalDocument:
    """A fact-level document independent of the retrieval algorithm."""

    fact_id: str
    display_name: str
    description: str
    domain: str
    kind: str
    grain: str
    temporal_scope: str
    aliases: tuple[str, ...]
    keywords: tuple[str, ...]
    example_queries: tuple[str, ...]
    measures: tuple[str, ...]
    dimensions: tuple[str, ...]

    def to_text(self, *, include_examples=True):
        parts = [
            self.fact_id,
            self.display_name,
            self.description,
            self.domain,
            self.grain,
            self.temporal_scope,
            *self.aliases,
            *self.keywords,
            *self.measures,
            *self.dimensions,
        ]

        if include_examples:
            parts.extend(self.example_queries)

        return "\n".join(
            str(part).strip()
            for part in parts
            if str(part).strip()
        )

    def to_dict(self):
        return {
            "fact_id": self.fact_id,
            "display_name": self.display_name,
            "description": self.description,
            "domain": self.domain,
            "kind": self.kind,
            "grain": self.grain,
            "temporal_scope": self.temporal_scope,
            "aliases": list(self.aliases),
            "keywords": list(self.keywords),
            "example_queries": list(self.example_queries),
            "measures": list(self.measures),
            "dimensions": list(self.dimensions),
        }


@dataclass(frozen=True, slots=True)
class SemanticCatalog:
    """Immutable semantic catalog with indexed metadata lookups."""

    catalog_version: str
    contract_version: str
    database: str
    fingerprint: str
    file_hashes: Mapping[str, str]

    facts: Mapping[str, Any]
    measures: Mapping[str, Any]
    dimensions: Mapping[str, Any]
    relationships: Mapping[str, Any]

    join_policy: Mapping[str, Any]

    _measure_index: Mapping[tuple[str, str], Any]
    _dimension_index: Mapping[tuple[str, str], Any]
    _domain_index: Mapping[str, tuple[str, ...]]
    _documents: Mapping[str, RetrievalDocument]

    @property
    def size(self):
        return len(self.facts)

    @property
    def measure_binding_count(self):
        return len(self._measure_index)

    @property
    def dimension_binding_count(self):
        return len(self._dimension_index)

    def get_fact(self, fact_id):
        if not isinstance(fact_id, str) or fact_id not in self.facts:
            raise CatalogLookupError(f"Unknown fact: {fact_id!r}")

        fact = self.facts[fact_id]

        if not fact.get("enabled", True):
            raise CatalogBindingError(f"Disabled fact: {fact_id}")

        return fact

    def get_measure(self, measure_id):
        if not isinstance(measure_id, str) or measure_id not in self.measures:
            raise CatalogLookupError(f"Unknown measure: {measure_id!r}")

        return self.measures[measure_id]

    def get_dimension(self, dimension_id):
        if (
            not isinstance(dimension_id, str)
            or dimension_id not in self.dimensions
        ):
            raise CatalogLookupError(
                f"Unknown dimension: {dimension_id!r}"
            )

        return self.dimensions[dimension_id]

    def get_relationship(self, relationship_id):
        if (
            not isinstance(relationship_id, str)
            or relationship_id not in self.relationships
        ):
            raise CatalogLookupError(
                f"Unknown relationship: {relationship_id!r}"
            )

        rel = self.relationships[relationship_id]

        if not rel.get("enabled", True):
            raise CatalogBindingError(
                f"Disabled relationship: {relationship_id}"
            )

        return rel

    def get_source(self, fact_id):
        return _physical_source(self.get_fact(fact_id))

    def get_measure_binding(self, fact_id, measure_id):
        self.get_fact(fact_id)
        measure = self.get_measure(measure_id)

        if not measure.get("enabled", True):
            raise CatalogBindingError(f"Disabled measure: {measure_id}")

        binding = self._measure_index.get((fact_id, measure_id))

        if binding is None:
            raise CatalogBindingError(
                f"Measure {measure_id!r} is unavailable on {fact_id!r}"
            )

        return binding

    def get_dimension_binding(self, fact_id, dimension_id):
        self.get_fact(fact_id)
        dimension = self.get_dimension(dimension_id)

        if not dimension.get("enabled", True):
            raise CatalogBindingError(
                f"Disabled dimension: {dimension_id}"
            )

        binding = self._dimension_index.get(
            (fact_id, dimension_id)
        )

        if binding is None:
            raise CatalogBindingError(
                f"Dimension {dimension_id!r} is unavailable on {fact_id!r}"
            )

        return binding

    def supports_measure(self, fact_id, measure_id):
        try:
            self.get_measure_binding(fact_id, measure_id)
            return True
        except CatalogError:
            return False

    def supports_dimension(self, fact_id, dimension_id):
        try:
            self.get_dimension_binding(fact_id, dimension_id)
            return True
        except CatalogError:
            return False

    def list_facts(self, *, domain=None, kind=None):
        if domain is None:
            candidates = tuple(self.facts)
        else:
            candidates = self._domain_index.get(domain, ())

        return tuple(
            fid
            for fid in candidates
            if self.facts[fid].get("enabled", True)
            and (
                kind is None
                or self.facts[fid].get("kind") == kind
            )
        )

    def list_domains(self):
        return tuple(self._domain_index)

    def list_measures(self, fact_id):
        fact = self.get_fact(fact_id)

        return tuple(
            mid
            for mid in _ids(fact["supported_measures"])
            if self.measures[mid].get("enabled", True)
        )

    def list_dimensions(self, fact_id, *, include_joined=True):
        fact = self.get_fact(fact_id)

        names = _ids(fact["supported_dimensions"])

        if include_joined:
            names += _ids(fact.get("joined_dimensions", ()))

        return tuple(
            did for did in names
            if self.dimensions[did].get("enabled", True)
        )

    def get_default_measure(self, fact_id):
        mid = self.get_fact(fact_id)["default_measure"]
        self.get_measure_binding(fact_id, mid)
        return mid

    def get_default_time_dimension(self, fact_id):
        return self.get_fact(fact_id).get(
            "default_time_dimension"
        )

    def get_coverage(self, fact_id):
        return self.get_fact(fact_id).get(
            "coverage", MappingProxyType({})
        )

    def get_join_path(self, fact_id, dimension_id):
        binding = self.get_dimension_binding(
            fact_id, dimension_id
        )

        path = _path(binding)

        for rid in path:
            rel = self.get_relationship(rid)
            self.get_fact(rel["to_fact"])

        return path

    def resolve_join_path(self, fact_id, dimension_id):
        return tuple(
            self.get_relationship(rid)
            for rid in self.get_join_path(
                fact_id, dimension_id
            )
        )

    def get_retrieval_document(self, fact_id):
        self.get_fact(fact_id)
        return self._documents[fact_id]

    def retrieval_documents(self, *, domain=None, kind=None):
        return tuple(
            self._documents[fid]
            for fid in self.list_facts(
                domain=domain,
                kind=kind,
            )
        )

    def candidate_metadata(self, fact_ids):
        if isinstance(fact_ids, str):
            raise CatalogBindingError(
                "Expected a sequence of fact IDs"
            )

        ids = tuple(fact_ids)

        if not all(isinstance(fid, str) for fid in ids):
            raise CatalogBindingError("Invalid candidate identifier")

        if len(set(ids)) != len(ids):
            raise CatalogBindingError("Duplicate candidate fact IDs")

        return tuple(
            self.get_retrieval_document(fid)
            for fid in ids
        )

    def summary(self):
        return {
            "catalog_version": self.catalog_version,
            "contract_version": self.contract_version,
            "fingerprint": self.fingerprint,
            "database": self.database,
            "objects": self.size,
            "enabled_objects": len(self.list_facts()),
            "domains": len(self._domain_index),
            "measures": len(self.measures),
            "measure_bindings": len(self._measure_index),
            "dimensions": len(self.dimensions),
            "dimension_bindings": len(self._dimension_index),
            "relationships": len(self.relationships),
        }


def _validate_graph(relationships):
    graph = defaultdict(list)
    indegree = defaultdict(int)
    nodes = set()

    for rel in relationships.values():
        left = rel["from_fact"]
        right = rel["to_fact"]

        graph[left].append(right)
        indegree[right] += 1
        nodes.update((left, right))

    pending = [node for node in nodes if indegree[node] == 0]
    visited = 0

    while pending:
        current = pending.pop()
        visited += 1

        for target in graph[current]:
            indegree[target] -= 1

            if indegree[target] == 0:
                pending.append(target)

    _require(
        visited == len(nodes),
        "Relationship graph contains a cycle",
    )


def _validate_join(fid, did, binding, relationships, policy):
    path = _path(binding)

    _require(
        0 < len(path) <= policy["max_join_depth"],
        f"Invalid JOIN depth: {fid}.{did}",
    )

    current = fid
    visited = {fid}

    for rid in path:
        _require(
            rid in relationships,
            f"Unknown relationship: {rid}",
        )

        rel = relationships[rid]

        _require(
            rel["from_fact"] == current,
            f"Disconnected JOIN: {fid}.{did}",
        )

        _require(
            rel.get("enabled") is True,
            f"Disabled JOIN: {rid}",
        )

        _require(
            not rel.get("historical_leakage_guard"),
            f"Historical projection forbidden: {rid}",
        )

        current = rel["to_fact"]

        _require(
            current not in visited,
            f"JOIN cycle: {fid}.{did}",
        )

        visited.add(current)

        permitted = any(
            item.get("root_fact") == fid
            and item.get("dimension") == did
            and tuple(item.get("path", ())) == path
            and item.get("column") == binding["column"]
            and item.get("source_fact") == binding["source_fact"]
            for item in rel.get("allowed_paths", ())
        )

        _require(
            permitted,
            f"Unapproved JOIN projection: {fid}.{did}",
        )

    _require(
        current == binding["source_fact"],
        f"Incorrect JOIN destination: {fid}.{did}",
    )

    _require(
        did in relationships[path[-1]].get("allowed_dimensions", ()),
        f"Dimension projection forbidden: {fid}.{did}",
    )


def _validate_catalog(facts, measures, dimensions, relationships, policy):
    expected_measures = set()
    expected_dimensions = set()
    expected_relations = set()

    _require(bool(facts), "Empty fact catalog")

    _require(
        type(policy.get("max_join_depth")) is int
        and policy["max_join_depth"] > 0,
        "Invalid maximum JOIN depth",
    )

    for field in (
        "allow_reverse_join",
        "allow_cross_join",
        "allow_arbitrary_sql",
        "allow_fanout",
        "allow_joined_measures",
    ):
        _require(
            policy.get(field) is False,
            f"Unsafe JOIN policy: {field}",
        )

    for field in (
        "require_declared_path",
        "require_approved_projection",
        "preserve_source_grain",
        "preserve_unmatched_nulls",
        "require_target_uniqueness",
        "historical_leakage_guard",
        "zero_requires_coverage_check",
    ):
        _require(
            policy.get(field) is True,
            f"Missing JOIN protection: {field}",
        )

    for fid, fact in facts.items():
        _physical_source(fact)

        _require(
            fact.get("kind") in {"fact", "dimension_entity"},
            f"Invalid semantic kind: {fid}",
        )

        _require(
            isinstance(fact.get("enabled"), bool),
            f"Invalid enabled flag: {fid}",
        )

        for field in ("grain", "description", "domain", "display_name"):
            _require(
                isinstance(fact.get(field), str)
                and bool(fact[field].strip()),
                f"Missing {field}: {fid}",
            )

        supported = _ids(fact["supported_measures"])
        local = _ids(fact["supported_dimensions"])
        joined = _ids(fact.get("joined_dimensions", ()))

        _require(
            not set(local).intersection(joined),
            f"Conflicting dimension bindings: {fid}",
        )

        _require(
            fact.get("default_measure") in supported,
            f"Invalid default measure: {fid}",
        )

        primary_key = _ids(fact["primary_key"])

        _require(
            bool(primary_key) and set(primary_key).issubset(local),
            f"Invalid primary key: {fid}",
        )

        expected_measures.update(
            (fid, mid) for mid in supported
        )

        expected_dimensions.update(
            (fid, did, "local") for did in local
        )

        expected_dimensions.update(
            (fid, did, "joined") for did in joined
        )

        expected_relations.update(
            (fid, rid)
            for rid in _ids(fact.get("relationships", ()))
        )

        time_fields = _ids(fact.get("time_dimensions", ()))
        default_time = fact.get("default_time_dimension")

        _require(
            default_time is None or default_time in time_fields,
            f"Invalid default time dimension: {fid}",
        )

        for did in time_fields:
            _require(
                did in local
                and did in dimensions
                and dimensions[did]["bindings"].get(
                    fid, {}
                ).get("logical_type") in {"date", "datetime"},
                f"Invalid temporal binding: {fid}.{did}",
            )

        _require(
            fact.get("coverage", {}).get("zero_requires_control")
            is True,
            f"Missing zero-result safeguard: {fid}",
        )

        retrieval = fact.get("retrieval", {})

        for field in ("aliases", "keywords", "example_queries"):
            values = retrieval.get(field)

            _require(
                isinstance(values, (list, tuple))
                and all(isinstance(x, str) for x in values),
                f"Invalid retrieval metadata: {fid}.{field}",
            )

    actual_dimensions = set()

    for did, dimension in dimensions.items():
        bindings = dimension.get("bindings", {})

        _require(
            isinstance(bindings, Mapping) and bool(bindings),
            f"Missing dimension bindings: {did}",
        )

        for fid, binding in bindings.items():
            _require(fid in facts, f"Unknown fact: {fid}")

            kind = binding.get("source_kind")
            source = binding.get("source_fact")
            column = binding.get("column")

            actual_dimensions.add((fid, did, kind))

            _require(
                source in facts,
                f"Unknown dimension source: {fid}.{did}",
            )

            _require(
                isinstance(column, str)
                and IDENTIFIER.fullmatch(column),
                f"Invalid physical column: {fid}.{did}",
            )

            _require(
                binding.get("logical_type") in ALLOWED_TYPES,
                f"Unsupported logical type: {fid}.{did}",
            )

            _require(
                isinstance(binding.get("nullable"), bool),
                f"Invalid NULL policy: {fid}.{did}",
            )

            operators = binding.get("allowed_operators", ())

            _require(
                isinstance(operators, (tuple, list))
                and set(operators).issubset(ALLOWED_OPERATORS)
                and len(operators) == len(set(operators)),
                f"Invalid operators: {fid}.{did}",
            )

            if kind == "local":
                _require(
                    source == fid and not _path(binding),
                    f"Invalid local binding: {fid}.{did}",
                )
            elif kind == "joined":
                target = dimensions.get(column, {}).get(
                    "bindings", {}
                ).get(source)

                _require(
                    target is not None
                    and target.get("source_kind") == "local"
                    and target.get("logical_type")
                    == binding.get("logical_type"),
                    f"Invalid joined target: {fid}.{did}",
                )
            else:
                raise CatalogValidationError(
                    f"Invalid source kind: {fid}.{did}"
                )

    _require(
        actual_dimensions == expected_dimensions,
        "Fact and dimension declarations differ",
    )

    actual_measures = set()

    for mid, measure in measures.items():
        bindings = measure.get("bindings", {})

        _require(
            isinstance(bindings, Mapping) and bool(bindings),
            f"Missing measure bindings: {mid}",
        )

        for fid, binding in bindings.items():
            actual_measures.add((fid, mid))

            _require(fid in facts, f"Unknown measure owner: {fid}")

            aggregation = binding.get("aggregation")

            _require(
                aggregation in ALLOWED_AGGREGATIONS,
                f"Unsupported aggregation: {fid}.{mid}",
            )

            if aggregation in {"avg", "max", "count_distinct"}:
                _require(
                    bool(binding.get("column")),
                    f"Missing measure column: {fid}.{mid}",
                )

            if aggregation == "avg_duration_hours":
                _require(
                    bool(binding.get("start_column"))
                    and bool(binding.get("end_column")),
                    f"Missing duration endpoints: {fid}.{mid}",
                )

            for field in ("column", "start_column", "end_column"):
                column = binding.get(field)

                if column is not None:
                    _require(
                        (fid, column, "local") in actual_dimensions,
                        f"Invalid measure column: {fid}.{mid}.{column}",
                    )

            if aggregation == "ratio":
                for field in ("numerator", "denominator"):
                    value = binding.get(field)

                    _require(
                        value is not None,
                        f"Missing ratio component: {fid}.{mid}",
                    )

                    if isinstance(value, str):
                        _require(
                            value != mid
                            and (fid, value) in expected_measures,
                            f"Invalid ratio reference: {fid}.{mid}",
                        )

            for item in binding.get("filters") or ():
                did = item.get("dimension")
                operator = item.get("operator")

                dim = dimensions.get(did, {}).get(
                    "bindings", {}
                ).get(fid)

                _require(
                    dim is not None
                    and operator in dim.get("allowed_operators", ()),
                    f"Invalid measure filter: {fid}.{mid}.{did}",
                )

    _require(
        actual_measures == expected_measures,
        "Fact and measure declarations differ",
    )

    actual_relations = set()

    for rid, rel in relationships.items():
        left = rel.get("from_fact")
        right = rel.get("to_fact")

        actual_relations.add((left, rid))

        _require(
            left in facts and right in facts and left != right,
            f"Invalid relationship endpoints: {rid}",
        )

        _require(
            rel.get("cardinality") in {"one_to_one", "many_to_one"},
            f"Unsafe cardinality: {rid}",
        )

        _require(
            rel.get("join_type") == "left"
            and rel.get("direction") == "forward_only",
            f"Unsafe JOIN direction: {rid}",
        )

        for field in ("allow_fanout", "allow_reverse", "allow_target_measures"):
            _require(
                rel.get(field) is False,
                f"Unsafe relationship policy: {rid}.{field}",
            )

        for field in ("target_key_unique", "preserve_source_grain"):
            _require(
                rel.get(field) is True,
                f"Missing cardinality protection: {rid}.{field}",
            )

        left_key = rel.get("from_column")
        right_key = rel.get("to_column")

        _require(
            (left, left_key, "local") in actual_dimensions
            and (right, right_key, "local") in actual_dimensions,
            f"Unknown JOIN key: {rid}",
        )

        _require(
            dimensions[left_key]["bindings"][left]["logical_type"]
            == dimensions[right_key]["bindings"][right]["logical_type"],
            f"Incompatible JOIN keys: {rid}",
        )

        if rel.get("historical_leakage_guard"):
            _require(
                not rel.get("allowed_dimensions")
                and not rel.get("allowed_paths"),
                f"Historical projection leakage: {rid}",
            )

    _require(
        actual_relations == expected_relations,
        "Fact and relationship declarations differ",
    )

    _validate_graph(relationships)

    for fid, did, kind in actual_dimensions:
        if kind == "joined":
            _validate_join(
                fid,
                did,
                dimensions[did]["bindings"][fid],
                relationships,
                policy,
            )


def _build_catalog(payloads):
    documents = {}
    file_hashes = {}

    for name, payload in payloads:
        try:
            doc = yaml.load(
                payload.decode("utf-8-sig"),
                Loader=_StrictLoader,
            )
        except (yaml.YAMLError, UnicodeError) as exc:
            raise CatalogLoadError(
                f"Invalid YAML document: {name}.yaml"
            ) from exc

        _require(isinstance(doc, Mapping), f"Invalid document: {name}")

        _require(
            doc.get("catalog_type") == name,
            f"Unexpected catalog type: {name}",
        )

        _require(
            isinstance(doc.get(name), Mapping),
            f"Missing registry: {name}",
        )

        for object_id, spec in doc[name].items():
            _require(
                isinstance(object_id, str)
                and IDENTIFIER.fullmatch(object_id),
                f"Invalid semantic ID: {object_id!r}",
            )

            _require(
                isinstance(spec, Mapping)
                and spec.get("id") == object_id,
                f"Mismatched object ID: {object_id}",
            )

        documents[name] = doc
        file_hashes[f"{name}.yaml"] = hashlib.sha256(
            payload
        ).hexdigest()

    versions = {
        str(doc.get("catalog_version"))
        for doc in documents.values()
    }

    contracts = {
        str(doc.get("contract_version"))
        for doc in documents.values()
    }

    _require(
        len(versions) == 1
        and re.fullmatch(r"\d+\.\d+\.\d+", next(iter(versions))),
        "Inconsistent catalog versions",
    )

    _require(
        contracts == {SUPPORTED_CONTRACT_VERSION},
        "Unsupported or inconsistent contract version",
    )

    _require(
        all(
            doc.get("database", "soc_warehouse") == "soc_warehouse"
            for doc in documents.values()
        ),
        "Inconsistent database scope",
    )

    facts = documents["facts"]["facts"]
    measures = documents["measures"]["measures"]
    dimensions = documents["dimensions"]["dimensions"]
    relationships = documents["relationships"]["relationships"]

    policy = documents["relationships"].get("join_policy", {})

    _validate_catalog(
        facts,
        measures,
        dimensions,
        relationships,
        policy,
    )

    facts = _freeze(facts)
    measures = _freeze(measures)
    dimensions = _freeze(dimensions)
    relationships = _freeze(relationships)

    measure_index = {
        (fid, mid): binding
        for mid, measure in measures.items()
        for fid, binding in measure["bindings"].items()
    }

    dimension_index = {
        (fid, did): binding
        for did, dimension in dimensions.items()
        for fid, binding in dimension["bindings"].items()
    }

    domains = defaultdict(list)
    retrieval = {}

    for fid, fact in facts.items():
        domains[fact["domain"]].append(fid)

        metadata = fact["retrieval"]

        retrieval[fid] = RetrievalDocument(
            fact_id=fid,
            display_name=fact["display_name"],
            description=fact["description"],
            domain=fact["domain"],
            kind=fact["kind"],
            grain=fact["grain"],
            temporal_scope=str(fact.get("temporal_scope", "")),
            aliases=tuple(metadata.get("aliases", ())),
            keywords=tuple(metadata.get("keywords", ())),
            example_queries=tuple(metadata.get("example_queries", ())),
            measures=tuple(
                mid
                for mid in _ids(fact["supported_measures"])
                if measures[mid].get("enabled", True)
            ),
            dimensions=tuple(
                did
                for did in (
                    _ids(fact["supported_dimensions"])
                    + _ids(fact.get("joined_dimensions", ()))
                )
                if dimensions[did].get("enabled", True)
            ),
        )

    return SemanticCatalog(
        catalog_version=next(iter(versions)),
        contract_version=SUPPORTED_CONTRACT_VERSION,
        database="soc_warehouse",
        fingerprint=_digest(payloads),
        file_hashes=_freeze(file_hashes),
        facts=facts,
        measures=measures,
        dimensions=dimensions,
        relationships=relationships,
        join_policy=_freeze(policy),
        _measure_index=MappingProxyType(measure_index),
        _dimension_index=MappingProxyType(dimension_index),
        _domain_index=_freeze(dict(domains)),
        _documents=MappingProxyType(retrieval),
    )


@lru_cache(maxsize=4)
def _cached_build(payloads):
    return _build_catalog(payloads)


def load_catalog(
    catalog_dir=None,
    *,
    use_cache=True,
    expected_hashes=None,
    expected_fingerprint=None,
):
    """Read all four documents and return a validated immutable catalog."""

    directory = (
        DEFAULT_CATALOG_DIR
        if catalog_dir is None
        else Path(catalog_dir)
    )

    payloads = []

    for name in CATALOG_FILES:
        path = directory / f"{name}.yaml"

        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise CatalogLoadError(
                f"Cannot read catalog file: {path.name}"
            ) from exc

        if not payload.strip():
            raise CatalogLoadError(
                f"Empty catalog file: {path.name}"
            )

        payloads.append((name, payload))

    payloads = tuple(payloads)

    if expected_hashes is not None:
        actual = {
            f"{name}.yaml": hashlib.sha256(payload).hexdigest()
            for name, payload in payloads
        }

        if actual != dict(expected_hashes):
            raise CatalogIntegrityError(
                "Catalog file checksum mismatch"
            )

    if expected_fingerprint is not None:
        if _digest(payloads) != expected_fingerprint:
            raise CatalogIntegrityError(
                "Catalog fingerprint mismatch"
            )

    try:
        return (
            _cached_build(payloads)
            if use_cache
            else _build_catalog(payloads)
        )
    except CatalogError:
        raise
    except (
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise CatalogValidationError(
            f"Malformed catalog structure: {exc}"
        ) from exc


def clear_catalog_cache():
    """Remove cached catalogs without modifying the source files."""
    _cached_build.cache_clear()


def catalog_cache_info():
    """Return cache hit, miss and size statistics."""
    return _cached_build.cache_info()
