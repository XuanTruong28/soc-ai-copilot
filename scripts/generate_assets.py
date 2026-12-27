"""
SOC AI Copilot
Independent Synthetic Asset Generator V2

Inputs:
    configs/synthetic.yaml
    data/manifest.json
    data/processed/dim_cve.parquet
    data/processed/fact_nvd.parquet
    data/processed/fact_kev.parquet
    experiments/results/data_transformation.json

Outputs:
    data/synthetic/v2/dim_pnl.parquet
    data/synthetic/v2/dim_asset.parquet
    data/synthetic/v2/fact_findings.parquet

No dependency on V1.
"""

import hashlib
import json
import math
import random
import sys
import tempfile
import time

from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import polars as pl
import yaml


if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


# ============================================================
# PATHS
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

CONFIG = ROOT / "configs" / "synthetic.yaml"

MANIFEST = ROOT / "data" / "manifest.json"

PROCESSED = ROOT / "data" / "processed"

OUTPUT = ROOT / "data" / "synthetic" / "v2"

TRANSFORM_REPORT = (
    ROOT / "experiments/results/data_transformation.json"
)

REPORT_DIR = ROOT / "experiments/results/v2"

REPORT_FILE = REPORT_DIR / "synthetic_generation.json"


# ============================================================
# EXPLICIT SCHEMA CONTRACT
# ============================================================

PNL_SCHEMA = {
    "pnl_id": pl.String,
    "pnl_name": pl.String,
    "snapshot_date": pl.Date,
    "is_synthetic": pl.Boolean,
}

ASSET_SCHEMA = {
    "asset_id": pl.String,
    "hostname": pl.String,
    "asset_type": pl.String,
    "pnl_id": pl.String,
    "environment": pl.String,
    "asset_criticality": pl.String,
    "scan_status": pl.String,
    "last_scan_date": pl.Date,
    "snapshot_date": pl.Date,
    "is_synthetic": pl.Boolean,
}

FINDING_SCHEMA = {
    "finding_id": pl.String,
    "asset_id": pl.String,
    "cve_id": pl.String,
    "severity": pl.String,
    "cvss_score": pl.Float64,
    "is_kev": pl.Boolean,
    "status_raw": pl.String,
    "status": pl.String,
    "detected_at": pl.Date,
    "sla_days": pl.Int64,
    "due_date": pl.Date,
    "resolved_at": pl.Date,
    "is_overdue": pl.Boolean,
    "snapshot_date": pl.Date,
    "is_synthetic": pl.Boolean,
}


# ============================================================
# COMMON UTILITIES
# ============================================================

def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(block)

    return digest.hexdigest()


def read_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def weighted_choice(rng, distribution):
    keys = sorted(distribution)

    return rng.choices(
        keys,
        weights=[distribution[k] for k in keys],
        k=1
    )[0]


def validate_probability(value, name):
    require(
        0 <= value <= 1,
        f"Invalid probability: {name}"
    )


# ============================================================
# CONFIGURATION
# ============================================================

def load_config():
    print("\n[1/8] LOADING CONFIGURATION")

    cfg = yaml.safe_load(
        CONFIG.read_text(encoding="utf-8-sig")
    )

    require(
        cfg["dataset"]["version"] == "2.0",
        "Expected dataset version 2.0"
    )

    units = cfg["pnl"]
    generation = cfg["generation"]
    exposure = cfg["asset_distribution"]
    prevalence = cfg["cve_distribution"]

    require(
        len({unit["id"] for unit in units}) == len(units),
        "Duplicate PNL IDs"
    )

    require(
        sum(u["asset_count"] for u in units)
        == generation["asset_count"],
        "Asset total mismatch"
    )

    require(
        sum(u["finding_count"] for u in units)
        == generation["finding_count"],
        "Finding total mismatch"
    )

    for name in (
        "status_distribution",
        "asset_criticality_distribution"
    ):
        values = cfg[name].values()

        require(
            all(value >= 0 for value in values)
            and math.isclose(sum(values), 1.0),
            f"Invalid distribution: {name}"
        )

    validate_probability(
        generation["kev_ratio"],
        "kev_ratio"
    )

    validate_probability(
        prevalence["common_cve_ratio"],
        "common_cve_ratio"
    )

    require(
        exposure["high_exposure_ratio"] >= 0
        and exposure["low_exposure_ratio"] >= 0
        and exposure["high_exposure_ratio"]
        + exposure["low_exposure_ratio"] <= 1,
        "Invalid exposure ratios"
    )

    for key in (
        "high_exposure_weight",
        "standard_weight",
        "low_exposure_weight"
    ):
        require(
            exposure[key] > 0,
            f"Invalid weight: {key}"
        )

    require(
        generation["detection_window_days"] > 0,
        "Invalid detection window"
    )

    require(
        prevalence["common_pool_size"] > 0,
        "Invalid common CVE pool size"
    )

    require(
        prevalence["widespread_assets"] > 0,
        "Invalid widespread asset count"
    )

    require(
        all(days > 0 for days in cfg["sla_days"].values()),
        "Invalid SLA policy"
    )

    for unit in units:

        require(
            unit["asset_count"] > 0
            and unit["finding_count"] >= 0,
            "Invalid PNL counts"
        )

        require(
            unit["scan_status"] in ("COMPLETE", "NOT_SCANNED"),
            "Invalid scan status"
        )

        if unit["scan_status"] == "NOT_SCANNED":
            require(
                unit["finding_count"] == 0,
                "Unscanned PNL cannot have findings"
            )

        validate_probability(
            unit.get("missing_cvss_ratio", 0),
            "missing_cvss_ratio"
        )

        require(
            unit["status_format"] in cfg["status_mapping"],
            "Missing status mapping"
        )

    print(f"  Version  : {cfg['dataset']['version']}")
    print(f"  Seed     : {cfg['dataset']['seed']}")
    print(f"  PNLs     : {len(units)}")
    print(f"  Assets   : {generation['asset_count']:,}")
    print(f"  Findings : {generation['finding_count']:,}")

    return cfg


# ============================================================
# INPUT VERIFICATION
# ============================================================

def verify_inputs(cfg):
    print("\n[2/8] VERIFYING REAL DATA SOURCES")

    manifest = read_json(MANIFEST)
    report = read_json(TRANSFORM_REPORT)

    expected = cfg["dataset"]["source_snapshot"]

    require(
        manifest["snapshot_id"] == expected,
        "Unexpected frozen snapshot"
    )

    require(
        manifest["frozen"] is True,
        "Snapshot is not frozen"
    )

    require(
        report["snapshot_id"] == expected,
        "Transformation snapshot mismatch"
    )

    require(
        report["status"] in ("PASS", "PASS_WITH_WARNINGS"),
        "Transformation validation failed"
    )

    hashes = {}

    for table in ("dim_cve", "fact_nvd", "fact_kev"):

        path = PROCESSED / f"{table}.parquet"

        require(
            path.is_file(),
            f"Missing input: {table}"
        )

        actual = sha256_file(path)

        require(
            actual == report["tables"][table]["sha256"],
            f"Checksum mismatch: {table}"
        )

        hashes[table] = actual

        print(f"  [PASS] {table}")

    return hashes


# ============================================================
# REAL CVE CANDIDATES
# ============================================================

def build_cve_pools(cfg, snapshot, rng):
    print("\n[3/8] BUILDING REAL CVE POOLS")

    nvd = pl.read_parquet(
        PROCESSED / "fact_nvd.parquet",
        columns=[
            "cve_id",
            "cvss_score",
            "severity",
            "published_at",
            "is_rejected",
        ]
    )

    kev = pl.read_parquet(
        PROCESSED / "fact_kev.parquet",
        columns=["cve_id"]
    )

    dimension = pl.read_parquet(
        PROCESSED / "dim_cve.parquet",
        columns=["cve_id"]
    )

    kev_ids = set(kev["cve_id"])
    dim_ids = set(dimension["cve_id"])

    candidates = {}

    pools = {
        "normal": [],
        "kev": [],
        "noncritical": [],
        "noncritical_kev": [],
        "missing": [],
    }

    for row in nvd.iter_rows(named=True):

        if row["is_rejected"]:
            continue

        if row["published_at"] is None:
            continue

        published = row["published_at"].date()

        if published > snapshot:
            continue

        cve_id = row["cve_id"]

        require(
            cve_id in dim_ids,
            f"Unregistered CVE: {cve_id}"
        )

        score = row["cvss_score"]
        severity = row["severity"]
        is_kev = cve_id in kev_ids

        if score is not None:
            require(
                math.isfinite(score) and 0 <= score <= 10,
                f"Invalid CVSS: {cve_id}"
            )

        candidates[cve_id] = {
            "severity": severity,
            "score": score,
            "published": published,
            "is_kev": is_kev,
        }

    for cve_id in sorted(candidates):

        info = candidates[cve_id]

        severity = info["severity"]
        score = info["score"]
        is_kev = info["is_kev"]

        if severity is None or score is None:

            if (
                severity is None
                and score is None
                and not is_kev
            ):
                pools["missing"].append(cve_id)

            continue

        if is_kev:

            pools["kev"].append(cve_id)

            if severity != "CRITICAL":
                pools["noncritical_kev"].append(cve_id)

        else:

            pools["normal"].append(cve_id)

            if severity != "CRITICAL":
                pools["noncritical"].append(cve_id)

    for name, pool in pools.items():

        require(
            len(pool) > 0,
            f"Empty candidate pool: {name}"
        )

        print(f"  {name:25} {len(pool):>10,}")

    target_severity = cfg[
        "cve_distribution"
    ]["widespread_severity"]

    require(
        target_severity != "CRITICAL",
        "Widespread CVE must satisfy the no-critical scenario"
    )

    widespread_pool = [
        cve_id for cve_id in pools["normal"]
        if candidates[cve_id]["severity"] == target_severity
        and candidates[cve_id]["published"]
        <= snapshot - timedelta(days=30)
    ]

    require(
        len(widespread_pool) > 0,
        "No eligible widespread CVE"
    )

    widespread_cve = rng.choice(widespread_pool)

    # Reserve this CVE exclusively for the controlled scenario.
    for name in ("normal", "noncritical"):
        pools[name] = [
            cve for cve in pools[name]
            if cve != widespread_cve
        ]

    common = {}

    size = cfg["cve_distribution"]["common_pool_size"]

    for name in sorted(pools):

        source = pools[name]

        common[name] = rng.sample(
            source,
            min(size, len(source))
        )

    print(f"  Widespread CVE: {widespread_cve}")

    return candidates, pools, common, widespread_cve


# ============================================================
# BUSINESS UNITS AND ASSETS
# ============================================================

def generate_assets(cfg, rng, snapshot):
    print("\n[4/8] GENERATING ASSETS")

    pnl_rows = []
    asset_rows = []

    affected_assets = {}
    asset_weights = {}

    index = 0

    clean_count = cfg[
        "generation"
    ]["clean_assets_per_scanned_pnl"]

    exposure = cfg["asset_distribution"]

    for unit in cfg["pnl"]:

        pnl_id = unit["id"]

        scanned = unit["scan_status"] == "COMPLETE"

        pnl_rows.append({
            "pnl_id": pnl_id,
            "pnl_name": unit["name"],
            "snapshot_date": snapshot,
            "is_synthetic": True,
        })

        unit_assets = []

        for _ in range(unit["asset_count"]):

            index += 1

            asset_id = f"AST-{index:05d}"

            unit_assets.append(asset_id)

            asset_rows.append({
                "asset_id": asset_id,
                "hostname": f"srv-{index:05d}",
                "asset_type": "SERVER",
                "pnl_id": pnl_id,
                "environment": rng.choice(
                    cfg["environments"]
                ),
                "asset_criticality": weighted_choice(
                    rng,
                    cfg["asset_criticality_distribution"]
                ),
                "scan_status": unit["scan_status"],
                "last_scan_date": snapshot if scanned else None,
                "snapshot_date": snapshot,
                "is_synthetic": True,
            })

        if not scanned:
            affected_assets[pnl_id] = []
            asset_weights[pnl_id] = []

            print(
                f"  {pnl_id}: {len(unit_assets)} unscanned"
            )

            continue

        require(
            0 <= clean_count < len(unit_assets),
            "Invalid clean asset count"
        )

        rng.shuffle(unit_assets)

        affected = unit_assets[clean_count:]

        high_count = round(
            len(affected) * exposure["high_exposure_ratio"]
        )

        low_count = round(
            len(affected) * exposure["low_exposure_ratio"]
        )

        weights = []

        for position in range(len(affected)):

            if position < high_count:
                weight = exposure["high_exposure_weight"]

            elif position < high_count + low_count:
                weight = exposure["low_exposure_weight"]

            else:
                weight = exposure["standard_weight"]

            weights.append(weight)

        affected_assets[pnl_id] = affected
        asset_weights[pnl_id] = weights

        print(
            f"  {pnl_id}: {len(unit_assets)} assets"
            f" | affected={len(affected)}"
            f" | clean={clean_count}"
        )

    pnl = pl.DataFrame(
        pnl_rows,
        schema=PNL_SCHEMA
    ).sort("pnl_id")

    assets = pl.DataFrame(
        asset_rows,
        schema=ASSET_SCHEMA
    ).sort("asset_id")

    return pnl, assets, affected_assets, asset_weights


# ============================================================
# CVE SELECTION
# ============================================================

def select_cve(
    rng,
    pool_name,
    pools,
    common,
    used,
    common_ratio
):

    if rng.random() < common_ratio:

        available = [
            cve for cve in common[pool_name]
            if cve not in used
        ]

        if available:
            return rng.choice(available)

    pool = pools[pool_name]

    for _ in range(100):
        cve = rng.choice(pool)

        if cve not in used:
            return cve

    remaining = [
        cve for cve in pool
        if cve not in used
    ]

    require(
        len(remaining) > 0,
        f"Insufficient unique CVEs in {pool_name}"
    )

    return rng.choice(remaining)


# ============================================================
# FINDING GENERATION
# ============================================================

def generate_findings(
    cfg,
    rng,
    snapshot,
    affected_assets,
    asset_weights,
    candidates,
    pools,
    common,
    widespread_cve
):
    print("\n[5/8] GENERATING FINDINGS")

    generation = cfg["generation"]
    prevalence = cfg["cve_distribution"]

    rows = []

    used = defaultdict(set)

    units = [
        unit for unit in cfg["pnl"]
        if unit["finding_count"] > 0
    ]

    widespread_count = prevalence["widespread_assets"]

    base, remainder = divmod(
        widespread_count,
        len(units)
    )

    for index, unit in enumerate(units):

        pnl_id = unit["id"]

        assets = affected_assets[pnl_id]
        weights = asset_weights[pnl_id]

        total = unit["finding_count"]

        require(
            total >= len(assets) > 0,
            f"Invalid allocation: {pnl_id}"
        )

        forced_count = base + int(index < remainder)

        require(
            forced_count <= len(assets),
            f"Insufficient assets in {pnl_id}"
        )

        forced_assets = rng.sample(
            assets,
            forced_count
        )

        kev_count = round(
            total * generation["kev_ratio"]
        )

        missing_count = round(
            total * unit.get("missing_cvss_ratio", 0)
        )

        normal_count = (
            total
            - kev_count
            - missing_count
            - forced_count
        )

        require(
            normal_count >= 0,
            "Invalid finding quotas"
        )

        if unit["scenario"] == "NO_CRITICAL":
            normal_pool = "noncritical"
            kev_pool = "noncritical_kev"
        else:
            normal_pool = "normal"
            kev_pool = "kev"

        categories = (
            [normal_pool] * normal_count
            + [kev_pool] * kev_count
            + ["missing"] * missing_count
        )

        rng.shuffle(categories)

        # Guarantee at least one finding per affected asset.
        schedule = list(assets)

        schedule.extend(
            rng.choices(
                assets,
                weights=weights,
                k=total - len(assets)
            )
        )

        for asset_id in forced_assets:
            schedule.remove(asset_id)

        rng.shuffle(schedule)

        require(
            len(schedule) == len(categories),
            "Finding schedule mismatch"
        )

        assignments = [
            (asset_id, "widespread")
            for asset_id in forced_assets
        ]

        assignments.extend(zip(schedule, categories))

        rng.shuffle(assignments)

        for asset_id, category in assignments:

            if category == "widespread":

                cve_id = widespread_cve

            else:

                cve_id = select_cve(
                    rng,
                    category,
                    pools,
                    common,
                    used[asset_id],
                    prevalence["common_cve_ratio"]
                )

            require(
                cve_id not in used[asset_id],
                "Duplicate asset-CVE pair"
            )

            used[asset_id].add(cve_id)

            meta = candidates[cve_id]

            severity = meta["severity"]

            earliest = max(
                snapshot - timedelta(
                    days=generation["detection_window_days"]
                ),
                meta["published"]
            )

            available_days = (snapshot - earliest).days

            require(
                available_days >= 0,
                "Invalid detection date range"
            )

            detected_at = earliest + timedelta(
                days=rng.randint(0, available_days)
            )

            status = weighted_choice(
                rng,
                cfg["status_distribution"]
            )

            status_raw = cfg["status_mapping"][
                unit["status_format"]
            ][status]

            sla_days = cfg["sla_days"].get(severity)

            due_date = (
                detected_at + timedelta(days=sla_days)
                if sla_days is not None
                else None
            )

            resolved_at = None

            if status == "RESOLVED":

                resolved_at = detected_at + timedelta(
                    days=rng.randint(
                        0,
                        (snapshot - detected_at).days
                    )
                )

            is_overdue = (
                status != "RESOLVED"
                and due_date < snapshot
                if due_date is not None
                else None
            )

            rows.append({
                "finding_id": f"FND-{len(rows)+1:06d}",
                "asset_id": asset_id,
                "cve_id": cve_id,
                "severity": severity,
                "cvss_score": meta["score"],
                "is_kev": meta["is_kev"],
                "status_raw": status_raw,
                "status": status,
                "detected_at": detected_at,
                "sla_days": sla_days,
                "due_date": due_date,
                "resolved_at": resolved_at,
                "is_overdue": is_overdue,
                "snapshot_date": snapshot,
                "is_synthetic": True,
            })

        print(
            f"  {pnl_id}: {total:,} findings"
            f" | KEV={kev_count}"
            f" | Missing={missing_count}"
        )

    return pl.DataFrame(
        rows,
        schema=FINDING_SCHEMA
    ).sort("finding_id")


# ============================================================
# QUALITY VALIDATION
# ============================================================

def validate(
    cfg,
    snapshot,
    pnl,
    assets,
    findings,
    candidates,
    widespread_cve
):

    print("\n[6/8] DATA QUALITY VALIDATION")

    def check(label, condition):
        require(condition, label)
        print(f"  [PASS] {label}")

    check(
        "PNL schema contract",
        dict(pnl.schema) == PNL_SCHEMA
    )

    check(
        "Asset schema contract",
        dict(assets.schema) == ASSET_SCHEMA
    )

    check(
        "Finding schema contract",
        dict(findings.schema) == FINDING_SCHEMA
    )

    check(
        "PNL count",
        pnl.height == len(cfg["pnl"])
    )

    check(
        "Asset count",
        assets.height == cfg["generation"]["asset_count"]
    )

    check(
        "Finding count",
        findings.height == cfg["generation"]["finding_count"]
    )

    for table, key in (
        (pnl, "pnl_id"),
        (assets, "asset_id"),
        (findings, "finding_id")
    ):
        check(
            f"Unique and non-null {key}",
            table[key].n_unique() == table.height
            and table[key].null_count() == 0
        )

    check(
        "Unique hostnames",
        assets["hostname"].n_unique() == assets.height
    )

    check(
        "Unique asset-CVE pairs",
        findings.unique(
            subset=["asset_id", "cve_id"]
        ).height == findings.height
    )

    check(
        "Valid asset PNL references",
        set(assets["pnl_id"]) <= set(pnl["pnl_id"])
    )

    check(
        "Valid finding asset references",
        set(findings["asset_id"]) <= set(assets["asset_id"])
    )

    check(
        "Real eligible CVEs only",
        set(findings["cve_id"]) <= set(candidates)
    )

    check(
        "Controlled widespread CVE",
        findings.filter(
            pl.col("cve_id") == widespread_cve
        )["asset_id"].n_unique()
        == cfg["cve_distribution"]["widespread_assets"]
    )

    asset_pnl = dict(
        assets.select(
            "asset_id", "pnl_id"
        ).iter_rows()
    )

    units = {
        unit["id"]: unit
        for unit in cfg["pnl"]
    }

    for row in findings.iter_rows(named=True):

        cve = candidates[row["cve_id"]]

        require(
            row["severity"] == cve["severity"],
            "Severity mismatch"
        )

        require(
            row["cvss_score"] == cve["score"],
            "CVSS mismatch"
        )

        require(
            row["is_kev"] == cve["is_kev"],
            "KEV membership mismatch"
        )

        require(
            cve["published"] <= row["detected_at"] <= snapshot,
            "Invalid detection date"
        )

        unit = units[asset_pnl[row["asset_id"]]]

        require(
            unit["scan_status"] == "COMPLETE",
            "Finding assigned to an unscanned asset"
        )

        require(
            row["status_raw"] == cfg["status_mapping"][
                unit["status_format"]
            ][row["status"]],
            "Invalid status mapping"
        )

        if row["status"] == "RESOLVED":

            require(
                row["resolved_at"] is not None
                and row["detected_at"]
                <= row["resolved_at"] <= snapshot,
                "Invalid resolution date"
            )

        else:
            require(
                row["resolved_at"] is None,
                "Unresolved finding has resolution date"
            )

        days = cfg["sla_days"].get(row["severity"])

        expected_due = (
            row["detected_at"] + timedelta(days=days)
            if days is not None
            else None
        )

        expected_overdue = (
            row["status"] != "RESOLVED"
            and expected_due < snapshot
            if expected_due is not None
            else None
        )

        require(
            row["sla_days"] == days
            and row["due_date"] == expected_due
            and row["is_overdue"] == expected_overdue,
            "Invalid SLA business rule"
        )

    print("  [PASS] CVSS and severity match NVD")
    print("  [PASS] KEV membership verified")
    print("  [PASS] Temporal integrity")
    print("  [PASS] SLA business rules")
    print("  [PASS] Raw status mapping")

    joined = findings.join(
        assets.select(["asset_id", "pnl_id"]),
        on="asset_id",
        how="left"
    )

    check(
        "No finding multiplication after JOIN",
        joined.height == findings.height
    )

    summary = []

    for unit in cfg["pnl"]:

        unit_id = unit["id"]

        a = assets.filter(
            pl.col("pnl_id") == unit_id
        )

        f = joined.filter(
            pl.col("pnl_id") == unit_id
        )

        scanned = a.filter(
            pl.col("scan_status") == "COMPLETE"
        ).height

        affected = f["asset_id"].n_unique()

        critical = f.filter(
            pl.col("severity") == "CRITICAL"
        ).height

        missing = f["cvss_score"].null_count()

        check(
            f"{unit_id} asset count",
            a.height == unit["asset_count"]
        )

        check(
            f"{unit_id} finding count",
            f.height == unit["finding_count"]
        )

        check(
            f"{unit_id} KEV quota",
            f.filter(pl.col("is_kev")).height
            == round(
                f.height * cfg["generation"]["kev_ratio"]
            )
        )

        check(
            f"{unit_id} missing CVSS quota",
            missing == round(
                f.height * unit.get("missing_cvss_ratio", 0)
            )
        )

        if unit["scan_status"] == "COMPLETE":

            check(
                f"{unit_id} scan coverage",
                scanned == a.height
                and a["last_scan_date"].null_count() == 0
            )

            check(
                f"{unit_id} clean asset scenario",
                a.height - affected
                == cfg["generation"]["clean_assets_per_scanned_pnl"]
            )

        else:

            check(
                f"{unit_id} missing scan scenario",
                scanned == 0
                and f.height == 0
                and a["last_scan_date"].null_count() == a.height
            )

        if unit["scenario"] == "NO_CRITICAL":

            check(
                f"{unit_id} true zero scenario",
                critical == 0
                and missing == 0
                and f["severity"].null_count() == 0
            )

        summary.append({
            "pnl_id": unit_id,
            "assets": a.height,
            "scanned": scanned,
            "affected": affected,
            "findings": f.height,
            "unique_cves": f["cve_id"].n_unique(),
            "critical": critical if scanned else None,
            "kev": int(f["is_kev"].sum()) if scanned else None,
            "overdue": int(
                f["is_overdue"].sum()
            ) if scanned else None,
            "missing_cvss": missing if scanned else None,
        })

    return summary


# ============================================================
# DISTRIBUTION STATISTICS
# ============================================================

def statistics(findings):

    by_cve = findings.group_by(
        "cve_id"
    ).len()["len"]

    by_asset = findings.group_by(
        "asset_id"
    ).len()["len"]

    stats = {
        "total_findings": findings.height,
        "affected_assets": findings["asset_id"].n_unique(),
        "unique_cves": findings["cve_id"].n_unique(),
        "avg_assets_per_cve": round(by_cve.mean(), 4),
        "median_assets_per_cve": by_cve.median(),
        "max_assets_per_cve": by_cve.max(),
        "single_asset_cves": int((by_cve == 1).sum()),
        "cves_10_plus_assets": int((by_cve >= 10).sum()),
        "cves_20_plus_assets": int((by_cve >= 20).sum()),
        "cves_50_plus_assets": int((by_cve >= 50).sum()),
        "cves_100_plus_assets": int((by_cve >= 100).sum()),
        "min_findings_per_affected_asset": by_asset.min(),
        "max_findings_per_affected_asset": by_asset.max(),
        "avg_findings_per_affected_asset": round(
            by_asset.mean(), 4
        ),
        "median_findings_per_affected_asset": by_asset.median(),
        "kev_findings": int(findings["is_kev"].sum()),
        "missing_cvss": findings["cvss_score"].null_count(),
        "overdue_findings": int(findings["is_overdue"].sum()),
        "unknown_overdue": findings["is_overdue"].null_count(),
    }

    return stats


# ============================================================
# OUTPUT
# ============================================================

def save_tables(tables):

    print("\n[7/8] SAVING V2 TABLES")

    OUTPUT.mkdir(parents=True, exist_ok=True)

    result = {}

    with tempfile.TemporaryDirectory(
        dir=OUTPUT,
        prefix="stage_"
    ) as tmp:

        stage = Path(tmp)

        for name, df in tables.items():

            path = stage / f"{name}.parquet"

            df.write_parquet(
                path,
                compression="zstd"
            )

            stored = pl.read_parquet(path)

            require(
                stored.schema == df.schema
                and stored.equals(df),
                f"Parquet verification failed: {name}"
            )

            destination = OUTPUT / path.name

            if destination.exists():

                existing = pl.read_parquet(destination)

                require(
                    existing.schema == df.schema
                    and existing.equals(df),
                    f"Existing V2 differs: {name}. "
                    "Existing data preserved."
                )

                print(f"  [REPRODUCIBLE] {name}")

        for name, df in tables.items():

            path = stage / f"{name}.parquet"
            destination = OUTPUT / path.name

            if not destination.exists():
                path.replace(destination)

            result[name] = {
                "rows": df.height,
                "columns": df.width,
                "size_bytes": destination.stat().st_size,
                "sha256": sha256_file(destination),
                "schema": {
                    key: str(value)
                    for key, value in df.schema.items()
                },
                "null_counts": df.null_count().row(
                    0, named=True
                ),
            }

            print(
                f"  [SAVED] {name}: "
                f"{df.height:,} rows"
            )

    return result


# ============================================================
# MAIN
# ============================================================

def main():

    started = time.perf_counter()

    print("=" * 72)
    print("SOC AI COPILOT - INDEPENDENT SYNTHETIC GENERATOR V2")
    print("=" * 72)

    cfg = load_config()

    seed = cfg["dataset"]["seed"]

    rng = random.Random(seed)

    snapshot = date.fromisoformat(
        cfg["dataset"]["snapshot_date"]
    )

    hashes = verify_inputs(cfg)

    candidates, pools, common, widespread = build_cve_pools(
        cfg,
        snapshot,
        rng
    )

    pnl, assets, affected, weights = generate_assets(
        cfg,
        rng,
        snapshot
    )

    findings = generate_findings(
        cfg,
        rng,
        snapshot,
        affected,
        weights,
        candidates,
        pools,
        common,
        widespread
    )

    summary = validate(
        cfg,
        snapshot,
        pnl,
        assets,
        findings,
        candidates,
        widespread
    )

    stats = statistics(findings)

    output = save_tables({
        "dim_pnl": pnl,
        "dim_asset": assets,
        "fact_findings": findings,
    })

    print("\n[8/8] GENERATING REPORT")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report = {
        "dataset": cfg["dataset"],
        "status": "PASS",
        "independent_generation": True,
        "seed": seed,
        "input_sha256": hashes,
        "config_sha256": sha256_file(CONFIG),
        "generator_sha256": sha256_file(Path(__file__)),
        "python_version": sys.version,
        "polars_version": pl.__version__,
        "pyyaml_version": yaml.__version__,
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "tables": output,
        "statistics": stats,
        "pnl_summary": summary,
        "controlled_widespread_cve": widespread,
        "status_distribution": (
            findings.group_by("status")
            .len()
            .sort("status")
            .to_dicts()
        ),
        "severity_distribution": (
            findings.group_by("severity")
            .len()
            .sort("severity")
            .to_dicts()
        ),
        "duration_seconds": round(
            time.perf_counter() - started, 2
        ),
    }

    REPORT_FILE.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    pl.Config.set_tbl_width_chars(180)
    pl.Config.set_tbl_cols(15)
    pl.Config.set_tbl_rows(20)

    print("\n========== PNL SUMMARY ==========\n")

    print(pl.DataFrame(summary))

    print("\n========== STATUS DISTRIBUTION ==========\n")

    print(
        findings.group_by("status")
        .len()
        .sort("len", descending=True)
    )

    print("\n========== SEVERITY DISTRIBUTION ==========\n")

    print(
        findings.group_by("severity")
        .len()
        .sort("len", descending=True)
    )

    print("\n" + "=" * 72)
    print("SYNTHETIC DATASET V2 SUMMARY")
    print("=" * 72)

    for key, value in stats.items():
        print(f"{key:40} {value:>12,}")

    print("-" * 72)

    print(f"Version       : {cfg['dataset']['version']}")
    print(f"Seed          : {seed}")
    print(f"Snapshot      : {snapshot}")
    print(f"Business units: {pnl.height}")
    print(f"Assets        : {assets.height:,}")
    print(f"Widespread CVE: {widespread}")
    print(f"Duration      : {report['duration_seconds']} seconds")

    print("V1 dependency : NONE")
    print("Status        : PASS")

    print(f"\nOutput: {OUTPUT}")
    print(f"Report: {REPORT_FILE}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[FAIL] {type(exc).__name__}: {exc}")
        raise
