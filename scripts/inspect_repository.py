"""SOC AI Copilot repository and historical evidence inspection."""

import ast
import hashlib
import importlib.metadata as metadata
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tokenize

from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "experiments/results"

SOURCE_HASHES = {
    "scripts/validate_data.py":
        "09688C0F2E5438ECD860F046E246E10996B74DAE43678F70EAB36CEBD286921B",
    "scripts/transform_data.py":
        "CD4B8C65D9FCF0B7DB32E3D5B8E9F64CB3B84B66A151AA92E96CF454A8560FD7",
    "scripts/generate_assets.py":
        "306D52A89D9AE7014268AF3C219EA5C7B666B3A0EFA7400213A9660201973F50",
    "scripts/audit_data.py":
        "39EEF951FFD9EE18F7DB1BB8D7594BD5F6713BED7BDFBEF624964DD9841885D1",
    "scripts/setup_permissions.py":
        "F405C95889840B1A137BF06603AF70ED91E56A940358D0727F8D91953B8809A7",
    "scripts/generate_schema.py":
        "913CBE4677C991DD0BBC411F81E9A2AF53D55DF89D8AE93325DCED3234265901",
    "scripts/load_data.py":
        "79B2575AAC70955334E0428FB362FEE505EBF36E87E9697B9AC203AAE38B21C4",
    "scripts/validate_ticket_snapshot.py":
        "F5C8743D321B6C57FBFCCFDA7C6E8DD2BF438D2DFC513DE7BE02983AC58C362A",
    "scripts/validate_business_metrics.py":
        "ABED86A1A4C2D7675E2505A3691D37B028E58CE8DF7DD2C71712E11AEA8A701B",
    "warehouse/schema.sql":
        "5C0896EDC79B434A321ACCCAFE692D3F477F2D946EDCF452CF95D552AF082605",
    "warehouse/views.sql":
        "A5E8F9354AC54F741B7B960D14B72073F2AF16BE50C75F7F113DA18233AAA39C",
    "configs/synthetic.yaml":
        "78C1B7B8CC947E0B354AA9B1127BDF4DE9A2A95F12AD062E26617F99365FF60C",
}

V2_HASHES = {
    "dim_pnl":
        "f6fa366097dab01e76de6877b89536effbba195acc1266599fd37c1e2f3e2408",
    "dim_asset":
        "febc269edbcdf26eea2c7125d68ec8c201d53080ae6f8add32ced785220c573e",
    "fact_findings":
        "ef42682dab82196bf8129db5a0559b80ec35337d735dc00668d1bddba4eea57d",
}

TABLES = {
    "dim_cve": 438469,
    "fact_nvd": 203947,
    "fact_kev": 1867,
    "fact_epss": 434025,
    "fact_tickets": 24918,
    "fact_ticket_events": 141712,
    "dim_pnl": 5,
    "dim_asset": 1000,
    "fact_findings": 15000,
}

EXCLUDED = {
    ".venv", ".git", "__pycache__", "archive",
    "exports", "backup", "backups", ".pytest_cache",
    "node_modules", ".mypy_cache", ".ruff_cache",
    "build", "dist", ".idea", ".vscode",
}

START = time.monotonic()
CHECKS = []
REPORT_RESULTS = {}
COUNTS = Counter()
STATS = Counter()
CURRENT = ""
TIMINGS = {}


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            result.update(block)
    return result.hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def rel(path):
    return path.relative_to(ROOT).as_posix()


def safe(value):
    text = str(value)
    text = text.replace(str(ROOT), "<PROJECT>")
    text = text.replace(str(Path.home()), "<HOME>")
    text = re.sub(
        r"(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/\s]+",
        "<HOME>", text
    )
    text = re.sub(r"(?i)(https?|ssh|git)://\S+", "<URL>", text)
    text = re.sub(
        r"(?i)(password|token|secret|api[_-]?key|authorization)"
        r"\s*[:=]\s*\S+",
        r"\1=<REDACTED>", text
    )
    return text[:300]


def record(status, message):
    message = safe(message)
    COUNTS[status] += 1
    CHECKS.append({
        "section": CURRENT,
        "status": status,
        "name": message,
    })
    print(f"[{status}] {message}")


def check(condition, message, bad="FAIL"):
    record("PASS" if condition else bad, message)


def info(message):
    print("[INFO]", safe(message))


def section(title, function):
    global CURRENT

    CURRENT = title
    start = time.monotonic()

    print("\n" + "=" * 82)
    print(title)
    print("=" * 82)

    try:
        function()
    except Exception as exc:
        record("FAIL", f"Section interrupted: {type(exc).__name__}")
    finally:
        TIMINGS[title] = round(time.monotonic() - start, 3)


def command(args, timeout=15):
    try:
        process = subprocess.run(
            args,
            cwd=ROOT,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            env={
                **os.environ,
                "GIT_OPTIONAL_LOCKS": "0",
                "GIT_TERMINAL_PROMPT": "0",
                "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                "PIP_NO_INPUT": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        return (
            "SUCCESS" if process.returncode == 0 else "NON_ZERO_EXIT",
            process.returncode,
            process.stdout.strip(),
            process.stderr.strip(),
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT", None, "", ""
    except FileNotFoundError:
        return "COMMAND_NOT_FOUND", None, "", ""
    except PermissionError:
        return "PERMISSION_DENIED", None, "", ""
    except OSError:
        return "OS_ERROR", None, "", ""


def environment():
    check(
        Path(sys.prefix).resolve() == (ROOT / ".venv").resolve(),
        "Project virtual environment",
    )

    check(sys.flags.isolated == 1, "Python isolated mode")
    check(sys.dont_write_bytecode, "Bytecode disabled")

    info(f"Python version: {sys.version.split()[0]}")

    if sys.version_info[:2] != (3, 12):
        record("WARN", "Python differs from reference 3.12")

    for folder in (
        "scripts",
        "configs",
        "warehouse",
        "docs",
        "experiments/results",
        "data/processed",
        "data/synthetic/v2",
        "semantic_layer",
        "semantic_layer/catalog",
        "tests",
    ):
        check((ROOT / folder).is_dir(), folder)

    required_files = [
        ".env",
        ".env.example",
        ".gitignore",
        "requirements.txt",
        "data/manifest.json",
        "configs/synthetic.example.yaml",
        "warehouse/schema.sql",
        "warehouse/views.sql",
        "docs/architecture.md",
        "docs/data_dictionary.md",
        "docs/data_sources.md",
        "docs/evaluation.md",
        "docs/RUNBOOK.md",
    ]

    for name in required_files:
        path = ROOT / name

        check(
            path.is_file()
            and path.resolve() == path
            and path.stat().st_size > 0,
            f"Required project file: {name}",
        )

    compose = [
        name for name in (
            "compose.yaml",
            "compose.yml",
            "docker-compose.yml",
            "docker-compose.yaml",
        )
        if (ROOT / name).is_file()
    ]

    check(bool(compose), "Compose configuration available")

    if len(compose) > 1:
        record("WARN", "Multiple Compose configurations")

    import yaml

    original = ROOT / "configs/synthetic.yaml"
    template = ROOT / "configs/synthetic.example.yaml"

    if original.is_file() and template.is_file():
        original_yaml = yaml.safe_load(
            original.read_text(encoding="utf-8-sig")
        )

        template_yaml = yaml.safe_load(
            template.read_text(encoding="utf-8-sig")
        )

        check(
            original_yaml == template_yaml,
            "Synthetic template preserves parsed configuration",
        )

    else:
        record(
            "UNVERIFIED",
            "Local frozen configuration or template unavailable",
        )

    info("Runtime credentials are not displayed")
    info("Only project-owned technical documentation is required")


def source_integrity():
    for name, expected in SOURCE_HASHES.items():
        p = ROOT / name
        try:
            if not p.is_file():
                record("FAIL", f"MISSING: {name}")
            elif p.resolve() != p:
                record("FAIL", f"Unexpected redirected source: {name}")
            elif digest(p).upper() == expected:
                STATS["source"] += 1
                record("PASS", f"MATCH: {name}")
            else:
                record("CHANGED", name)
        except OSError:
            record("FAIL", f"UNREADABLE: {name}")

    for name in (
        "scripts/inspect_schema.py",
        "scripts/inspect_repository.py",
    ):
        p = ROOT / name
        check(
            p.is_file() and p.stat().st_size > 0,
            f"New inspection script available: {name}",
        )

    info("New scripts are separate from the 12-file reference checkpoint")


def dataset():
    business = read_json(RESULTS / "business_metrics_validation.json")

    manifest_path = ROOT / "data/manifest.json"
    manifest = read_json(manifest_path)

    check(isinstance(manifest, dict), "Manifest is valid JSON object")

    values = []

    for key in ("snapshot", "snapshot_id", "snapshot_name", "dataset_id"):
        value = manifest.get(key)

        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, dict):
            for subkey in ("id", "name", "snapshot_id"):
                if isinstance(value.get(subkey), str):
                    values.append(value[subkey])

    if values:
        check(
            set(values) == {"soc-week1-v1"},
            "Snapshot identifier soc-week1-v1",
        )
    else:
        record("UNVERIFIED", "Manifest identifier structure unknown")

    reference = business.get("manifest_sha256")

    if isinstance(reference, str) and re.fullmatch(
        r"[a-fA-F0-9]{64}", reference
    ):
        check(
            digest(manifest_path) == reference.lower(),
            "Manifest checksum matches Step 9.5",
        )
    else:
        record("UNVERIFIED", "Missing manifest checksum")

    import yaml

    config = yaml.safe_load(
        (ROOT / "configs/synthetic.yaml").read_text(encoding="utf-8-sig")
    )

    if not isinstance(config, dict):
        record("FAIL", "Invalid synthetic YAML structure")
        return

    candidates = [config]
    candidates.extend(
        config[k] for k in ("synthetic", "generation", "dataset", "metadata")
        if isinstance(config.get(k), dict)
    )

    def lookup(keys):
        return [
            part[key] for part in candidates
            for key in keys if key in part
        ]

    versions = lookup(("version", "synthetic_version"))
    seeds = lookup(("seed", "random_seed"))

    if versions:
        check(
            all(str(v) in ("2.0", "2", "v2", "V2") for v in versions),
            "Synthetic version V2",
        )
    else:
        record("UNVERIFIED", "Synthetic version unknown")

    if seeds:
        check(all(str(v) == "42" for v in seeds), "Synthetic seed 42")
    else:
        record("UNVERIFIED", "Synthetic seed unknown")

    check(
        not any(v not in (None, "", False)
                for v in lookup(("base_version",))),
        "No active base_version in inspected configuration",
    )

    refs = business.get("source_files", {})
    expected_paths = set()

    for name in TABLES:
        directory = (
            "data/synthetic/v2"
            if name in V2_HASHES
            else "data/processed"
        )

        p = ROOT / directory / f"{name}.parquet"
        expected_paths.add(p)

        if not p.is_file():
            record("FAIL", f"Missing Parquet: {name}")
            continue

        if p.resolve() != p:
            record("FAIL", f"Unexpected redirected Parquet: {name}")
            continue

        actual = digest(p)

        if name in V2_HASHES:
            if actual == V2_HASHES[name]:
                STATS["v2"] += 1
                record("PASS", f"{name}: pinned V2 hash")
            else:
                record("FAIL", f"{name}: V2 hash mismatch")

        item = refs.get(name, {})
        expected = item.get("sha256") if isinstance(item, dict) else None

        if not isinstance(expected, str):
            record("UNVERIFIED", f"{name}: missing business reference")
        elif actual == expected.lower():
            STATS["parquet"] += 1
            record("PASS", f"{name}: historical checksum")
        else:
            record("FAIL", f"{name}: historical checksum mismatch")

    for directory in ("data/processed", "data/synthetic/v2"):
        for p in (ROOT / directory).rglob("*.parquet"):
            if p not in expected_paths:
                record("WARN", f"Extra Parquet: {rel(p)}")

    for name in V2_HASHES:
        check(
            not (ROOT / "data/processed" / f"{name}.parquet").exists(),
            f"No legacy processed copy: {name}",
        )

    info("Active registry contains six processed and three V2 tables")
    info("No V1 Parquet content loaded")


def extract_flags(items):
    if isinstance(items, dict):
        items = list(items.values())

    if not isinstance(items, list) or not items:
        return None

    flags = []

    for item in items:
        if type(item) is bool:
            flags.append(item)
        elif isinstance(item, dict):
            value = None

            for key in ("passed", "ok", "success", "Passed", "OK"):
                if type(item.get(key)) is bool:
                    value = item[key]
                    break

            if value is None:
                status = str(
                    item.get("status", item.get("Status", ""))
                ).upper()

                if status in ("PASS", "PASSED", "SUCCESS"):
                    value = True
                elif status in ("FAIL", "FAILED", "ERROR"):
                    value = False

            if value is None:
                return None

            flags.append(value)
        else:
            return None

    return flags


def inspect_report(label, pattern, expected):
    matches = [
        p for p in RESULTS.glob(pattern)
        if p.is_file() and not p.is_symlink()
    ]

    if not matches:
        record("UNVERIFIED", f"{label}: report missing")
        REPORT_RESULTS[label] = {"status": "MISSING"}
        return

    p = max(matches, key=lambda x: x.stat().st_mtime_ns)

    info(f"Reading {rel(p)}")

    try:
        doc = read_json(p)
    except (ValueError, OSError):
        record("FAIL", f"{label}: invalid JSON")
        REPORT_RESULTS[label] = {"status": "INVALID_JSON"}
        return

    if not isinstance(doc, dict):
        record("UNVERIFIED", f"{label}: unsupported root structure")
        return

    summary = doc.get("summary", doc)

    if not isinstance(summary, dict):
        record("UNVERIFIED", f"{label}: unsupported summary")
        return

    passed = summary.get("passed")
    failed = summary.get("failed")
    total = summary.get("total", summary.get("total_checks"))
    declared = str(
        summary.get("status", doc.get("status", ""))
    ).upper()

    start_index = len(CHECKS)

    if type(passed) is not int or type(failed) is not int:
        record("UNVERIFIED", f"{label}: missing integer counters")
        return

    check(passed >= 0 and failed >= 0, f"{label}: valid counters")
    check(failed == 0, f"{label}: failed={failed}")

    if expected is not None:
        check(
            passed == expected,
            f"{label}: passed={passed}, reference={expected}",
            "CHANGED",
        )
    else:
        check(passed > 0, f"{label}: non-empty inspection")

    if total is not None:
        check(
            type(total) is int and total == passed + failed,
            f"{label}: counter consistency",
        )

    if declared:
        check(
            declared in (
                "PASS", "PASSED", "SUCCESS",
                "READY", "READY FOR NEW CHAT",
            ),
            f"{label}: declared status",
        )
    else:
        record("UNVERIFIED", f"{label}: missing declared status")

    items = doc.get("checks")
    flags = extract_flags(items)

    if flags is not None:
        check(
            len(flags) == passed + failed,
            f"{label}: check list size",
        )
        check(
            sum(flags) == passed and len(flags) - sum(flags) == failed,
            f"{label}: item results agree with summary",
        )
    else:
        info(f"{label}: summary verification only")

    warning_count = summary.get("warnings", 0)

    if isinstance(warning_count, list):
        warning_count = len(warning_count)

    if type(warning_count) is int and warning_count > 0:
        record("WARN", f"{label}: {warning_count} historical warnings")

    if doc.get("errors"):
        record("FAIL", f"{label}: non-empty error collection")

    snapshot = doc.get("snapshot_id", summary.get("snapshot_id"))

    if isinstance(snapshot, str):
        check(
            snapshot == "soc-week1-v1",
            f"{label}: snapshot identifier",
        )

    if label == "Data audit":
        reference = summary.get("audit_script_sha256")

        if isinstance(reference, str):
            check(
                reference.lower() == digest(ROOT / "scripts/audit_data.py"),
                "Data audit: source script hash",
            )

    if label == "Schema inspection":
        check(
            doc.get("report_type") == "schema_inspection",
            "Schema: report type",
        )

        check(
            doc.get("script_sha256") ==
            digest(ROOT / "scripts/inspect_schema.py"),
            "Schema: current inspection script hash",
        )

        check(
            doc.get("ddl_sha256") ==
            digest(ROOT / "warehouse/schema.sql"),
            "Schema: current DDL hash",
        )

        totals = doc.get("totals", {})

        for key, value in {
            "rows": 1260943,
            "columns": 105,
            "nullable": 26,
            "low_cardinality": 34,
        }.items():
            check(
                totals.get(key) == value,
                f"Schema: {key}={value}",
            )

        schema_tables = doc.get("tables", {})

        check(
            set(schema_tables) == set(TABLES),
            "Schema: nine registered tables",
        )

        for name, expected_rows in TABLES.items():
            source = schema_tables.get(name, {})

            directory = (
                "data/synthetic/v2"
                if name in V2_HASHES
                else "data/processed"
            )

            active = ROOT / directory / f"{name}.parquet"

            check(
                source.get("rows") == expected_rows,
                f"Schema: {name} row count",
            )

            check(
                source.get("path") == rel(active)
                and active.is_file()
                and active.resolve() == active
                and source.get("sha256") == digest(active),
                f"Schema: {name} evidence matches current file",
            )

    if label == "Business metrics":
        check(
            doc.get("physical_rows") == 1260943,
            "Business metrics: physical rows",
        )
        check(
            doc.get("snapshot_rows") == 248938,
            "Business metrics: historical rows",
        )
        check(
            summary.get("logged_queries") == 34,
            "Business metrics: 34 logged queries",
        )


    recent = CHECKS[start_index:]

    bad = [
        item["status"] for item in recent
        if item["status"] in ("FAIL", "UNVERIFIED", "CHANGED", "WARN")
    ]

    state = "PASS" if not bad else (
        "FAIL" if "FAIL" in bad else "REVIEW"
    )

    REPORT_RESULTS[label] = {
        "path": rel(p),
        "sha256": digest(p),
        "status": state,
        "passed": passed,
        "failed": failed,
        "check_items_verified": flags is not None,
    }

    if state == "PASS":
        STATS["reports"] += 1
        record("PASS", f"{label}: verified summary {passed}/{passed + failed}")
    else:
        info(f"{label}: {state}")


def reports():
    definitions = [
        ("Data audit", "v2/data_audit.json", 337),
        ("Permissions", "clickhouse_permissions.json", 38),
        ("Schema inspection", "schema_inspection_*.json", None),
        ("Idempotency", "idempotency_audit_*.json", 139),
        ("Ticket snapshot", "ticket_snapshot_validation.json", 95),
        ("Business metrics", "business_metrics_validation.json", 309),
    ]

    for label, pattern, expected in definitions:
        print(f"\n--- {label} ---")

        try:
            inspect_report(label, pattern, expected)
        except Exception as exc:
            record("FAIL", f"{label}: {type(exc).__name__}")

    print("\nTECHNICAL REPORT SUMMARY")
    print("-" * 75)

    for label, _, _ in definitions:
        item = REPORT_RESULTS.get(label, {})

        print(
            f"{label:<28} "
            f"{item.get('status', 'UNVERIFIED'):<15} "
            f"passed={item.get('passed', '-')} "
            f"failed={item.get('failed', '-')}"
        )

    check(
        STATS["reports"] == len(definitions),
        "All six technical validation reports verified",
    )

    info("Report summaries are historical evidence")
    info("Historical validations are not rerun by this inspector")


def source_analysis():
    files = set()
    imports = defaultdict(set)
    local = set()

    folders = (
        "scripts", "src", "app", "agent", "agents", "gateway", "retrieval", "evaluation", "knowledge",
        "semantic", "semantic_layer", "tests",
        "tools", "utils", "core",
    )

    for folder in folders:
        target = ROOT / folder

        if not target.is_dir():
            continue

        local.add(folder)

        for base, dirs, names in os.walk(target, followlinks=False):
            current = Path(base)

            dirs[:] = [
                name for name in dirs
                if name.lower() not in EXCLUDED
                and not name.lower().startswith("backup_")
                and not (current / name).is_symlink()
            ]

            for name in names:
                p = current / name

                if p.suffix == ".py" and not p.is_symlink():
                    if p.resolve().is_relative_to(ROOT):
                        files.add(p)

    files.update(
        p for p in ROOT.glob("*.py")
        if not p.is_symlink()
    )

    for folder in (ROOT, ROOT / "src", ROOT / "scripts"):
        if folder.is_dir():
            for p in folder.iterdir():
                if p.is_file() and p.suffix == ".py":
                    local.add(p.stem)
                elif p.is_dir() and (p / "__init__.py").is_file():
                    local.add(p.name)

    for p in sorted(files):
        try:
            with tokenize.open(str(p)) as stream:
                source = stream.read()

            tree = ast.parse(source, filename=rel(p))
            compile(tree, rel(p), "exec", dont_inherit=True)

            if not tree.body:
                info(f"PLACEHOLDER: {rel(p)}")
            else:
                record("PASS", f"Python syntax: {rel(p)}")

            for node in ast.walk(tree):
                modules = []

                if isinstance(node, ast.Import):
                    modules = [item.name for item in node.names]
                elif (
                    isinstance(node, ast.ImportFrom)
                    and node.level == 0
                    and node.module
                ):
                    modules = [node.module]

                for module in modules:
                    top = module.split(".")[0]

                    if top not in sys.stdlib_module_names and top not in local:
                        imports[top].add(rel(p))

        except SyntaxError as exc:
            record(
                "FAIL",
                f"{rel(p)} syntax error line={exc.lineno} column={exc.offset}",
            )
        except UnicodeError:
            record("FAIL", f"Encoding error: {rel(p)}")
        except OSError:
            record("FAIL", f"Unreadable source: {rel(p)}")
        except Exception as exc:
            record("FAIL", f"{rel(p)}: {type(exc).__name__}")

    check(len(files) > 0, f"Unique Python files: {len(files)}")

    required = {
        "polars": "polars",
        "yaml": "PyYAML",
        "dotenv": "python-dotenv",
    }

    distribution_map = metadata.packages_distributions()

    print("\nDEPENDENCY INVENTORY")
    print("-" * 75)

    for module in sorted(set(imports) | set(required) | {"pytest"}):
        try:
            available = importlib.util.find_spec(module) is not None
        except (ValueError, ImportError, AttributeError):
            available = False

        candidates = [
            required.get(module, module),
            *distribution_map.get(module, []),
        ]

        version = None

        for package in candidates:
            try:
                version = metadata.version(package)
                break
            except metadata.PackageNotFoundError:
                continue

        role = (
            "REQUIRED" if module in required
            else "TESTING" if module == "pytest"
            else "DETECTED"
        )

        print(
            f"{module:<25} {str(version or '-'): <18} "
            f"{role:<12} discoverable={available}"
        )

        if not available:
            record(
                "FAIL" if module in required else "WARN",
                f"Dependency unavailable: {module}",
            )

            for name in sorted(imports.get(module, []))[:5]:
                info(f"Referenced by {name}")

        elif version is None:
            record("WARN", f"{module}: distribution metadata unavailable")

    for module in required:
        state, code, out, err = command([
            sys.executable, "-I", "-B", "-X", "utf8",
            "-c", f"import {module}"
        ], timeout=20)

        check(
            state == "SUCCESS",
            f"Import smoke test: {module} ({state})",
        )

    state, code, out, err = command([
        sys.executable, "-I", "-B", "-m", "pip",
        "--disable-pip-version-check", "check"
    ], timeout=45)

    check(state == "SUCCESS", f"pip check: {state}", "WARN")

    if state != "SUCCESS":
        for line in (out + "\n" + err).splitlines()[:6]:
            if not re.search(
                r"(?i)password|token|secret|authorization|index-url|://",
                line,
            ):
                info(line)

    for name in (
        "requirements.txt", "requirements-dev.txt",
        "pyproject.toml", "poetry.lock", "uv.lock",
    ):
        p = ROOT / name
        if p.is_file():
            info(f"Dependency declaration: {name}, {p.stat().st_size} bytes")


def inventory():
    groups = {
        "SEMANTIC": ["semantic_layer"],
        "WAREHOUSE": ["warehouse"],
        "SCRIPTS": ["scripts"],
        "CONFIG": ["configs"],
        "DOCUMENTATION": ["docs"],
        "AGENT": ["agent"],
        "GATEWAY": ["gateway"],
        "RETRIEVAL": ["retrieval"],
        "EVALUATION": ["evaluation"],
        "TOOLS": ["tools"],
        "TESTS": ["tests"],
        "APPLICATION": ["app"],
        "KNOWLEDGE": ["knowledge"],
    }

    seen = set()
    empty = 0
    content = 0

    for group, folders in groups.items():
        print(f"\n--- {group} ---")

        for folder in folders:
            target = ROOT / folder

            if not target.is_dir():
                info(f"Directory not present: {folder}")
                continue

            for base, dirs, names in os.walk(target, followlinks=False):
                current = Path(base)

                dirs[:] = sorted(
                    d for d in dirs
                    if d.lower() not in EXCLUDED
                    and not (current / d).is_symlink()
                    and (current / d).resolve() == current / d
                )

                for name in sorted(names):
                    p = current / name

                    if p in seen or p.is_symlink():
                        continue

                    if p.name.startswith(".env"):
                        continue

                    if p.suffix.lower() not in (
                        ".py", ".yaml", ".yml", ".md",
                        ".json", ".jsonl", ".sql", ".toml",
                    ):
                        continue

                    seen.add(p)
                    size = p.stat().st_size

                    if size:
                        state = "CONTENT"
                        content += 1
                    else:
                        state = "PLACEHOLDER"
                        empty += 1

                    print(
                        f"  {rel(p):<53} "
                        f"{size:>9,} bytes  {state}"
                    )

    info(f"Project files inspected: {len(seen)}")
    info(f"Files with content: {content}")
    info(f"Empty placeholders: {empty}")

    check(
        (ROOT / "semantic_layer/catalog").is_dir(),
        "Semantic catalog directory available",
    )


def docker():
    if not shutil.which("docker"):
        record("FAIL", "Docker CLI unavailable")
        return

    for label, args in (
        ("Docker CLI", ["docker", "--version"]),
        ("Docker Compose", ["docker", "compose", "version"]),
        ("Docker Engine", [
            "docker", "version", "--format", "{{.Server.Version}}"
        ]),
    ):
        state, code, out, err = command(args)

        if state == "SUCCESS" and out:
            record("PASS", f"{label}: {out.splitlines()[0]}")
        else:
            record("FAIL", f"{label}: {state}, exit={code}")
            if label == "Docker Engine":
                return

    state, code, out, err = command([
        "docker", "inspect", "--type", "container",
        "--format",
        "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}NOT_CONFIGURED{{end}}",
        "soc-clickhouse",
    ])

    if state != "SUCCESS":
        record(
            "FAIL",
            "Container not found"
            if "no such" in err.lower()
            else f"Container inspection: {state}, exit={code}",
        )
        return

    if "|" not in out:
        record("UNVERIFIED", "Unknown Docker state format")
        return

    status, health = out.split("|", 1)

    check(status == "running", f"Container state: {status}")

    if health == "NOT_CONFIGURED":
        record("UNVERIFIED", "Container healthcheck unavailable")
    elif health == "starting":
        record("WARN", "Container still starting")
    else:
        check(health == "healthy", f"ClickHouse health: {health}")

    info("Container health only. No live SQL verification")


def git():
    if not shutil.which("git"):
        record("WARN", "Git CLI unavailable")
        return

    state, code, out, err = command(["git", "--version"])

    check(state == "SUCCESS", "Git CLI available", "WARN")

    state, code, out, err = command([
        "git", "rev-parse", "--show-toplevel"
    ])

    if state != "SUCCESS":
        record("WARN", "Git repository unavailable")
        return

    check(
        Path(out.strip()).resolve() == ROOT,
        "Git root matches project root",
    )

    state, code, out, err = command([
        "git", "symbolic-ref", "--short", "HEAD"
    ])

    if state == "SUCCESS":
        branch = out.strip()
        info(f"Current branch: {branch}")
    else:
        record("WARN", "Unable to identify symbolic branch")

    state, code, out, err = command([
        "git", "rev-parse", "--verify", "--short", "HEAD"
    ])

    if state == "SUCCESS":
        info(f"Commit: {out.strip()}")
    else:
        info("No verified commit available")

    protected = [
        ".env",
        "configs/synthetic.yaml",
        "data/raw/epss/epss_scores-current.csv.gz",
        "data/processed/dim_cve.parquet",
        "data/synthetic/v2/fact_findings.parquet",
        "experiments/results/business_metrics_validation.json",
        "archive/v1/generate_assets.py",
    ]

    for name in protected:
        state, code, out, err = command([
            "git", "ls-files", "--", name
        ])

        check(
            state == "SUCCESS" and not out,
            f"Not tracked: {name}",
        )

        state, code, out, err = command([
            "git", "check-ignore", "--no-index",
            "--quiet", "--", name
        ])

        check(
            state == "SUCCESS",
            f"Ignored by Git: {name}",
        )

    visible = [
        ".env.example",
        "configs/synthetic.example.yaml",
        "docs/architecture.md",
        "docs/data_dictionary.md",
        "docs/data_sources.md",
        "docs/evaluation.md",
        "docs/RUNBOOK.md",
    ]

    for name in visible:
        state, code, out, err = command([
            "git", "check-ignore", "--no-index",
            "--quiet", "--", name
        ])

        check(
            code == 1 and (ROOT / name).is_file(),
            f"Visible to Git: {name}",
        )

    state, code, out, err = command([
        "git", "--no-optional-locks", "status",
        "--porcelain=v1", "--untracked-files=normal", "--", "."
    ])

    if state == "SUCCESS":
        info(f"Changed or untracked entries: {len(out.splitlines())}")
    else:
        record("WARN", "Git status unavailable")

    info("Remote URLs and credentials are not displayed")


def finish():
    failed = COUNTS["FAIL"]
    review = COUNTS["UNVERIFIED"] + COUNTS["CHANGED"]

    if failed:
        status = "FAIL"
        exit_code = 1
    elif review:
        status = "REVIEW REQUIRED"
        exit_code = 2
    elif COUNTS["WARN"]:
        status = "PASS WITH WARNINGS"
        exit_code = 2
    else:
        status = "PASS"
        exit_code = 0

    duration = round(time.monotonic() - START, 3)

    report = {
        "report_type": "repository_inspection",
        "report_version": "1.1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "script_sha256": digest(Path(__file__)),
        "summary": {
            "status": status,
            "passed": COUNTS["PASS"],
            "failed": COUNTS["FAIL"],
            "warnings": COUNTS["WARN"],
            "changed": COUNTS["CHANGED"],
            "unverified": COUNTS["UNVERIFIED"],
            "total": len(CHECKS),
            "duration_seconds": duration,
        },
        "integrity": dict(STATS),
        "reports": REPORT_RESULTS,
        "section_timings": TIMINGS,
        "checks": CHECKS,
    }

    RESULTS.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    output = RESULTS / f"repository_inspection_{stamp}.json"

    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=False)

    print("\n" + "=" * 82)
    print("FINAL REPOSITORY INSPECTION SUMMARY")
    print("=" * 82)

    for label in ("PASS", "FAIL", "WARN", "CHANGED", "UNVERIFIED"):
        print(f"{label:<28}: {COUNTS[label]}")

    print("-" * 82)
    print(f"Source checksum matches      : {STATS['source']}/12")
    print(f"Synthetic V2 checksum matches: {STATS['v2']}/3")
    print(f"Parquet checkpoint matches   : {STATS['parquet']}/9")
    print(f"Report summaries verified    : {STATS['reports']}/6")
    print(f"Duration                     : {duration}s")
    print(f"Report                       : {rel(output)}")

    issues = [
        item for item in CHECKS
        if item["status"] != "PASS"
    ]

    if issues:
        print("\nISSUES TO REVIEW")
        print("-" * 82)

        for item in issues:
            print(f"[{item['status']}] {item['name']}")

    print("\nINSPECTION SCOPE")
    print("Project source imported      : NO")
    print("SQL executed                 : NO")
    print("Dataset regeneration         : NO")
    print("Package installation         : NO")
    print("Git initialization           : NO")
    print("Output                       : New JSON report only")

    print("\n" + "=" * 82)
    print(f"STATUS: {status}")
    print("=" * 82)

    return exit_code


def main():
    section("01. PROJECT AND PYTHON ENVIRONMENT", environment)
    section("02. SOURCE CODE INTEGRITY", source_integrity)
    section("03. FROZEN DATASET AND SYNTHETIC V2", dataset)
    section("04. VALIDATION REPORT EVIDENCE", reports)
    section("05. STATIC ANALYSIS AND DEPENDENCIES", source_analysis)
    section("06. REPOSITORY AND SEMANTIC INVENTORY", inventory)
    section("07. DOCKER AND CLICKHOUSE HEALTH", docker)
    section("08. GIT AND CREDENTIAL HYGIENE", git)

    return finish()


if __name__ == "__main__":
    sys.exit(main())