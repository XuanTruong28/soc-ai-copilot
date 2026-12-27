# Local Warehouse Runbook

[Project overview](../README.md) · [Architecture](architecture.md)

Run commands from the repository root in PowerShell. Keep credentials, raw inputs and local reports outside version control.

- **Existing populated warehouse:** Start Docker Desktop. If the service is stopped, see [Start the warehouse](#start-the-warehouse). Go directly to the [reference query](#run-a-verified-example) or [regression checks](#reproduce-the-regression-checks). Skip data preparation and provisioning.
- **New installation:** Use a separate environment and the original frozen inputs. The steps below include manual SQL provisioning. A fully automated rebuild has yet to be verified. The setup and download placeholders do not rebuild the system.

## Prerequisites

- Windows PowerShell or PowerShell 7.
- Python 3.12 reference environment.
- Docker Desktop with Docker Compose.
- Git.
- Access to the frozen input files.

## Python environment

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt

## Local configuration

Create a local environment file when one does not already exist.

    if (!(Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }

Configure local credentials before starting the warehouse.

Do not commit the local environment file.

The original frozen configuration is stored locally at
configs/synthetic.yaml.

A sanitized template is available at
configs/synthetic.example.yaml.

The template may have a different byte-level checksum because
comments have been sanitized.

Do not overwrite a validated frozen configuration.

## Start the warehouse

The current local environment uses a preloaded Docker image.

    docker compose config --quiet
    docker compose up -d --pull never --wait --wait-timeout 120
    docker compose ps

A new machine must first obtain the compatible image and tag
expected by the Compose configuration.

## Validate frozen source data

    .\.venv\Scripts\python.exe scripts/validate_data.py

## Prepare the data

The following commands generate processed outputs.
Use them only when rebuilding the local dataset.

    .\.venv\Scripts\python.exe scripts/transform_data.py
    .\.venv\Scripts\python.exe scripts/generate_assets.py
    .\.venv\Scripts\python.exe scripts/audit_data.py

## Provision the warehouse

    .\.venv\Scripts\python.exe scripts/setup_permissions.py
    .\.venv\Scripts\python.exe scripts/generate_schema.py

Apply warehouse/schema.sql using the authorized provisioning
account before loading data.

## Load and verify

    .\.venv\Scripts\python.exe scripts/load_data.py --dry-run
    .\.venv\Scripts\python.exe scripts/load_data.py
    .\.venv\Scripts\python.exe scripts/load_data.py --verify-only

Apply warehouse/views.sql after the physical tables are loaded.

## Validate the warehouse

    .\.venv\Scripts\python.exe scripts/validate_ticket_snapshot.py
    .\.venv\Scripts\python.exe scripts/validate_business_metrics.py

## Inspect the repository

    .\.venv\Scripts\python.exe -I -B -X utf8 scripts/inspect_schema.py
    .\.venv\Scripts\python.exe -I -B -X utf8 scripts/inspect_repository.py

## Expected reference state

| Item | Expected value |
|---|---:|
| Physical tables | 9 |
| Physical rows | 1260943 |
| Physical columns | 105 |
| Nullable columns | 26 |
| LowCardinality columns | 34 |
| Historical snapshot months | 12 |
| Historical snapshot rows | 248938 |

## Operational restrictions

The query interface must use read-only credentials.

Do not expose passwords, raw datasets or local execution reports
through version control.

## Run a verified example

How many recorded asset–CVE pairs were overdue and listed in KEV on the synthetic snapshot date, 25 December 2026?

Run the following from the repository root in PowerShell. These commands assume the existing Python 3.12 virtual environment, a configured local `.env` and a populated warehouse. For a new machine, start with the [prerequisites](#prerequisites). Rebuilding requires the frozen inputs and provisioning steps. The empty setup and download scripts do not perform those steps yet.

```powershell
docker compose ps
$python = ".\.venv\Scripts\python.exe"
@'
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from semantic_layer.executor import QueryExecutor
from semantic_layer.models import ExecutionStatus, Filter, SemanticQuery

executor = QueryExecutor(dataset_version="soc-week1-v1")
overdue = Filter("is_overdue", "eq", True)
kev = Filter("is_kev", "eq", True)

def count(filters):
    query = SemanticQuery(fact="findings", measures=("finding_count",), filters=filters)
    result = executor.execute(query)
    if result.execution_status != ExecutionStatus.SUCCESS:
        raise SystemExit(result.execution_status.value)
    if result.row_count != 1 or result.truncated or result.evidence is None:
        raise SystemExit("Unexpected result shape or missing evidence")
    return int(result.rows[0]["finding_count"])

both = count((overdue, kev))
all_overdue = count((overdue,))
print("Overdue KEV findings:", both)
print("All overdue findings:", all_overdue)
print("Difference:", all_overdue - both)
if (both, all_overdue) != (1562, 6455):
    raise SystemExit("Check the dataset version and counting scope")
'@ | & $python -I -B -
if ($LASTEXITCODE -ne 0) { throw "Reference query failed" }
```

The reference answer is **1,562 findings**. Each finding represents one CVE on one asset. An affected CVE may appear on several assets. Removing the KEV condition returns 6,455 findings, adding 4,893 outside the requested scope. Both queries are valid. The caller must decide which one matches the question.

The count covers recorded findings with both flags true. Only 850 of 1,000 assets were scanned, and 525 findings have unknown overdue status. KEV membership alone cannot establish active exploitation on a particular asset.

## Reproduce the regression checks

Run from the repository root with the same environment. The child Python process enables the local ClickHouse integration tests for this run only.

```powershell
@'
import os, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
import pytest
os.environ["SOC_RUN_CLICKHOUSE_TESTS"] = "1"
raise SystemExit(pytest.main(["tests/unit", "tests/integration", "-q",
                              "--tb=short", "-p", "no:cacheprovider"]))
'@ | & ".\.venv\Scripts\python.exe" -I -B -
if ($LASTEXITCODE -ne 0) { throw "Regression failed" }
```

| Suite | Passed at 10.8.5 | What it checks |
|---|---:|---|
| Unit | 481 | Catalog, contracts, validation, compilation and executor behavior |
| Compiler integration | 86 | Generated SQL against local ClickHouse |
| Executor integration | 86 | The same business cases through the executor and result contract |
| **Total** | **653** | **0 failures and 0 skips** |

Compare the collected and skipped counts as well as the exit code. The historical run took 10.00 seconds in pytest. Its local report is `experiments/results/step_10_8_5_regression_20261227_152521_002945.json`. The commands above rerun tests without recreating that checkpoint report. These checks do not measure model accuracy.
