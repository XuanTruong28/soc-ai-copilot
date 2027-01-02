# Local Warehouse Runbook

[Project overview](../README.md) · [Architecture](architecture.md)

Run commands from the repository root in PowerShell. Keep credentials, raw inputs and local reports outside version control.

- **Existing populated warehouse:** Start Docker Desktop. If the service is stopped, see [Start the warehouse](#start-the-warehouse). Go directly to the [reference query](#run-a-verified-example) or [regression checks](#reproduce-the-regression-checks). Skip data preparation and provisioning.
- **New installation:** Use a separate environment and the original frozen inputs. The steps below include manual SQL provisioning. Use the isolated rebuild below with the frozen inputs and existing local image.

## Primary-first regression on Ubuntu WSL

Reference server version **26.12.5.12**, Linux amd64. The public digest fixes
the exact artifact. A local alias or an existing container is unnecessary.
Use Python 3.12 with requirements.txt installed in .venv-wsl, local Docker
and the frozen input files. Check the prerequisites below before the rebuild.

```bash
IMAGE='clickhouse/clickhouse-server@sha256:30aaf1793584875cc525690af0bb7c8efe96523fc1346e03a29fd9345e1a292d'
docker pull --platform linux/amd64 "$IMAGE"
.venv-wsl/bin/python -I -B scripts/rebuild_week1.py
.venv-wsl/bin/python -I -B scripts/rebuild_week1.py --run --image "$IMAGE"
```

The first Python command checks the input files. The second rebuilds an
isolated warehouse with an ephemeral loopback port and removes that container
after the checks. Expect 682 passing tests without skips. Save the test summary,
image ID, Git commit and date from a separate machine before claiming portability.

The original Week 1 database has 6,455 overdue and 1,562 overdue KEV findings.
The current tests require regenerated Synthetic V2 primary-first data (6,524
and 1,512). The frozen input snapshot is unchanged. Do not use the Week 1
database for the updated regression. See [evaluation](evaluation.md).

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

The rebuild checks the exact bytes of configs/synthetic.yaml or, when absent,
configs/synthetic.example.yaml. A sanitized template can have different bytes.
If the check fails, obtain the authorized frozen configuration and the exact
inputs in data/manifest.json. Do not change expected hashes to bypass validation.

## Start the warehouse

For a new persistent installation only, set credentials in a local .env copied
from .env.example. Existing .env files or exported CLICKHOUSE_IMAGE variables
can override the public default. Review them locally before any recreation.
For a new Linux amd64 host with the prerequisites above, use PowerShell:

```powershell
$env:CLICKHOUSE_IMAGE = "clickhouse/clickhouse-server@sha256:30aaf1793584875cc525690af0bb7c8efe96523fc1346e03a29fd9345e1a292d"
docker pull --platform linux/amd64 $env:CLICKHOUSE_IMAGE
docker compose config --quiet
docker compose up -d --wait --wait-timeout 120 clickhouse
docker compose ps
```

This starts a service. A new empty service still requires the data and
provisioning steps below. For an already populated warehouse use the
matching reference checks only.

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

Run the following from the repository root in PowerShell. These commands assume the existing Python 3.12 virtual environment, a configured local `.env` and a populated warehouse. For a new machine, start with the [prerequisites](#prerequisites). Rebuilding requires the frozen inputs and provisioning steps. download_data.py checks/imports files. setup.py is a placeholder.

```powershell
docker compose ps
$python = ".\.venv\Scripts\python.exe"
@'
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from semantic_layer.executor import QueryExecutor
from semantic_layer.models import ExecutionStatus, Filter, SemanticQuery

executor = QueryExecutor(dataset_version="synthetic-v2-primary-first")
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
if (both, all_overdue) != (1512, 6524):
    raise SystemExit("Check the dataset version and counting scope")
'@ | & $python -I -B -
if ($LASTEXITCODE -ne 0) { throw "Reference query failed" }
```

The reference answer is **1,512 findings**. Each finding represents one CVE on one asset. An affected CVE may appear on several assets. Removing the KEV condition returns 6,524 findings, adding 5,012 outside the requested scope. Both queries are valid. The caller must decide which one matches the question.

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

<!-- SOC31C -->
## Week 2 checkpoint

See the [current evaluation protocol](evaluation.md#fact-selection-experiment) and [Week 2 validation](verification.md). The original data/validation_summary.json must be interpreted with its input version. Cross-machine setup remains unverified.
<!-- /SOC31C -->


[Kiểm chứng trên máy mới](verification.md). Mẫu .env.example để trống mật khẩu. Tự đặt giá trị riêng nếu chạy Compose.


<!-- WEEK2_CURRENT_PLAN -->
## Tài liệu tuần 2 hiện hành

Kế hoạch chọn fact được quản lý tại [kế hoạch đánh giá](evaluation.md). Các mốc kiểm chứng lịch sử ở trên giữ nguyên phạm vi và phiên bản của lần ghi nhận.
