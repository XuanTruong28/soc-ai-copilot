"""
SOC AI Copilot
Step 8 - ClickHouse agent permission provisioning.

Run:
    python scripts/setup_permissions.py
"""

import base64
import hashlib
import json
import re
import secrets
import sys
import time

from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, ProxyHandler

from dotenv import dotenv_values


ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env"

REPORT_FILE = (
    ROOT
    / "experiments"
    / "results"
    / "clickhouse_permissions.json"
)

CHECKS = []


def section(title):
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def check(name, condition):
    passed = bool(condition)

    CHECKS.append({
        "name": name,
        "passed": passed,
    })

    print(f"[{'PASS' if passed else 'FAIL'}] {name}")

    if not passed:
        raise RuntimeError(name)


def required(env, key):
    value = env.get(key)

    if value is None or not str(value).strip():
        raise ValueError(f"Missing environment variable: {key}")

    return str(value)


def positive_integer(env, key):
    value = int(required(env, key))

    if value <= 0:
        raise ValueError(f"{key} must be positive")

    return value


class ClickHouseError(Exception):

    def __init__(self, code, status):
        self.code = code
        self.status = status

        super().__init__(
            f"ClickHouse error code={code}, HTTP={status}"
        )


class ClickHouseClient:

    def __init__(self, host, port, database, username, password):

        self.url = (
            f"http://{host}:{port}/?"
            + urlencode({
                "database": database,
                "wait_end_of_query": "1",
            })
        )

        credentials = f"{username}:{password}".encode("utf-8")

        token = base64.b64encode(credentials).decode("ascii")

        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "text/plain; charset=utf-8",
        }

        self.opener = build_opener(ProxyHandler({}))

    def execute(self, sql):

        request = Request(
            self.url,
            data=sql.encode("utf-8"),
            headers=self.headers,
            method="POST",
        )

        try:
            with self.opener.open(request, timeout=30) as response:
                return response.read().decode("utf-8").strip()

        except HTTPError as exc:

            body = exc.read().decode("utf-8", errors="replace")

            match = re.search(r"Code:\s*(\d+)", body)

            code = int(match.group(1)) if match else None

            raise ClickHouseError(code, exc.code) from None

    def rows(self, sql):

        result = self.execute(
            sql.strip().rstrip(";") + " FORMAT JSONEachRow"
        )

        if not result:
            return []

        return [
            json.loads(line)
            for line in result.splitlines()
            if line.strip()
        ]

    def scalar(self, sql):
        return self.execute(
            sql.strip().rstrip(";") + " FORMAT TabSeparated"
        )


def verify_grants(admin, agent_user, database):

    grants = admin.rows(f"""
        SELECT
            access_type,
            database,
            table,
            column,
            grant_option,
            is_partial_revoke
        FROM system.grants
        WHERE user_name = '{agent_user}'
    """)

    roles = int(admin.scalar(f"""
        SELECT count()
        FROM system.role_grants
        WHERE user_name = '{agent_user}'
    """))

    check("No roles assigned to agent", roles == 0)

    for grant in grants:

        valid = (
            grant["access_type"] == "SELECT"
            and grant["database"] == database
            and grant["table"] in (None, "")
            and grant["column"] in (None, "")
            and int(grant["grant_option"]) == 0
            and int(grant["is_partial_revoke"]) == 0
        )

        check("Existing grant is within allowed scope", valid)

    return grants


def main():

    started = time.perf_counter()

    report = {
        "database": None,
        "agent_user": None,
        "settings": {},
        "checks": CHECKS,
    }

    success = False

    try:

        section("01. ENVIRONMENT VALIDATION")

        check("Environment file exists", ENV_FILE.is_file())

        env = dotenv_values(ENV_FILE, interpolate=False)

        host = required(env, "CLICKHOUSE_HOST")
        port = positive_integer(env, "CLICKHOUSE_HTTP_PORT")

        database = required(env, "CLICKHOUSE_DATABASE")

        admin_user = required(env, "CLICKHOUSE_ADMIN_USER")
        admin_password = required(env, "CLICKHOUSE_ADMIN_PASSWORD")

        agent_user = required(env, "CLICKHOUSE_AGENT_USER")
        agent_password = required(env, "CLICKHOUSE_AGENT_PASSWORD")

        check("Local ClickHouse host", host == "127.0.0.1")
        check("Expected database", database == "soc_warehouse")
        check("Expected admin account", admin_user == "soc_admin")
        check("Expected agent account", agent_user == "soc_agent")

        check("Separate user accounts", admin_user != agent_user)

        check(
            "Separate account passwords",
            admin_password != agent_password,
        )

        check(
            "Agent password length >= 16",
            len(agent_password) >= 16,
        )

        settings = {
            "readonly": 1,

            "max_execution_time": positive_integer(
                env, "CLICKHOUSE_MAX_EXECUTION_TIME"
            ),

            "max_result_rows": positive_integer(
                env, "CLICKHOUSE_MAX_RESULT_ROWS"
            ),

            "max_memory_usage": positive_integer(
                env, "CLICKHOUSE_MAX_MEMORY_USAGE"
            ),

            "max_threads": positive_integer(
                env, "CLICKHOUSE_MAX_THREADS"
            ),

            "result_overflow_mode": "throw",
            "timeout_overflow_mode": "throw",
        }

        report["database"] = database
        report["agent_user"] = agent_user
        report["settings"] = settings

        for name, value in settings.items():
            print(f"  {name:<30} {value}")

        section("02. ADMIN CONNECTION")

        admin = ClickHouseClient(
            host,
            port,
            database,
            admin_user,
            admin_password,
        )

        check(
            "Admin authentication",
            admin.scalar("SELECT currentUser()") == admin_user,
        )

        check(
            "Database connection",
            admin.scalar("SELECT currentDatabase()") == database,
        )

        version = admin.scalar("SELECT version()")

        report["clickhouse_version"] = version

        print(f"ClickHouse version: {version}")

        section("03. AGENT ACCOUNT PROVISIONING")

        users = admin.rows(f"""
            SELECT name, storage
            FROM system.users
            WHERE name = '{agent_user}'
        """)

        settings_sql = ", ".join(
            f"{key} = '{value}'"
            if isinstance(value, str)
            else f"{key} = {value}"
            for key, value in settings.items()
        )

        agent = ClickHouseClient(
            host,
            port,
            database,
            agent_user,
            agent_password,
        )

        if not users:

            print("[INFO] Creating agent account")

            salt = secrets.token_hex(16)

            password_hash = hashlib.sha256(
                (agent_password + salt).encode("utf-8")
            ).hexdigest()

            admin.execute(f"""
                CREATE USER {agent_user}
                IDENTIFIED WITH sha256_hash
                BY '{password_hash}' SALT '{salt}'
                SETTINGS {settings_sql}
            """)

            report["account_action"] = "created"

            check("Agent account created", True)

        else:

            print("[INFO] Agent account already exists")

            check(
                "Agent not managed by users_xml",
                users[0]["storage"] != "users_xml",
            )

            verify_grants(admin, agent_user, database)

            check(
                "Existing agent credentials valid",
                agent.scalar("SELECT currentUser()") == agent_user,
            )

            admin.execute(f"""
                ALTER USER {agent_user}
                SETTINGS {settings_sql}
            """)

            report["account_action"] = "updated"

            check("Agent settings refreshed", True)

        section("04. SELECT PERMISSION")

        admin.execute(f"""
            GRANT SELECT ON {database}.*
            TO {agent_user}
        """)

        grants = verify_grants(admin, agent_user, database)

        check("Agent has SELECT permission", len(grants) > 0)

        report["grants"] = grants

        print(f"[INFO] SELECT ON {database}.*")

        section("05. AGENT CONNECTION")

        check(
            "Agent authentication",
            agent.scalar("SELECT currentUser()") == agent_user,
        )

        check(
            "Agent database",
            agent.scalar("SELECT currentDatabase()") == database,
        )

        check(
            "Basic SELECT query",
            agent.scalar("SELECT 1") == "1",
        )

        section("06. EFFECTIVE SETTINGS")

        effective = {}

        for name, expected in settings.items():

            actual = agent.scalar(
                f"SELECT getSetting('{name}')"
            )

            effective[name] = actual

            if isinstance(expected, int):
                valid = float(actual) == expected
            else:
                valid = actual == expected

            print(
                f"  {name:<28} "
                f"expected={expected} actual={actual}"
            )

            check(f"Effective setting: {name}", valid)

        report["effective_settings"] = effective

        section("07. PRIVILEGE VALIDATION")

        expected_privileges = {
            "SELECT": 1,
            "INSERT": 0,
            "ALTER": 0,
            "DROP TABLE": 0,
            "CREATE TABLE": 0,
            "TRUNCATE": 0,
        }

        for privilege, expected in expected_privileges.items():

            result = agent.execute(
                f"CHECK GRANT {privilege} ON {database}.*"
            )

            check(
                f"{privilege} permission = {expected}",
                result == str(expected),
            )

        section("08. QUERY LIMIT VALIDATION")

        max_rows = settings["max_result_rows"]

        count_result = agent.scalar(
            f"SELECT count() FROM numbers({max_rows + 1})"
        )

        check(
            "Aggregation above row limit returns one row",
            int(count_result) == max_rows + 1,
        )

        try:

            agent.execute(
                f"SELECT number FROM numbers({max_rows + 1}) "
                "FORMAT TabSeparated"
            )

        except ClickHouseError as exc:

            print(f"[INFO] Overflow error code: {exc.code}")

            check(
                "Excessive result rows rejected",
                exc.code == 396,
            )

        else:

            check("Excessive result rows rejected", False)

        section("09. FINAL ACCOUNT VERIFICATION")

        check(
            "Admin account unchanged",
            admin.scalar("SELECT currentUser()") == admin_user,
        )

        check(
            "Agent account remains accessible",
            agent.scalar("SELECT 1") == "1",
        )

        success = True

    except Exception as exc:

        print(f"\n[ERROR] {type(exc).__name__}: {exc}")

        report["error"] = str(exc)

    finally:

        duration = round(time.perf_counter() - started, 2)

        passed = sum(item["passed"] for item in CHECKS)
        failed = len(CHECKS) - passed

        report["summary"] = {
            "status": "PASS" if success else "FAIL",
            "passed": passed,
            "failed": failed,
            "total": len(CHECKS),
            "duration_seconds": duration,
            "executed_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
        }

        REPORT_FILE.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        REPORT_FILE.write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        section("CLICKHOUSE PERMISSION SUMMARY")

        print(f"Passed    : {passed}")
        print(f"Failed    : {failed}")
        print(f"Duration  : {duration} seconds")
        print(f"Status    : {'PASS' if success else 'FAIL'}")
        print(f"Report    : {REPORT_FILE}")

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())