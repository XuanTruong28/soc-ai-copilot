#!/usr/bin/env python3
"""Rerun frozen Week 2 SQL locally. Never exports SQL, answers or credentials."""
import argparse, base64, hashlib, http.client, json, re, sys, time, uuid, subprocess
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlencode
from collections import Counter


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(expected, actual, ordered):
    def cell(value):
        # ClickHouse JSONEachRow may quote 64-bit integers.
        if isinstance(value, str) and re.fullmatch(r'-?(0|[1-9][0-9]*)', value):
            return ('numeric', int(value))
        if isinstance(value, int) and not isinstance(value, bool):
            return ('numeric', value)
        return (type(value).__name__, json.dumps(value, sort_keys=True))
    def row(record):
        return tuple(sorted((key, cell(value)) for key, value in record.items()))
    left, right = [row(x) for x in expected], [row(x) for x in actual]
    return left == right if ordered else Counter(left) == Counter(right)


def verify_manifest(folder):
    data = json.loads((folder / 'manifest.json').read_text())
    if str(data.get('version')) != '1.1':
        raise ValueError('Unexpected benchmark version')
    hashes = data.get('sha256')
    if not isinstance(hashes, dict) or not hashes:
        raise ValueError('Unsupported manifest')
    for relative, expected in hashes.items():
        path = (folder / relative).resolve()
        if not path.is_relative_to(folder.resolve()) or digest(path) != expected:
            raise ValueError('Manifest checksum mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path.cwd())
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--port', type=int, default=18123)
    args = parser.parse_args()
    root = args.repo.resolve()
    if root.name != 'soc-ai-copilot' or not (root / '.git').exists():
        raise ValueError('Run from soc-ai-copilot Git root')
    if args.port != 18123:
        raise ValueError('Do not override port; actual port is loaded from verified Week 2 state')
    public = root / 'evaluation/benchmark_v1_1'
    private = root / 'evaluation/benchmark_v1_1/reference/data'
    args.output_dir.mkdir(parents=True, exist_ok=True)
    output = args.output_dir / ('soc_sql_rerun_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
    report = {'script_version': '2.0-week2-state', 'started_utc': datetime.now(timezone.utc).isoformat(),
              'scope': 'local self-verification; independent reproduction not established',
              'port': args.port, 'readonly': 1, 'checks': [], 'cases': []}
    def note(name, status):
        report['checks'].append({'check': name, 'status': status})
        print(f'{status} | {name}', flush=True)
    try:
        print('==== 1. CHECKSUM VA PHIEN BAN ====', flush=True)
        verify_manifest(public)
        verify_manifest(private)
        note('public/private manifests v1.1', 'PASS')
        gold_path = private / 'ground_truth.jsonl'
        report['ground_truth_sha256'] = digest(gold_path)
        records = [json.loads(line) for line in gold_path.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
        cases = [r for r in records if isinstance(r.get('result'), list) and r.get('sql_sha256')]
        if len(records) != 40 or len(cases) != 28:
            raise ValueError('Expected 40 records and 28 SQL answer records')
        for case in cases:
            sql = case.get('sql')
            if not isinstance(sql, str) or hashlib.sha256(sql.encode()).hexdigest() != case['sql_sha256']:
                raise ValueError('SQL checksum mismatch')
            statement = sql.strip().rstrip(';').strip()
            if not re.match(r'^(SELECT|WITH)\b', statement, re.I) or ';' in statement or re.search(r'\bFORMAT\b', statement, re.I):
                raise ValueError('Unsupported SQL shape; no query executed')
        note('28 SQL hashes and statement shapes', 'PASS')
        from dotenv import dotenv_values
        home = Path.home() / '.local/share/soc-week2'
        state = json.loads((home / 'active-week2.json').read_text())
        work = Path(state['work']).resolve()
        if work.parent != home.resolve() or not work.name.startswith('warehouse-'):
            raise ValueError('Invalid Week 2 state path')
        env = dotenv_values(work / '.env')
        if (env.get('CLICKHOUSE_AGENT_USER') != 'soc_agent'
            or env.get('CLICKHOUSE_DATABASE') != 'soc_warehouse'
            or env.get('CLICKHOUSE_HOST', '127.0.0.1') not in ('localhost', '127.0.0.1')
            or not env.get('CLICKHOUSE_AGENT_PASSWORD')):
            raise ValueError('Invalid existing Week 2 agent configuration')
        port = int(env.get('CLICKHOUSE_HTTP_PORT', '8123'))
        fmt = '{{.Id}} {{.State.Running}} {{json .NetworkSettings.Ports}}'
        inspection = subprocess.run(['docker', 'inspect', '--type', 'container',
                                     '--format', fmt, 'soc-clickhouse-week2'],
                                    capture_output=True, text=True, timeout=20)
        if inspection.returncode:
            raise RuntimeError('Container inspection failed')
        cid, running, ports = inspection.stdout.split(maxsplit=2)
        if cid != state['id'] or running != 'true':
            raise ValueError('Week 2 container changed or stopped')
        bindings = json.loads(ports).get('8123/tcp') or []
        if not any(p['HostPort'] == str(port) and p['HostIp'] in ('127.0.0.1', '0.0.0.0') for p in bindings):
            raise ValueError('HTTP port not bound to verified Week 2 container')
        report['port'] = port
        auth = 'Basic ' + base64.b64encode(('soc_agent:' + env['CLICKHOUSE_AGENT_PASSWORD']).encode()).decode()
        def query(sql):
            statement = sql.strip().rstrip(';').strip()
            if not re.match(r'^(SELECT|WITH)\b', statement, re.I) or ';' in statement:
                raise ValueError('Unsupported read-only statement')
            opts = {'database': 'soc_warehouse', 'wait_end_of_query': 1,
                    'query_id': 'week2-rerun-' + uuid.uuid4().hex}
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=25)
            try:
                conn.request('POST', '/?' + urlencode(opts),
                             body=(statement + '\nFORMAT JSONEachRow').encode(),
                             headers={'Authorization': auth, 'Content-Type': 'text/plain; charset=utf-8'})
                response = conn.getresponse()
                data = response.read(8 * 1024 * 1024 + 1)
                if response.status != 200 or len(data) > 8 * 1024 * 1024:
                    match = re.search(rb'Code:\s*(\d+)', data[:1024])
                    code = match.group(1).decode() if match else 'unknown'
                    safe = f'HTTP={response.status}; ClickHouse_code={code}'
                    report['database_diagnostic'] = safe
                    print('Database diagnostic: ' + safe, flush=True)
                    raise RuntimeError('HTTP_OR_RESOURCE_ERROR')
                return [json.loads(line) for line in data.splitlines() if line.strip()]
            finally:
                conn.close()
        session = query("SELECT currentUser() AS u, toUInt8(getSetting('readonly')) AS ro")
        if session != [{'u': 'soc_agent', 'ro': 1}]:
            raise ValueError('Expected verified read-only agent session')
        note('Week 2 container identity, port and read-only session', 'PASS')
        report['connection_policy'] = 'Existing Week 2 read-only profile, no setting changes; HTTP socket timeout 25 seconds; response cap 8 MiB'
        print('==== 2. KIEM TRA KHO TUAN 2 ====', flush=True)
        metrics = query("SELECT count() AS findings, uniqExact(cve_id) AS distinct_cves, countIf(is_overdue) AS overdue, countIf(is_overdue AND is_kev) AS overdue_kev, countIf(isNull(is_overdue)) AS unknown_overdue, countIf(snapshot_date=toDate('2026-12-25')) AS at_snapshot FROM fact_findings")
        expected_metrics = json.loads((root / 'artifacts/week-02/validation_summary.json').read_text())['metrics']
        expected_keys = {'findings','distinct_cves','overdue','overdue_kev','unknown_overdue','at_snapshot'}
        if not expected_keys.issubset(expected_metrics):
            raise ValueError('Missing dataset reference metrics')
        if not compare([{k: expected_metrics[k] for k in expected_keys}], metrics, True):
            raise ValueError('Week 2 dataset metrics mismatch; benchmark not run')
        note('Week 2 finding aggregate metrics', 'PASS')
        report['dataset_check_limit'] = 'Finding aggregates only; does not prove all source table contents identical'
        print('==== 3. CHAY 28 SQL - HAI LUOT ====', flush=True)
        for index, case in enumerate(cases, 1):
            identifier = case.get('id')
            safe_id = identifier if isinstance(identifier, str) and re.fullmatch(r'[DT][0-9]{2}', identifier) else f'case_{index:02d}'
            sql = case['sql']
            ordered = bool(re.search(r'\bORDER\s+BY\b', sql, re.I))
            entry = {'case': safe_id, 'sql_sha256': case['sql_sha256'], 'ordered_comparison': ordered, 'runs': []}
            for repetition in (1, 2):
                started = time.perf_counter()
                try:
                    actual = query(sql)
                    matched = compare(case['result'], actual, ordered)
                    result = {'run': repetition, 'status': 'PASS' if matched else 'FAIL', 'actual_row_count': len(actual)}
                except Exception as error:
                    result = {'run': repetition, 'status': 'ERROR', 'error_type': type(error).__name__}
                result['elapsed_seconds'] = round(time.perf_counter() - started, 4)
                entry['runs'].append(result)
                print(f"{safe_id} | run {repetition} | {result['status']}", flush=True)
            report['cases'].append(entry)
        passed = sum(all(r['status'] == 'PASS' for r in c['runs']) for c in report['cases'])
        report['passed_both_runs'] = passed
        report['status'] = 'PASS' if passed == 28 else 'FAIL'
        print(f'==== {report["status"]} | {passed}/28 DUNG CA HAI LUOT ====', flush=True)
        report['limits'] = ['Does not establish semantic correctness of gold SQL', 'Does not test 12 behavior cases',
                            'Does not execute zero-result control SQL', 'No independent person or machine verified',
                            'ORDER BY detected conservatively anywhere in SQL; otherwise compare row multisets',
                            'Canonical integer strings and integers compare equally for ClickHouse JSON compatibility']
    except Exception as error:
        report['status'] = 'INCOMPLETE'
        report['error_type'] = type(error).__name__
        if isinstance(error, ValueError):
            report['safe_reason'] = str(error) if str(error) in ('Invalid Week 2 state path', 'Invalid existing Week 2 agent configuration', 'Week 2 container changed or stopped', 'HTTP port not bound to verified Week 2 container', 'Expected verified read-only agent session', 'Week 2 dataset metrics mismatch; benchmark not run', 'SQL checksum mismatch', 'Manifest checksum mismatch', 'Unexpected benchmark version') else 'Input or configuration validation failed'
        print('==== INCOMPLETE ====\n' + type(error).__name__ + ' (private error details suppressed)', flush=True)
    finally:
        report['finished_utc'] = datetime.now(timezone.utc).isoformat()
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print('Report:', output, flush=True)
    if report.get('status') == 'PASS':
        print('==== COMPLETED ====', flush=True)
        return 0
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('==== FAILED ====\n' + type(error).__name__ + '; private details suppressed')
        sys.exit(1)
