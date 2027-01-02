#!/usr/bin/env python3
"""Rebuild an isolated frozen warehouse and verify the 28 Week 2 gold SQL twice."""
import argparse, ast, base64, hashlib, http.client, importlib.util, json, os, re
import secrets, shutil, subprocess, sys, tempfile, time, traceback, uuid
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlencode
BASE='2862005bc9d477de6b7f3a598bda6505185550f8'
IMAGE='clickhouse/clickhouse-server@sha256:30aaf1793584875cc525690af0bb7c8efe96523fc1346e03a29fd9345e1a292d'
REBUILD_HASH='3366e99b0385dbcb4ef317ec200db54e0ab6cd9d0c87d60a5a319c676267264c'
GOLD_HASH='9338933df28c4fb9866aff60b22ab4b752f283b02584a97c8b7290fe82a23bf1'
LABEL='org.soc.week2.clean-verification'

def need(c,m):
    if not c:raise ValueError(m)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def utc():return datetime.now(timezone.utc).isoformat()
def readj(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def verify(folder):
    m=readj(folder/'manifest.json');need(str(m['version'])=='1.1','Unexpected version')
    for name,h in m['sha256'].items():
        p=(folder/name).resolve();need(p.is_relative_to(folder.resolve()) and p.is_file() and sha(p)==h,'Manifest mismatch')
def get(*args,cwd=None):return subprocess.check_output(args,cwd=cwd,text=True).strip()
def transform(source):
    """Replace only the terminal pytest block in an in-memory copy of the pinned rebuild."""
    tree=ast.parse(source);run=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
    blocks=[n for n in run.body if isinstance(n,ast.Try)];need(len(blocks)==1,'Rebuild layout changed')
    block=blocks[0]
    positions=[i for i,n in enumerate(block.body) if isinstance(n,ast.Assign) and len(n.targets)==1 and ast.unparse(n.targets[0])=="child['SOC_RUN_CLICKHOUSE_TESTS']"]
    need(len(positions)==1,'Rebuild test boundary changed');i=positions[0]
    tail=ast.unparse(ast.Module(body=block.body[i:],type_ignores=[]))
    need('pytest.main' in tail and '682' in tail and 'results.xml' in tail,'Unexpected test tail')
    block.body=block.body[:i]+ast.parse('_verify_week2(work, cid)').body
    count=0
    for n in ast.walk(run):
        if isinstance(n,ast.Constant) and n.value=='REBUILD PASS | 682 tests | temporary warehouse stopped':
            n.value='REBUILD PASS | Week 2 SQL check finished; temporary warehouse stopped';count+=1
    need(count==1,'Rebuild completion marker changed');return ast.fix_missing_locations(tree)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--repo',type=Path,default=Path.cwd());ap.add_argument('--inputs-repo',type=Path);ap.add_argument('--output-dir',type=Path,required=True);ap.add_argument('--run',action='store_true');a=ap.parse_args()
    root=a.repo.resolve();inputs=(a.inputs_repo or root.parent/'soc-ai-copilot').resolve();out=a.output_dir.resolve()
    need((root/'.git').exists(),'Use the submission worktree');need(not out.is_relative_to(root) and not out.is_relative_to(inputs),'Output must be outside project directories')
    from dotenv import dotenv_values
    public=root/'evaluation/benchmark_v1_1';data=public/'reference/data'
    verify(public);verify(data);need(sha(data/'ground_truth.jsonl')==GOLD_HASH,'Gold version changed')
    gold=[json.loads(s) for s in (data/'ground_truth.jsonl').read_text(encoding='utf-8-sig').splitlines() if s.strip()]
    cases=[x for x in gold if isinstance(x.get('result'),list) and x.get('sql_sha256')]
    need(len(gold)==40 and len(cases)==28 and len({x['id'] for x in cases})==28,'Unexpected gold cases')
    for c in cases:
        need(re.fullmatch('[DT][0-9]{2}',c['id']) and hashlib.sha256(c['sql'].encode()).hexdigest()==c['sql_sha256'],'Invalid SQL checksum or ID')
        s=c['sql'].strip().rstrip(';').strip();need(re.match(r'^(SELECT|WITH)\b',s,re.I) and ';' not in s and not re.search(r'\bFORMAT\b',s,re.I),'Unsupported SQL')
    metrics=readj(root/'artifacts/week-02/validation_summary.json')['metrics']
    keys={'findings','distinct_cves','overdue','overdue_kev','unknown_overdue','at_snapshot'};need(keys<=metrics.keys(),'Missing metrics')
    source=subprocess.check_output(['git','show',BASE+':scripts/rebuild_week1.py'],cwd=root).decode()
    need(hashlib.sha256(source.encode()).hexdigest()==REBUILD_HASH,'Pinned rebuild content differs');tree=transform(source)
    manifest=json.loads(subprocess.check_output(['git','show',BASE+':data/manifest.json'],cwd=root))
    raw=[]
    for meta in manifest['sources'].values():
        p=(inputs/meta['path']).resolve();need(p.is_relative_to(inputs/'data/raw') and p.is_file(),'Missing frozen raw input')
        need(p.stat().st_size==meta['size_bytes'] and sha(p)==meta['sha256'].lower(),'Frozen input mismatch');raw.append((meta['path'],p))
    need(len(raw)==6,'Expected six frozen inputs')
    print('==== 1. PREFLIGHT ====');print('PASS | Six frozen inputs, gold v1.1 and pinned rebuild verified')
    print('Scope | Rebuild data, then 28 SQL x 2. Does not rerun the 682 Week 1 tests.')
    print('Existing warehouse and active-week2.json are not used or changed.')
    if not a.run:print('==== COMPLETED | PREFLIGHT ONLY ====');return 0
    os.umask(0o077);out.mkdir(parents=True,exist_ok=True)
    output=out/('week2_clean_reproduction_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json')
    report={'script_version':'1.0','started_utc':utc(),'status':'INCOMPLETE','base_commit':BASE,'image':IMAGE,'ground_truth_sha256':GOLD_HASH,'cases':[],'limits':['Self-verification on a fresh temporary warehouse; not independent-person verification','No 12 behavior cases or separate five zero-control SQL executed','No semantic approval of gold SQL','ORDER BY is detected anywhere in SQL; integer strings compare as integers using the submitted runner','Existing Python environment is reused; dependencies are not reinstalled']}
    token=secrets.token_hex(20);state={};original_cwd=Path.cwd();oldenv=dict(os.environ)
    active=Path.home()/'.local/share/soc-week2/active-week2.json';active_before=active.read_bytes() if active.exists() else None
    def owned(cid):
        need(bool(re.fullmatch('[a-f0-9]{64}',cid)),'Invalid container ID')
        value=get('docker','inspect','--format','{{index .Config.Labels "'+LABEL+'"}}',cid)
        need(value==token,'Container ownership mismatch')
    try:
        endpoint=os.getenv('DOCKER_HOST') or get('docker','context','inspect','--format','{{.Endpoints.docker.Host}}')
        need(endpoint.startswith(('unix://','npipe://')),'Local Docker context required')
        inspect=subprocess.run(['docker','image','inspect',IMAGE],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if inspect.returncode:subprocess.run(['docker','pull','--platform','linux/amd64',IMAGE],check=True)
        report['image_id']=get('docker','image','inspect','--format','{{.Id}}',IMAGE)
        need(get('docker','image','inspect','--format','{{.Os}}/{{.Architecture}}',IMAGE)=='linux/amd64','Image platform mismatch')
        with tempfile.TemporaryDirectory(prefix='soc-week2-clean-') as td:
            tmp=Path(td);snapshot=tmp/'src';snapshot.mkdir();work=tmp/'warehouse';work.mkdir()
            entries=subprocess.check_output(['git','ls-tree','-r','-z',BASE],cwd=root).split(b'\0')
            for entry in entries:
                if not entry:continue
                head,path=entry.split(b'\t',1);mode,kind,oid=head.decode().split();name=path.decode()
                if not (name.startswith(('scripts/','tests/','semantic_layer/','configs/','warehouse/')) or name in ['data/manifest.json','requirements.txt']):continue
                need(kind=='blob' and mode in ['100644','100755'] and '..' not in Path(name).parts,'Unexpected snapshot file')
                dest=snapshot/name;dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(subprocess.check_output(['git','cat-file','blob',oid],cwd=root))
            for name,p in raw:
                q=snapshot/name;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q)
            runnercopy=tmp/'submitted_runner.py';runnercopy.write_bytes((root/'scripts/rerun_week2_benchmark.py').read_bytes());report['runner_sha256']=sha(runnercopy)
            spec=importlib.util.spec_from_file_location('submitted_runner',runnercopy);runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
            def verify_sql(work,cid):
                owned(cid);e=dotenv_values(work/'.env',interpolate=False)
                need(e.get('CLICKHOUSE_AGENT_USER')=='soc_agent' and e.get('CLICKHOUSE_DATABASE')=='soc_warehouse','Invalid temporary agent')
                port=int(e['CLICKHOUSE_HTTP_PORT']);auth='Basic '+base64.b64encode(('soc_agent:'+e['CLICKHOUSE_AGENT_PASSWORD']).encode()).decode()
                def query(sql):
                    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=25)
                    try:
                        opts={'database':'soc_warehouse','wait_end_of_query':1,'query_id':'w2-clean-'+uuid.uuid4().hex}
                        conn.request('POST','/?'+urlencode(opts),body=(sql.strip().rstrip(';')+'\nFORMAT JSONEachRow').encode(),headers={'Authorization':auth,'Content-Type':'text/plain; charset=utf-8'})
                        res=conn.getresponse();b=res.read(8*1024*1024+1);need(res.status==200 and len(b)<=8*1024*1024,'Temporary database query failed')
                        return [json.loads(x) for x in b.splitlines() if x.strip()]
                    finally:conn.close()
                need(query("SELECT currentUser() AS u, toUInt8(getSetting('readonly')) AS ro")==[{'u':'soc_agent','ro':1}],'Temporary readonly session failed')
                actual=query("SELECT count() AS findings, uniqExact(cve_id) AS distinct_cves, countIf(is_overdue) AS overdue, countIf(is_overdue AND is_kev) AS overdue_kev, countIf(isNull(is_overdue)) AS unknown_overdue, countIf(snapshot_date=toDate('2026-12-25')) AS at_snapshot FROM fact_findings")
                need(runner.compare([{k:metrics[k] for k in keys}],actual,True),'Fresh dataset metrics differ')
                report['dataset_metrics_match']=True;print('==== 3. FRESH WAREHOUSE | 28 SQL X 2 ====',flush=True)
                for c in cases:
                    item={'case':c['id'],'sql_sha256':c['sql_sha256'],'runs':[]};ordered=bool(re.search(r'\bORDER\s+BY\b',c['sql'],re.I))
                    for n in [1,2]:
                        start=time.perf_counter()
                        try:
                            result=query(c['sql']);status='PASS' if runner.compare(c['result'],result,ordered) else 'FAIL'
                        except Exception:status='ERROR'
                        item['runs'].append({'run':n,'status':status,'elapsed_seconds':round(time.perf_counter()-start,4)})
                        print(c['id'],'|',n,'|',status,flush=True)
                    report['cases'].append(item)
                report['passed_both_runs']=sum(all(x['status']=='PASS' for x in c['runs']) for c in report['cases'])
                need(report['passed_both_runs']==28,'Fresh SQL results differ')
            class ProcessProxy:
                def __getattr__(self,k):return getattr(subprocess,k)
                def check_output(self,args,**kwargs):
                    if args[:2]==['docker','run']:
                        need('cid' not in state,'Unexpected second container')
                        result=subprocess.check_output(args[:2]+['--label',LABEL+'='+token]+args[2:],**kwargs)
                        state['cid']=result.decode().strip();owned(state['cid']);return result
                    return subprocess.check_output(args,**kwargs)
            os.chdir(snapshot)
            for k in list(os.environ):
                if k.startswith(('CLICKHOUSE_','SOC_','PYTEST_')):os.environ.pop(k)
            ns={'__name__':'isolated_rebuild','__file__':str(snapshot/'scripts/rebuild_week1.py'),'_verify_week2':verify_sql}
            exec(compile(tree,str(snapshot/'scripts/rebuild_week1.py'),'exec'),ns)
            ns['subprocess']=ProcessProxy()
            print('==== 2. BUILD ISOLATED FROZEN WAREHOUSE ====',flush=True)
            ns['run'](work,IMAGE)
        report['status']='PASS'
    except (Exception,SystemExit,KeyboardInterrupt) as err:
        report['status']='FAIL' if report.get('cases') else 'INCOMPLETE';report['error_type']=type(err).__name__
        print('==== FAILED OR INCOMPLETE | DETAILS KEPT PRIVATE ====',flush=True)
    finally:
        os.chdir(original_cwd);os.environ.clear();os.environ.update(oldenv)
        cleanup=True
        if state.get('cid'):
            try:
                exists=subprocess.run(['docker','inspect',state['cid']],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                if exists.returncode==0:
                    owned(state['cid']);subprocess.run(['docker','rm','-f','-v',state['cid']],stdout=subprocess.DEVNULL,check=True)
            except Exception:cleanup=False
        report['temporary_container_removed']=cleanup
        report['active_state_unchanged']=(active.read_bytes() if active.exists() else None)==active_before
        if not cleanup or not report['active_state_unchanged']:report['status']='INCOMPLETE'
        report['finished_utc']=utc();output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
        print('Report:',output,flush=True)
        print('==== '+report['status']+' | '+str(report.get('passed_both_runs',0))+'/28 BOTH RUNS ====')
    return 0 if report['status']=='PASS' else 1
if __name__=='__main__':
    print('==== START ====',flush=True)
    try:sys.exit(main())
    except (Exception,SystemExit) as e:
        if isinstance(e,SystemExit):raise
        print('==== FAILED | '+type(e).__name__+' ====');sys.exit(1)
