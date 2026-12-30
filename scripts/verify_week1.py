"""Windows 64-bit Python 3.12. Run in a trusted checkout of feature/week1-mentor-fixes.
Optional --repo HTTPS_OR_SSH_URL clones the feature branch instead. No WSL shell needed.
Uses only committed files. Installs the project's dependencies and runs its code.
"""
import os,sys,subprocess as sp,shutil,hashlib,secrets,json,re,tempfile,platform,argparse,time
from pathlib import Path
import xml.etree.ElementTree as ET
from collections import Counter
BRANCH='feature/week1-mentor-fixes'
BASE='9e6c445a0aaa40ec2a20174cad670410ab365375'
IMAGE='clickhouse/clickhouse-server@sha256:30aaf1793584875cc525690af0bb7c8efe96523fc1346e03a29fd9345e1a292d'
LABEL='org.soc.week1.verify'
EXPECTED=dict(findings=15000,distinct_cves=8324,overdue=6524,overdue_kev=1512,unknown_overdue=525,at_snapshot=15000)
SQL="""SELECT count() AS findings, uniqExact(cve_id) AS distinct_cves, countIf(is_overdue) AS overdue, countIf(is_overdue AND is_kev) AS overdue_kev, countIf(isNull(is_overdue)) AS unknown_overdue, countIf(snapshot_date=toDate('2026-12-25')) AS at_snapshot FROM fact_findings FORMAT JSONEachRow"""
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def say(*x):print(*x,flush=True)
def get(*a,cwd=None):
    return sp.check_output(a,cwd=cwd,encoding='utf-8',errors='replace').strip()
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf8')
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def git(repo,*args):return get('git','--no-replace-objects','-C',str(repo),*args)
def run(name,*a,cwd):
    say('RUN',name)
    p=sp.run(a,cwd=cwd)
    require(not p.returncode,f'{name} failed (exit {p.returncode})')
def checkout(repo,dst,expected):
    commit=git(repo,'rev-parse','--verify','HEAD')
    require(git(repo,'branch','--show-current')==BRANCH,'Open the cloned feature/week1-mentor-fixes branch first.')
    chain=git(repo,'rev-list','--reverse',BASE+'..'+commit).splitlines()
    require(len(chain) in (1,2),'Unexpected history length')
    for parent,child in zip([BASE]+chain,chain):
        require(git(repo,'show','-s','--format=%P',child)==parent,'Unexpected parent. Use the full feature clone.')
    if len(chain)==2:
        require(git(repo,'diff','--name-only',chain[0],chain[1])=='scripts/verify_week1.py','Unexpected second commit')
    require(not expected or expected.lower()==commit,'Commit does not match --commit')
    say('Testing committed snapshot',commit)
    raw=sp.check_output(['git','--no-replace-objects','-C',str(repo),'ls-tree','-rz',commit])
    paths=set()
    for entry in raw.split(b'\0'):
        if not entry:continue
        head,path=entry.split(b'\t',1);mode,kind,oid=head.decode().split()
        name=path.decode('utf8')
        require(kind=='blob' and mode in ('100644','100755'),'Unexpected link or submodule')
        require(not re.search(r'(^|/)(\.env|\.git|\.venv|\.venv-wsl)(/|$)|^configs/synthetic\.yaml$|^experiments/phase[0-9]|^evaluation/week[0-9]|^scripts/week[0-9]',name,re.I),'Unexpected private files or Week 2 content')
        if not name.startswith(('scripts/','tests/','semantic_layer/','configs/','warehouse/','data/raw/')) and name not in ('data/manifest.json','requirements.txt','.env.example','docker-compose.yml'):continue
        dest=dst/name
        require(not re.search(r'[:\\]',name) and '..' not in name.split('/') and dest.resolve().is_relative_to(dst.resolve()) and name.casefold() not in paths,'Invalid path')
        paths.add(name.casefold())
        dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('xb') as f:
            sp.run(['git','--no-replace-objects','-C',str(repo),'cat-file','blob',oid],stdout=f,check=True)
    require(sha(dst/'configs/synthetic.example.yaml')=='7af79aeeaa282104e528cf296e05f64153c3677cf12d3bdc4390c82979be0f8a','Synthetic config digest mismatch')
    require(IMAGE in (dst/'.env.example').read_text(encoding='utf-8-sig'),'Image pin differs')
    require('682' in (dst/'scripts/rebuild_week1.py').read_text(encoding='utf-8-sig'),'Unexpected rebuild version')
    return commit
def frozen(repo,dst):
    m=json.loads((dst/'data/manifest.json').read_text(encoding='utf-8-sig'))
    require(m['frozen'] is True and m['snapshot_id']=='soc-week1-v1' and len(m['sources'])==6,'Wrong snapshot')
    src={}
    for k,v in m['sources'].items():
        p=(dst/v['path']).resolve()
        require(p.is_relative_to((dst/'data/raw').resolve()) and p not in src,'Invalid raw path')
        src[p]=(k,v)
        if p.exists():
            with p.open('rb') as f:ptr=f.read(80)
            if ptr.startswith(b'version https://git-lfs.github.com/spec/v1'):
                old=(repo/v['path']).resolve()
                require(old.is_relative_to((repo/'data/raw').resolve()) and old.is_file() and sha(old)==v['sha256'].lower(),'Git LFS data missing. Run git lfs pull in checkout.')
                shutil.copyfile(old,p)
    missing=[k for p,(k,v) in src.items() if not p.is_file()]
    require(set(missing)<= {'first_epss'},'Unexpected missing inputs: '+str(missing))
    if missing:
        say('Restoring the pinned EPSS file (expected on a clean clone)')
        run('download EPSS',sys.executable,'-I','-B','-X','utf8','scripts/download_data.py',cwd=dst)
    for p,(k,v) in src.items():
        require(p.is_file() and p.stat().st_size==v['size_bytes'] and sha(p)==v['sha256'].lower(),'Checksum error: '+k)
    say('[PASS] Six frozen input hashes')
    return {k:v['sha256'] for k,v in src.values()}
def junit(p):
    root=ET.parse(p).getroot()
    cases=list(root.iter('testcase'))
    kinds=Counter();seen=set()
    for t in cases:
        parts=t.get('classname','').split('.')
        key=(t.get('classname'),t.get('name'))
        require(key not in seen,'Duplicate JUnit case');seen.add(key)
        kinds['integration' if 'integration' in parts else 'unit' if 'unit' in parts else 'other']+=1
    require(kinds==Counter(unit=504,integration=178) and not any(x.tag in ('failure','error','skipped') for x in root.iter()),'Expected 504 unit + 178 integration, no skipped or failed tests. Got '+str(kinds))
    return dict(kinds)
def ids(token):
    return get('docker','ps','-aq','--no-trunc','--filter','label='+LABEL+'='+token).splitlines()
def owned(cid,token):
    require(re.fullmatch('[a-f0-9]{64}',cid) and ids(token)==[cid],'Temporary container identity mismatch')
def verify_metrics(data):
    require(data==EXPECTED,'Metric mismatch: '+str(data))
def metrics(cid,token):
    owned(cid,token)
    line=get('docker','exec',cid,'/usr/bin/clickhouse','client','--user','soc_admin','--database','soc_warehouse','--query',SQL)
    return {k:int(v) for k,v in json.loads(line).items()}
def rebuild(tmp,token):
    # Run the committed pipeline with its normal steps. Add one ownership label,
    # and read business metrics immediately before its normal docker stop.
    import importlib.util
    spec=importlib.util.spec_from_file_location('soc_verified_rebuild',Path.cwd()/'scripts/rebuild_week1.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    real=sp.check_output
    image=get('docker','image','inspect','--format','{{.Id}}',IMAGE)
    state={}
    class DockerCalls:
        def __getattr__(self,k):return getattr(sp,k)
        def check_output(self,a,**kw):
            require(a[0]=='docker','Only Docker expected')
            if a[1]=='run':
                require(not state and len(a)>=10 and a[2:6]==['--pull=never','--rm','-d','--name'] and re.fullmatch('soc-cvss-[a-f0-9]{12}',a[6]) and a[7:9]==['-p','127.0.0.1::8123'] and a[-1]==image,'Unexpected container configuration')
                b=real(a[:2]+['--label',LABEL+'='+token]+a[2:],**kw)
                cid=b.decode().strip();owned(cid,token);state['id']=cid
                return b
            if a[1] in ['port','exec','stop']:
                cid=state['id'];owned(cid,token)
                require(a[3 if a[2]=='-i' else 2]==cid,'Wrong target container')
                if a[1]=='stop':
                    try:
                        if (tmp/'work/results.xml').is_file():save(tmp/'metrics.json',metrics(cid,token))
                    finally:b=real(a,**kw)
                    return b
            else:require(a[1] in ['context','image'] and a[2]=='inspect','Unexpected docker action')
            return real(a,**kw)
    module.subprocess=DockerCalls()
    work=tmp/'work';work.mkdir()
    module.run(work,IMAGE)
def verify():
    parser=argparse.ArgumentParser(description='Run the trusted Week 1 feature from Windows PowerShell.')
    parser.add_argument('--repo',help='Optional trusted Git URL. Without this use the local feature checkout.')
    parser.add_argument('--commit',help='Optional full expected feature SHA-1')
    args=parser.parse_args()
    require(os.name=='nt' and sys.version_info[:2]==(3,12) and sys.maxsize>2**32,'Use Windows x64 with py -3.12')
    require(shutil.which('git') and shutil.which('docker'),'Install Git for Windows and start Docker Desktop')
    for k in list(os.environ):
        if k.upper().startswith(('CLICKHOUSE_','SOC_','PYTEST_','PYTHON','VIRTUAL_ENV','COMPOSE_','GIT_DIR','GIT_INDEX_FILE','GIT_WORK_TREE','GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES')):os.environ.pop(k)
    os.environ.update(POLARS_MAX_THREADS='2',GIT_NO_REPLACE_OBJECTS='1',GIT_OPTIONAL_LOCKS='0',NO_PROXY='localhost,127.0.0.1,'+os.getenv('NO_PROXY',''))
    endpoint=os.getenv('DOCKER_HOST') or get('docker','context','inspect','--format','{{.Endpoints.docker.Host}}')
    require(endpoint.lower().startswith('npipe:////./pipe/'),'Use local Docker Desktop named pipe')
    require(get('docker','info','--format','{{.OSType}}')=='linux','Switch Docker Desktop to Linux containers')
    root=Path(os.environ['LOCALAPPDATA'])/'SOC-Week1';root.mkdir(parents=True,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='verify-',dir=root))
    token=secrets.token_hex(20)
    report={'status':'INCOMPLETE','python':platform.python_version(),'image':IMAGE,'branch':BRANCH,'docker':get('docker','version','--format','{{.Server.Version}}')}
    say('Local evidence:',out)
    try:
        with tempfile.TemporaryDirectory(prefix='w1-') as folder:
            tmp=Path(folder).resolve();dst=tmp/'src';dst.mkdir()
            if args.repo:
                require(args.repo.startswith(('https://','git@','ssh://')),'Use a trusted HTTPS or SSH repository URL')
                repo=tmp/'git'
                run('clone', 'git','clone','--no-tags','--single-branch','--branch',BRANCH,'--',args.repo,str(repo),cwd=tmp)
            else:repo=Path(get('git','rev-parse','--show-toplevel')).resolve()
            report['commit']=checkout(repo,dst,args.commit)
            report['inputs']=frozen(repo,dst)
            run('pull pinned ClickHouse','docker','pull','--platform','linux/amd64',IMAGE,cwd=dst)
            report['image_id']=get('docker','image','inspect','--format','{{.Id}}',IMAGE)
            require(get('docker','image','inspect','--format','{{.Os}}/{{.Architecture}}',IMAGE)=='linux/amd64','Wrong platform')
            run('venv',sys.executable,'-I','-m','venv',str(tmp/'env'),cwd=tmp)
            py=str(tmp/'env/Scripts/python.exe')
            run('dependencies',py,'-I','-m','pip','install','--disable-pip-version-check','-q','--retries','3','-r','requirements.txt',cwd=dst)
            run('pip check',py,'-I','-m','pip','check',cwd=dst)
            run('preflight',py,'-I','-B','-X','utf8','scripts/rebuild_week1.py',cwd=dst)
            require(not ids(token),'Unexpected existing container')
            run('isolated rebuild',py,'-I','-B','-u','-X','utf8',str(Path(__file__).resolve()),'--internal-rebuild',str(tmp),token,cwd=dst)
            xml=tmp/'work/results.xml';report['tests']=junit(xml)
            report['metrics']=json.loads((tmp/'metrics.json').read_text())
            verify_metrics(report['metrics'])
            report['junit_sha256']=sha(xml)
            report['passed']=682;report['skipped']=0
            say('[PASS] Warehouse:',report['metrics'])
    finally:
        try:
            for cid in ids(token):
                owned(cid,token)
                sp.run(['docker','rm','-f','-v',cid],check=True)
            require(not ids(token),'Cleanup incomplete')
            report['temporary_container_removed']=True
        finally:save(out/'summary.json',report)
    report['status']='PASS';save(out/'summary.json',report)
    say('[PASS] 504 unit + 178 integration = 682 passed, 0 skipped')
    say('Commit:',report['commit'])
    say('Share only:',out/'summary.json')
if __name__=='__main__':
    try:
        if sys.argv[1:2]==['--internal-rebuild']:
            tmp=Path(sys.argv[2]).resolve()
            require(Path.cwd().resolve()==tmp/'src' and re.fullmatch('[0-9a-f]{40}',sys.argv[3]),'Invalid work folder')
            rebuild(tmp,sys.argv[3])
        else:verify()
    except (Exception,KeyboardInterrupt) as e:
        say('[STOP]',('Command failed, see output above' if isinstance(e,sp.CalledProcessError) else str(e)) or type(e).__name__)
        sys.exit(1)
