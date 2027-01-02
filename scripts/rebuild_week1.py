"""Run from the project root. Only --run starts an ephemeral local warehouse."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dotenv import dotenv_values

ROOT = Path.cwd().resolve()
PY = [sys.executable, "-I", "-B", "-X", "utf8"]
STEPS = ["validate_data", "transform_data", "generate_assets", "audit_data", "generate_schema"]
DB_STEPS = ["setup_permissions", "load_data", "validate_ticket_snapshot", "validate_business_metrics"]

def require(ok, message):
    if not ok:
        raise SystemExit(message)

def inputs():
    manifest = ROOT / "data/manifest.json"
    m = json.loads(manifest.read_text(encoding="utf-8-sig"))
    require(m.get("snapshot_id") == "soc-week1-v1" and m.get("frozen") is True
            and m.get("total_raw_records") == 781551 and len(m["sources"]) == 6,
            "Unexpected snapshot")
    cfg = ROOT/"configs/synthetic.yaml"
    if not cfg.is_file():
        cfg = ROOT/"configs/synthetic.example.yaml"
    require(cfg.is_file() and hashlib.sha256(cfg.read_bytes()).hexdigest()=="7af79aeeaa282104e528cf296e05f64153c3677cf12d3bdc4390c82979be0f8a", "Use Phase 1 seed-42 configuration")
    paths = [manifest, cfg, ROOT/"warehouse/views.sql"]
    paths += [ROOT/"scripts"/(step+".py") for step in STEPS+DB_STEPS]
    raw = set()
    for meta in m["sources"].values():
        p = (ROOT/meta["path"]).resolve()
        require(p.is_relative_to(ROOT/"data/raw") and p.is_file(), "Check raw file location")
        require(p.stat().st_size == meta["size_bytes"] and
                hashlib.sha256(p.read_bytes()).hexdigest() == meta["sha256"].lower(),
                "Frozen input mismatch: "+p.name)
        raw.add(p)
    require(len(raw)==6, "Duplicate raw path")
    for p in paths:
        require(p.is_file() and p.resolve()==p, "Check "+p.name)
    return paths+list(raw)

def prepare(work, files, name):
    for p in files:
        out = work/p.relative_to(ROOT)
        out.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(p,out)
    for folder in ["semantic_layer","tests"]:
        for p in (ROOT/folder).rglob("*"):
            if p.is_file() and p.suffix in (".py",".yaml",".yml") and p.resolve()==p:
                dest=work/p.relative_to(ROOT)
                dest.parent.mkdir(exist_ok=True,parents=True)
                shutil.copyfile(p,dest)
    if not (work/"configs/synthetic.yaml").exists():
        shutil.copyfile(work/"configs/synthetic.example.yaml",work/"configs/synthetic.yaml")
    for step in ["load_data","validate_ticket_snapshot"]:
        p=work/"scripts"/(step+".py")
        body=p.read_bytes()
        require(body.count(b'soc-clickhouse')==1, "Container reference changed: "+step)
        p.write_bytes(body.replace(b'soc-clickhouse',name.encode()))
    (work/"experiments/results").mkdir(parents=True)

def run(work,image):
    files=inputs()
    require(bool(shutil.which("docker")), "Docker CLI required")
    def docker(*args, **kwargs):
        return subprocess.check_output(["docker",*args],cwd=work,**kwargs).decode().strip()
    endpoint=os.getenv("DOCKER_HOST") or docker("context","inspect","--format","{{.Endpoints.docker.Host}}")
    require(endpoint.startswith(("npipe://","unix://")), "Use a local Docker context")
    require(bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]*",image)), "Supply --image or CLICKHOUSE_IMAGE")
    image_id=docker("image","inspect","--format","{{.Id}}",image)
    print("Local image",image_id,flush=True)
    name="soc-cvss-"+secrets.token_hex(6)
    prepare(work,files,name)
    child={k:v for k,v in os.environ.items() if not k.startswith(("CLICKHOUSE_","SOC_","PYTEST_"))}
    def step(title,*args):
        print("RUN",title,*args,flush=True)
        subprocess.run(PY+["scripts/"+title+".py",*args],cwd=work,env=child,check=True)
    for title in STEPS:
        step(title)
        if title == 'generate_assets':
            expected = {'dim_pnl': 'f6fa366097dab01e76de6877b89536effbba195acc1266599fd37c1e2f3e2408', 'dim_asset': 'febc269edbcdf26eea2c7125d68ec8c201d53080ae6f8add32ced785220c573e', 'fact_findings': 'ef42682dab82196bf8129db5a0559b80ec35337d735dc00668d1bddba4eea57d'}
            for table, digest in expected.items():
                parquet = work/'data/synthetic/v2'/(table+'.parquet')
                actual = hashlib.sha256(parquet.read_bytes()).hexdigest()
                require(actual == digest, f'[FAIL] {table}: expected {digest}, rebuilt {actual}')
                print('[CHECKSUM PASS]', table, actual, flush=True)
    admin=secrets.token_hex(24)
    settings=dict(CLICKHOUSE_HOST="127.0.0.1",CLICKHOUSE_DATABASE="soc_warehouse",
        CLICKHOUSE_ADMIN_USER="soc_admin",CLICKHOUSE_ADMIN_PASSWORD=admin,
        CLICKHOUSE_AGENT_USER="soc_agent",CLICKHOUSE_AGENT_PASSWORD=secrets.token_hex(24),
        CLICKHOUSE_MAX_EXECUTION_TIME=10,CLICKHOUSE_MAX_RESULT_ROWS=1000,
        CLICKHOUSE_MAX_MEMORY_USAGE=536870912,CLICKHOUSE_MAX_THREADS=2)
    cid=docker("run","--pull=never","--rm","-d","--name",name,
               "-p","127.0.0.1::8123","-e","CLICKHOUSE_PASSWORD",
               "-e","CLICKHOUSE_USER=soc_admin","-e","CLICKHOUSE_DB=soc_warehouse",
               "-e","CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1","--memory=4g",image_id,
               env={**child,"CLICKHOUSE_PASSWORD":admin})
    require(bool(re.fullmatch("[a-f0-9]{64}",cid)), "Unexpected container ID")
    try:
        binding=docker("port",cid,"8123/tcp")
        require(bool(re.fullmatch(r"127\.0\.0\.1:\d+",binding)), "Unexpected port binding")
        settings["CLICKHOUSE_HTTP_PORT"]=binding.split(":")[1]
        (work/".env").write_text("".join(f"{k}={v}\n" for k,v in settings.items()))
        client=["exec","-i",cid,"/usr/bin/clickhouse","client","--user","soc_admin","--database","soc_warehouse"]
        for _ in range(60):
            try:
                if docker(*client,"--query","SELECT 1",stderr=subprocess.DEVNULL)=="1":
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(2)
        else:
            raise SystemExit("Temporary warehouse did not start")
        step("setup_permissions")
        docker(*client,"--multiquery",input=(work/"warehouse/schema.sql").read_bytes())
        for options in [("--dry-run",),(),("--verify-only",)]:
            step("load_data",*options)
        docker(*client,"--multiquery",input=(work/"warehouse/views.sql").read_bytes())
        step("validate_ticket_snapshot")
        step("validate_business_metrics")
        child["SOC_RUN_CLICKHOUSE_TESTS"]="1"
        code="""import sys,pytest,os
sys.path.insert(0,os.getcwd())
raise SystemExit(pytest.main(['tests/unit','tests/integration','-q','--tb=short','-p','no:cacheprovider','--junitxml=results.xml']))"""
        subprocess.run(PY+["-c",code],cwd=work,env=child,check=True)
        import xml.etree.ElementTree as ET
        cases=ET.parse(work/"results.xml").findall(".//testcase")
        require(len(cases)==682 and not any(c.find("skipped") is not None for c in cases),
                "Review changed test count or skips")
    finally:
        docker("stop",cid)
    print("REBUILD PASS | 682 tests | temporary warehouse stopped")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--run",action="store_true")
    parser.add_argument("--image")
    args=parser.parse_args()
    if args.run:
        image=args.image or dotenv_values(ROOT/".env",interpolate=False).get("CLICKHOUSE_IMAGE") or ""
        with tempfile.TemporaryDirectory(prefix="soc_week1_") as td:
            run(Path(td),image)
    else:
        inputs()
        print("Frozen input checks passed. No database started.")
