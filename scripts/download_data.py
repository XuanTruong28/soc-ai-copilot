"""Restore only byte-identical inputs. No overwrite and no manifest updates."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
EPSS = "epss_scores-2026-12-24.csv.gz"
URLS = {
    "cisa_kev": ["https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv",
                 "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.csv"],
    "uci_incident": ["https://archive.ics.uci.edu/static/public/498/incident+management+process+enriched+event+log.zip"],
    "first_epss": ["https://raw.githubusercontent.com/empiricalsec/epss_scores/main/2026/"+EPSS,
                   "https://epss.empiricalsecurity.com/"+EPSS],
    **{f"nvd_{y}": [f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz"]
       for y in (2024, 2025, 2026)}
}


def matches(path, meta):
    if not path.is_file() or path.stat().st_size != meta["size_bytes"]:
        return False
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() == meta["sha256"].lower()


def copy_limit(src, dst, limit):
    with dst.open("wb") as out:
        while block := src.read(1024 * 1024):
            limit -= len(block)
            if limit < 0:
                raise ValueError("size limit")
            out.write(block)


def fetch(key, meta, scratch):
    path = scratch / key
    for url in URLS[key]:
        try:
            with urlopen(url, timeout=90) as response:
                if not response.url.startswith("https://"):
                    raise ValueError("unexpected protocol")
                copy_limit(response, path, meta["size_bytes"] + 8_000_000)
            if matches(path, meta):
                return path
            if key == "uci_incident":
                inner = scratch / "inner.zip"
                with ZipFile(path) as archive, archive.open("incident_event_log.zip") as stream:
                    copy_limit(stream, inner, meta["size_bytes"])
                if matches(inner, meta):
                    return inner
        except Exception as exc:
            print(key, type(exc).__name__)
    raise SystemExit("STOP: no matching official copy for "+key+
                     ". Restore the frozen files with --from-dir. Keep the manifest unchanged.")


def restore(backup=None, check=False):
    manifest = json.loads((ROOT/"data/manifest.json").read_text("utf-8-sig"))
    if (manifest.get("snapshot_id") != "soc-week1-v1" or manifest.get("frozen") is not True
            or set(manifest["sources"]) != set(URLS)):
        raise SystemExit("Unexpected manifest")
    raw = ROOT/"data/raw"
    raw.mkdir(parents=True, exist_ok=True)
    if raw.resolve() != raw:
        raise SystemExit("Unexpected raw directory")
    with tempfile.TemporaryDirectory(dir=raw) as temp:
        pending = {}
        seen = set()
        for key, meta in manifest["sources"].items():
            dst = ROOT/meta["path"]
            if dst.resolve() != dst or not dst.is_relative_to(raw) or dst in seen:
                raise SystemExit("Unsafe or duplicate path")
            seen.add(dst)
            if dst.exists():
                if not matches(dst, meta):
                    raise SystemExit("STOP: existing file differs, left unchanged: "+key)
                print("VERIFIED", key)
                continue
            if check:
                raise SystemExit("Missing "+key)
            if backup:
                src = backup / dst.relative_to(raw)
                if not matches(src, meta):
                    raise SystemExit("Invalid or missing backup: "+key)
            else:
                src = fetch(key, meta, Path(temp))
            staged = Path(temp)/(key+".ready")
            shutil.copyfile(src, staged)
            if not matches(staged, meta):
                raise SystemExit("Checksum mismatch: "+key)
            pending[dst] = staged
        for dst, staged in pending.items():
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.link(staged, dst)
        print("PASS | 6 frozen inputs verified | restored", len(pending))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--from-dir", type=Path, help="Folder containing cisa_kev, epss, nvd and uci")
    choice.add_argument("--check", action="store_true", help="Offline check only")
    args = parser.parse_args()
    restore(args.from_dir, args.check)
