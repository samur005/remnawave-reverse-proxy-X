#!/usr/bin/env python3
"""Manage only static files for an existing Remnawave node's SelfSteal web root."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import urllib.parse
import zipfile

ROOT = Path("/var/www/html")
STATE = Path("/var/lib/remnawave-selfsteal")
CATALOG = Path(__file__).with_name("selfsteal_catalog.json")
MAX_ARCHIVE = 512 * 1024 * 1024
MAX_SITE = 128 * 1024 * 1024
MAX_FILES = 5000
STATIC_TYPES = {".html",".htm",".css",".js",".mjs",".json",".map",".svg",".png",".jpg",".jpeg",
                ".webp",".gif",".ico",".bmp",".avif",".woff",".woff2",".ttf",".otf",".eot",
                ".txt",".md",".xml",".pdf",".mp4",".webm",".mp3",".ogg",".wav",".webmanifest"}
SOURCES = {
    "simple": ("eGamesAPI/simple-web-templates", "6b7690b37af85c35117b6da65a36b1b3e0503477"),
    "sni": ("distillium/sni-templates", "99fafe48b41060f1225592b472994af6c21b057d"),
    "nothing": ("prettyleaf/nothing-sni", "58a6d1b012ad87d6194c64feb81c0a8801db3f93"),
}

def catalog():
    data = json.loads(CATALOG.read_text(encoding="utf-8"))
    return {i["id"]: i for i in data["items"]}

def fail(text):
    raise ValueError(text)

def safe_path(name):
    if not name or "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        fail("Unsafe archive path")
    path = PurePosixPath(name)
    if any(p in {"..", "."} for p in path.parts) or not path.parts:
        fail("Unsafe archive path")
    return path

def regular_site_items(folder):
    for p in folder.rglob("*"):
        if p.is_symlink() or not (p.is_dir() or p.is_file()):
            fail("Symlinks and special files are not allowed")
        if p.is_file():
            yield p

def validate_site(folder):
    files = list(regular_site_items(folder))
    if len(files) > MAX_FILES or sum(p.stat().st_size for p in files) > MAX_SITE:
        fail("Static site exceeds size/file limit")
    entry = folder / "index.html"
    if not entry.is_file() or entry.stat().st_size == 0:
        fail("Site must contain a nonempty index.html")
    for p in files:
        if p.suffix.lower() not in STATIC_TYPES and p.name.lower() not in {"license","licence","readme","robots.txt"}:
            fail("Unsupported static file: " + p.name)
        if p.suffix.lower() in {".html",".htm"}:
            content = p.read_text(encoding="utf-8", errors="replace")
            if re.search(r'<input\b[^>]*\btype\s*=\s*["\']?password\b', content, re.I):
                fail("Password forms are not supported in static templates")

def extract(zip_path, stage, template=None):
    """Extract selected files only, never archive symlinks or traversal paths."""
    with zipfile.ZipFile(zip_path) as z:
        entries = z.infolist()
        if len(entries) > 250000: fail("Archive has too many entries")
        prefix = None
        if template:
            source, name = template
            repo, ref = SOURCES[source]
            prefix = PurePosixPath(repo.split("/")[1] + "-" + ref) / name
        else:
            # Custom ZIP may wrap the site in one top-level folder.
            regular = [safe_path(i.filename) for i in entries if not i.is_dir()]
            if not any(p == PurePosixPath("index.html") for p in regular):
                parents = {p.parts[0] for p in regular}
                if len(parents)==1 and len(regular)>0 and PurePosixPath(next(iter(parents)), "index.html") in regular:
                    prefix = PurePosixPath(next(iter(parents)))
        total = count = 0
        processed = set()
        for item in entries:
            path = safe_path(item.filename)
            if prefix is not None:
                if path == prefix and template and template[0]=="nothing":
                    rel = PurePosixPath("index.html")
                else:
                    try: rel = path.relative_to(prefix)
                    except ValueError: continue
            else:
                rel = path
            if item.is_dir() or not rel.parts: continue
            mode = (item.external_attr >> 16) & 0xFFFF
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                fail("Symlinks and special files are not allowed")
            if any(part.startswith(".") for part in rel.parts):
                if template: continue
                fail("Hidden files are not accepted")
            if rel.suffix.lower() not in STATIC_TYPES and rel.name.lower() not in {"license","licence","readme"}:
                if template: continue  # Do not publish backend scripts or other nonstatic assets.
                fail("Unsupported static file: " + rel.name)
            if rel in processed: fail("Duplicate archive entry")
            processed.add(rel)
            count += 1
            total += item.file_size
            if count > MAX_FILES or total > MAX_SITE: fail("Static site exceeds size/file limit")
            dst = stage.joinpath(*rel.parts)
            dst.parent.mkdir(parents=True, exist_ok=True)
            with z.open(item) as src, dst.open("xb") as out:
                shutil.copyfileobj(src, out, length=65536)
    validate_site(stage)

def download(source, out):
    repo, ref = SOURCES[source]
    url = f"https://codeload.github.com/{repo}/zip/{ref}"
    # Only a fixed, pinned public catalog source; no arbitrary remote URL.
    req = urllib.request.Request(url, headers={"User-Agent":"Remnawave-X-SelfSteal"})
    with urllib.request.urlopen(req, timeout=60) as response, out.open("xb") as file:
        total=0
        while True:
            chunk=response.read(65536)
            if not chunk: break
            total+=len(chunk)
            if total>MAX_ARCHIVE: fail("Archive exceeds download limit")
            file.write(chunk)

def bounded_get(url, limit):
    req=urllib.request.Request(url,headers={"User-Agent":"Remnawave-X-SelfSteal"})
    with urllib.request.urlopen(req,timeout=60) as response:
        payload=response.read(limit+1)
    if len(payload)>limit:fail("Downloaded resource exceeds permitted size")
    return payload

def fetch_blob(repo,ref,path,expected_sha,limit):
    url=f"https://raw.githubusercontent.com/{repo}/{ref}/{urllib.parse.quote(path,safe='/')}"
    data=bounded_get(url,limit)
    actual=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\x00"+data).hexdigest()
    if actual!=expected_sha:fail("Template file hash mismatch: "+path)
    return data

def materialize_template(item,stage):
    """Fetch only one pinned directory, not the ~385 MB Simple Web repository."""
    source=item["source"]; name=item["path"]; repo,ref=SOURCES[source]
    sha=item.get("gitSha","")
    if not re.fullmatch(r"[a-f0-9]{40}",sha):fail("Catalog has invalid Git object")
    if item.get("gitType")=="blob" and source=="nothing":
        (stage/"index.html").write_bytes(fetch_blob(repo,ref,name,sha,MAX_SITE))
    elif item.get("gitType")=="tree":
        obj=json.loads(bounded_get(f"https://api.github.com/repos/{repo}/git/trees/{sha}?recursive=1",10*1024*1024))
        if obj.get("sha")!=sha or obj.get("truncated"):fail("Incomplete Git tree")
        count=total=0
        processed=set()
        for entry in obj.get("tree",[]):
            path=safe_path(entry["path"])
            if entry.get("type")=="tree":continue
            if entry.get("type")!="blob" or entry.get("mode") not in {"100644","100755"}:
                fail("Symlinks and special files are not allowed")
            if path in processed:fail("Duplicate Git tree entry")
            processed.add(path)
            if any(part.startswith(".") for part in path.parts):continue
            if path.suffix.lower() not in STATIC_TYPES and path.name.lower() not in {"license","licence","readme"}:continue
            declared=entry.get("size",0)
            if not isinstance(declared,int) or declared<0:fail("Invalid Git blob size")
            total+=declared; count+=1
            if total>MAX_SITE or count>MAX_FILES:fail("Static site exceeds size/file limit")
            blob=fetch_blob(repo,ref,name+"/"+str(path),entry["sha"],declared)
            if len(blob)!=declared:fail("Git blob size mismatch")
            dst=stage.joinpath(*path.parts)
            dst.parent.mkdir(parents=True,exist_ok=True)
            dst.write_bytes(blob)
    else:
        fail("Invalid Git object type")
    validate_site(stage)

def ensure_node():
    """Never touch a panel-only host or an unexpected web root."""
    if os.geteuid()!=0: fail("Run on the selected node as root")
    if ROOT.is_symlink() or not ROOT.is_dir(): fail("Expected node web root is missing")
    if not any((Path(p)/"docker-compose.yml").is_file() for p in ["/opt/remnanode","/opt/remnawave"]):
        fail("Remnawave node installation not found")
    def inspect(name):
        p=subprocess.run(["docker","inspect",name],capture_output=True,check=False,text=True,timeout=10)
        if p.returncode: return None
        try: return json.loads(p.stdout)[0]
        except (ValueError,IndexError): return None
    node=inspect("remnanode")
    if not node or not node.get("State",{}).get("Running"):
        fail("Running remnanode container not found")
    for name in ("remnawave-nginx","caddy-remnawave"):
        web=inspect(name)
        if web and web.get("State",{}).get("Running") and any(
            Path(m.get("Source","/"))==ROOT and m.get("Destination")==str(ROOT)
            for m in web.get("Mounts",[])
        ): return name
    fail("No supported running web-server bind mount for SelfSteal")

def current_meta():
    try: return json.loads((STATE/"current.json").read_text())
    except (OSError,ValueError): return {"template":"unknown"}

def store_meta(meta):
    tmp=STATE/"current.json.new"
    tmp.write_text(json.dumps(meta,ensure_ascii=False)+"\n")
    os.replace(tmp,STATE/"current.json")

def swap_site(stage, meta, restore=False):
    """Keep the original mountpoint inode; restore old entries on any failed move."""
    stage=Path(stage)
    with tempfile.TemporaryDirectory(prefix=".selfsteal-swap-",dir=ROOT.parent) as tmp:
        tmp=Path(tmp)
        # A local copy protects the downloadable/custom staging directory.
        next_root=tmp/"next"
        shutil.copytree(stage,next_root,symlinks=restore)
        if not restore:
            next_root.chmod(0o755)
            for p in next_root.rglob("*"): p.chmod(0o755 if p.is_dir() else 0o644)
        old_root=tmp/"old"
        old_root.mkdir()
        old_meta=current_meta()
        moved_old=[]
        moved_new=[]
        backup_tmp=STATE/"previous.new"
        backup=STATE/"previous"
        backup_old=STATE/"previous.old"
        for p in (backup_tmp,backup_old):
            if p.exists(): shutil.rmtree(p)
        # Copy old content before any modification; backup is not served.
        backup_tmp.mkdir(mode=0o700)
        shutil.copytree(ROOT,backup_tmp/"site",symlinks=True)
        (backup_tmp/"metadata.json").write_text(json.dumps(old_meta,ensure_ascii=False)+"\n")
        journal=STATE/"pending.json"
        # Publish the on-disk recovery copy before touching the served mount.
        if backup.exists(): os.replace(backup,backup_old)
        os.replace(backup_tmp,backup)
        journal.write_text(json.dumps({"recover":"previous/site"})+"\n")
        try:
            for n in list(ROOT.iterdir()):
                os.replace(n,old_root/n.name)
                moved_old.append(n.name)
            for n in list(next_root.iterdir()):
                os.replace(n,ROOT/n.name)
                moved_new.append(n.name)
            if not (ROOT/"index.html").is_file(): fail("Installed site missing index.html")
            store_meta(meta)
            journal.unlink()
        except BaseException:
            for n in moved_new:
                p=ROOT/n
                if p.is_dir() and not p.is_symlink(): shutil.rmtree(p)
                elif p.exists() or p.is_symlink(): p.unlink()
            for n in moved_old: os.replace(old_root/n,ROOT/n)
            if backup_old.exists():
                if backup.exists(): shutil.rmtree(backup)
                os.replace(backup_old,backup)
            elif backup.exists() and not backup_tmp.exists():
                shutil.rmtree(backup)
            if backup_tmp.exists(): shutil.rmtree(backup_tmp)
            if journal.exists(): journal.unlink()
            raise
        if backup_old.exists(): shutil.rmtree(backup_old)

@contextlib.contextmanager
def locked():
    STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (STATE/"lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        yield

def run(args):
    if args.action=="list":
        print(json.dumps(list(catalog().values()),ensure_ascii=False));return
    web=ensure_node()
    with locked():
        if args.action=="status":
            print(json.dumps({"webServer":web,**current_meta(),"rollback":(STATE/"previous"/"site"/"index.html").is_file(),"interrupted":(STATE/"pending.json").exists()},ensure_ascii=False))
            return
        interrupted=(STATE/"pending.json").exists()
        if interrupted and args.action!="rollback":
            fail("An interrupted replacement needs rollback first")
        if args.action=="rollback":
            prev=STATE/"previous"
            if not (prev/"site"/"index.html").is_file():fail("No backup is available")
            with tempfile.TemporaryDirectory(prefix=".selfsteal-rollback-",dir=ROOT.parent) as tmp:
                stage=Path(tmp)/"site"
                shutil.copytree(prev/"site",stage,symlinks=True)
                m=prev/"metadata.json"
                meta=json.loads(m.read_text()) if m.is_file() else {"template":"unknown"}
                # Restore exactly what the node served before; do not follow links or chmod them.
                if interrupted:
                    # Explicit recovery from the durable pre-change backup.
                    for old in ROOT.iterdir():
                        if old.is_dir() and not old.is_symlink(): shutil.rmtree(old)
                        else: old.unlink()
                    for old in stage.iterdir():
                        os.replace(old,ROOT/old.name)
                    store_meta(meta)
                    (STATE/"pending.json").unlink()
                else:
                    swap_site(stage,meta,restore=True)
        else:
            with tempfile.TemporaryDirectory(prefix="selfsteal-site-") as tmp:
                temp=Path(tmp); stage=temp/"site";stage.mkdir()
                if args.action=="apply":
                    item=catalog().get(args.template)
                    if item is None: fail("Unknown catalog template")
                    source=item["source"]; name=item["path"]
                    if source not in SOURCES or "/" in name or ".." in name: fail("Invalid catalog entry")
                    materialize_template(item,stage)
                    meta={"template":args.template}
                else:
                    source=Path(args.file)
                    if not source.is_file() or source.stat().st_size>MAX_ARCHIVE: fail("Invalid upload")
                    if source.suffix.lower()==".zip":
                        extract(source,stage)
                    elif source.suffix.lower() in {".html",".htm"}:
                        shutil.copyfile(source,stage/"index.html")
                        validate_site(stage)
                    else:fail("Only HTML or ZIP may be uploaded")
                    meta={"template":"custom"}
                swap_site(stage,meta)
        print(json.dumps({"ok":True,"webServer":web,**current_meta(),"rollback":(STATE/"previous"/"site"/"index.html").is_file()},ensure_ascii=False))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    for name in ("list","status","rollback"):sub.add_parser(name)
    sub.add_parser("apply").add_argument("template")
    sub.add_parser("upload").add_argument("file")
    try: run(parser.parse_args())
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,subprocess.SubprocessError) as e:
        print(json.dumps({"ok":False,"error":str(e)},ensure_ascii=False),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
