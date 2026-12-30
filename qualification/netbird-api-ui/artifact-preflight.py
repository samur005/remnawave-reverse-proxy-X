"""Disposable GitHub-hosted artifact placement proof only; no real delivery or enrollment."""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

root=Path(sys.argv[1])
client=Path(sys.argv[2])
sys.path.insert(0,sys.argv[3])
import ops_netbird_fixed_runtime as rt

assert os.geteuid()==0
assert root.is_dir() and not root.is_symlink() and root.stat().st_uid==0
assert stat.S_IMODE(root.stat().st_mode)==0o700
assert rt.CLIENT_ARTIFACT_RELEASE_VERIFIED is False
assert rt.CLIENT_SHA256=='849016d34b85a1989fd3afcb26911b0ca8e6a54b08acd340f56458f61d619e86'

def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()
assert sha(client)==rt.CLIENT_SHA256
with client.open('rb') as f:
    elf=f.read(20)
assert elf[:4]==b'\x7fELF' and elf[4:6]==b'\x02\x01' and int.from_bytes(elf[18:20],'little')==62
print('ARTIFACT_PINNED_AMD64_ELF_PASS')

def exact_metadata(p):
    st=p.lstat()
    assert stat.S_ISREG(st.st_mode) and not p.is_symlink()
    assert st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700 and st.st_nlink==1
    assert p.parent.stat().st_uid==0 and stat.S_IMODE(p.parent.stat().st_mode)==0o700
    assert sha(p)==rt.CLIENT_SHA256

def atomic_stage(dest):
    # The temporary file is exclusive, root-owned and never visible as the
    # final path until its content and mode are validated. link is atomic,
    # refuses an existing destination, and the temporary name is removed.
    fd,tmp=tempfile.mkstemp(prefix='.netbird-',dir=dest.parent)
    tmp=Path(tmp)
    try:
        with os.fdopen(fd,'wb') as out, client.open('rb') as source:
            shutil.copyfileobj(source,out,1024*1024)
            out.flush();os.fchmod(out.fileno(),0o700);os.fsync(out.fileno())
        exact_metadata(tmp)
        os.link(tmp,dest,follow_symlinks=False)
    finally:
        tmp.unlink(missing_ok=True)
    fd=os.open(dest.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
    exact_metadata(dest)

cases=root/'artifact-cases'
cases.mkdir(mode=0o700)
def test_case(label,kind):
    case=cases/label
    case.mkdir(mode=0o700)
    artifacts=case/'artifacts'
    artifacts.mkdir(mode=0o700)
    artifact=artifacts/'netbird'
    if kind=='absent':pass
    elif kind=='bad-hash':
        artifact.write_bytes(b'wrong synthetic digest');artifact.chmod(0o700)
    elif kind=='symlink':
        artifact.symlink_to(client)
    else:
        atomic_stage(artifact)
        if kind=='hardlink':os.link(artifact,artifacts/'second')
        elif kind=='broad-mode':artifact.chmod(0o755)
        elif kind=='parent-mode':artifacts.chmod(0o755)
        elif kind=='wrong-owner':os.chown(artifact,65534,65534)
        else:raise AssertionError('unknown fixture case')
    check(label,case,artifact,False)

def check(label,case,artifact,allow):
    paths=rt.RuntimePaths(marker=str(case/'owned'/'install-v1'),fixed=str(case/'owned'/'fixed'),
        artifact=str(artifact),socket=str(case/'run'/'daemon.sock'),service='rwx-artifact-proof.service',
        dropin=str(case/'dropin'/'99-rwx-fixed-origin.conf'))
    script=rt.preflight_script('https://mesh.example.net','8.8.4.4','a'*32,paths,installed=False)
    result=subprocess.run(['/bin/sh','-s'],input=script,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
    if allow:
        assert result.returncode==0 and result.stdout.strip()=='FIXED_RUNTIME_PREFLIGHT_OK'
    else:
        assert result.returncode!=0
    assert not Path(paths.fixed).exists() and not Path(paths.dropin).parent.exists()
    print('ARTIFACT_PREFLIGHT_ACCEPT_PASS' if allow else 'ARTIFACT_PREFLIGHT_REJECT_PASS',label)

for label in ('absent','bad-hash','symlink','hardlink','broad-mode','parent-mode','wrong-owner'):
    test_case(label,label)

actual=root/'artifacts'
actual.mkdir(mode=0o700)
dest=actual/'netbird'
atomic_stage(dest)
first=dest.stat()
try:
    atomic_stage(dest)
except FileExistsError:
    pass
else:raise AssertionError('artifact overwrite was not refused')
exact_metadata(dest)
assert dest.stat().st_ino==first.st_ino and dest.stat().st_dev==first.st_dev
print('ARTIFACT_ATOMIC_NO_OVERWRITE_PASS')
positive=cases/'positive'
positive.mkdir(mode=0o700)
check('exact-placed-amd64',positive,dest,True)
print('ARTIFACT_EXACT_LOCAL_PLACEMENT_PASS')
