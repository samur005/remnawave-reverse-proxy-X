"""SOURCE-ONLY proposal: restore qualification review and retention authorization.

Not installed, registered by maintenance, or used by restore availability.
An externally verified, pinned production reviewer is required. No production
trust key exists in this candidate. No marker, DB/cache write, or deletion
function exists here. A lab review/signature never authorizes a real host.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

# Deliberate hard gates. A future reviewed release must pin an independently
# controlled reviewer public-key digest; environment variables, request
# parameters and fixture keys are not alternate production trust roots.
ENROLLMENT_RELEASE_ENABLED = False
REVIEWER_PUBLIC_KEY_DER_SHA256 = None
REVIEWER_PUBLIC_KEY_PATH = Path("/opt/remnawave-maintenance/restore-reviewer-ed25519.pem")
RESTORE_RELEASE = {
    "installer": "5e7ea1672530ad8679094d5d7750bc05dd782441",
    "maintenance": "651d03aff93541d789bfb4daca029f2bd94aaa05",
    "backend": "c65ae9af5bc76ab9382717ae1137ee117ee397e6",
    "archiveSha256": "ff4713826cc44cb5013616127d90f5fc0692c1cc436bfc47503aa622e502b809",
    "backendImageId": "d4732208eccc92e1ba008f1aa9865f6a5167cd76209b14deb9abb797eb443c67",
    "backendConfigDigest": "9ff459ecffee1f892b9f4b6f7cf4b43721aa37acca1204a27eb725eeea1ee43a",
}
REQUIRED_CHECKS = frozenset({
    "exactTopology", "kernelFence", "negativeHostAndPeerTraffic",
    "daemonRestartAndReboot", "crashRollback", "realAppAndIngress",
    "maintenanceGuard", "retainedSafetyArchive", "persistentSeedGuard",
    "restartPolicyReentry", "postCommitFenceReentry",
})
HOST_FIELDS = frozenset({
    "machineIdSha256", "kernelIdentitySha256", "dockerIdentitySha256",
    "nftIdentitySha256", "installedModulesSha256", "installationFingerprint",
    "configFingerprint", "externalHostIdentitySha256",
})
HEX = re.compile(r"[0-9a-f]{64}\Z")
HEX16 = re.compile(r"[0-9a-f]{16}\Z")
SAFE_REASON = re.compile(r"[a-z0-9_]{1,120}\Z")
MAX_DOCUMENT = 64 * 1024
MAX_KEY = 4096
MAX_REVIEW_SECONDS = 7 * 86400
MAX_DISPOSAL_SECONDS = 600

class ReviewRefused(ValueError):
    pass

def refuse(reason):
    if not isinstance(reason,str) or not SAFE_REASON.fullmatch(reason):
        reason = "review_refused"
    raise ReviewRefused(reason)

def digest(raw):
    if not isinstance(raw,bytes):
        refuse("invalid_digest_input")
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    try:
        raw = json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    except (TypeError,ValueError,UnicodeError):
        refuse("invalid_review_document")
    if not raw or len(raw)>MAX_DOCUMENT:
        refuse("invalid_review_document")
    return raw

def _fields(value,fields):
    if not isinstance(value,dict) or set(value)!=set(fields):
        refuse("invalid_review_fields")

def _sha(value):
    if not isinstance(value,str) or not HEX.fullmatch(value):
        refuse("invalid_review_digest")
    return value

def _id(value):
    if not isinstance(value,str) or not HEX16.fullmatch(value):
        refuse("invalid_review_operation_id")
    return value

def _time(value):
    if not isinstance(value,str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",value):
        refuse("invalid_review_time")
    try:
        return int(dt.datetime.strptime(value,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())
    except (ValueError,OverflowError,OSError):
        refuse("invalid_review_time")

def _within_window(issued,expires,now,max_seconds):
    if type(now) is not int:
        refuse("invalid_review_clock")
    begin,end=_time(issued),_time(expires)
    if not (begin<=now<end and 0<end-begin<=max_seconds):
        refuse("review_expired_or_not_yet_valid")

def _read_private_file(path,limit,uid=0):
    # Source-only helper. Do not follow symbolic links or accept a writable
    # public key, oversized file, hard link or arbitrary nonregular object.
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=uid or s.st_mode&0o022 or s.st_nlink!=1 or s.st_size>limit:
                refuse("unsafe_review_key_file")
            raw=f.read(limit+1)
    except (OSError,ValueError) as exc:
        if isinstance(exc,ReviewRefused):raise
        refuse("review_key_unavailable")
    if not raw or len(raw)>limit:refuse("review_key_unavailable")
    return raw

def _openssl(args,*,input_bytes=None):
    # Fixed command family, no request-controlled executable/path or URLs.
    try:
        result=subprocess.run(["/usr/bin/openssl",*args],input=input_bytes,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=10,check=True)
    except (OSError,subprocess.SubprocessError):
        refuse("review_signature_invalid")
    if not result.stdout or len(result.stdout)>MAX_DOCUMENT:
        refuse("review_signature_invalid")
    return result.stdout

def _verify_signature(document,signature_b64,public_key_pem,pinned_der_sha256):
    """Pure verifier used by isolated tests; NOT a production enrollment API."""
    _sha(pinned_der_sha256)
    if not isinstance(public_key_pem,bytes) or not 0<len(public_key_pem)<=MAX_KEY:
        refuse("review_key_unavailable")
    if not isinstance(signature_b64,str) or len(signature_b64)>128:
        refuse("review_signature_invalid")
    try:sig=base64.b64decode(signature_b64,validate=True)
    except (ValueError,TypeError):refuse("review_signature_invalid")
    if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=signature_b64:
        refuse("review_signature_invalid")
    # Exact canonical bytes, explicit Ed25519 key type (SPKI DER OID 1.3.101.112).
    der=_openssl(["pkey","-pubin","-outform","DER"],input_bytes=public_key_pem)
    if len(der)!=44 or der[:12]!=bytes.fromhex("302a300506032b6570032100"):
        refuse("review_key_not_ed25519")
    if digest(der)!=pinned_der_sha256:
        refuse("review_key_not_pinned")
    raw=canonical(document)
    with tempfile.TemporaryDirectory(prefix="rwx-review-verify-") as d:
        os.chmod(d,0o700)
        for name,content in (("review.pem",public_key_pem),("document",raw),("signature",sig)):
            fd=os.open(Path(d)/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as f:f.write(content)
        result=_openssl(["pkeyutl","-verify","-pubin","-inkey",str(Path(d)/"review.pem"),
            "-rawin","-in",str(Path(d)/"document"),"-sigfile",str(Path(d)/"signature")])
        if b"Signature Verified Successfully" not in result:
            refuse("review_signature_invalid")
    return digest(raw)

def _binding(value):
    _fields(value,HOST_FIELDS)
    for v in value.values():_sha(v)
    return value

def _release(value):
    # No self-described substitute image, unstable tag, or arbitrary release.
    if value!=RESTORE_RELEASE:
        refuse("review_release_mismatch")

def _qualification_claim(document,observed_binding,now):
    _fields(document,{"schema","purpose","audience","release","hostBinding","checks","evidenceBundleSha256",
        "externalReviewSha256","challenge","issuedAt","expiresAt"})
    if (document["schema"]!="restore-host-review-v1" or document["purpose"]!="qualify_actual_restore_host"
        or document["audience"]!="production"):
        refuse("review_wrong_scope")
    _release(document["release"])
    if _binding(document["hostBinding"])!=_binding(observed_binding):
        refuse("review_host_binding_mismatch")
    _within_window(document["issuedAt"],document["expiresAt"],now,MAX_REVIEW_SECONDS)
    _sha(document["challenge"]);_sha(document["evidenceBundleSha256"]);_sha(document["externalReviewSha256"])
    _fields(document["checks"],REQUIRED_CHECKS)
    for check in document["checks"].values():
        _fields(check,{"status","evidenceSha256"})
        if check["status"]!="pass":refuse("review_check_not_passed")
        _sha(check["evidenceSha256"])
    # These hashes are authenticated *claims*. They do not prove actual host
    # provenance themselves; signer must independently verify each evidence
    # artifact and uncloneable host identity via out-of-band challenge.
    return True

def _retention_observation(value):
    _fields(value,{"operationId","planId","phase","hostBinding","liveIndex","retainedIndex","cacheToken",
        "retainedMarker","retainedManifestSha256","originalOid","stagedOid","archiveSha256",
        "archiveVerificationSha256","noActiveRestore","writersFenced"})
    for k in ("operationId","planId","cacheToken"):_id(value[k])
    _binding(value["hostBinding"])
    if value["phase"] not in {"completed","rolled_back"}:
        refuse("retention_operation_not_terminal")
    if value["noActiveRestore"] is not True or value["writersFenced"] is not True:
        refuse("retention_writers_not_fenced")
    live,spare=value["liveIndex"],value["retainedIndex"]
    if type(live) is not int or not 0<=live<=15 or type(spare) is not int or spare!=(14 if live==15 else 15):
        refuse("retention_target_not_exact_spare")
    marker="original" if value["phase"]=="completed" else "candidate"
    if value["retainedMarker"]!=marker:
        refuse("retention_marker_not_bound")
    for k in ("originalOid","stagedOid"):
        if type(value[k]) is not int or value[k]<=0:refuse("retention_invalid_database_mapping")
    if value["originalOid"]==value["stagedOid"]:
        refuse("retention_invalid_database_mapping")
    for k in ("retainedManifestSha256","archiveSha256","archiveVerificationSha256"):_sha(value[k])
    return value

def _disposal_claim(document,observed,now):
    _fields(document,{"schema","purpose","audience","release","confirmation","observedRetainedData",
        "independentReviewSha256","nonce","issuedAt","expiresAt"})
    if (document["schema"]!="restore-retention-review-v1" or document["purpose"]!="dispose_only_verified_retained_cache"
        or document["audience"]!="production" or document["confirmation"]!="explicit_scope_approved"):
        refuse("review_wrong_scope")
    _release(document["release"])
    _within_window(document["issuedAt"],document["expiresAt"],now,MAX_DISPOSAL_SECONDS)
    _sha(document["nonce"]);_sha(document["independentReviewSha256"])
    if _retention_observation(document["observedRetainedData"])!=_retention_observation(observed):
        refuse("retention_observation_changed")
    return True

def production_verify_enrollment(document,signature_b64):
    """Inert release boundary. No caller-supplied observed binding or key."""
    if ENROLLMENT_RELEASE_ENABLED is not True or REVIEWER_PUBLIC_KEY_DER_SHA256 is None:
        refuse("production_qualification_not_released")
    # No host collector/marker issuing path shipped in this proposal. Even an
    # accidentally enabled constant or pinned key must remain fail closed.
    refuse("production_qualification_root_workflow_unimplemented")

def production_verify_retained_disposal(document,signature_b64):
    """Inert release boundary. No cleanup or marker mutation is implemented."""
    if ENROLLMENT_RELEASE_ENABLED is not True or REVIEWER_PUBLIC_KEY_DER_SHA256 is None:
        refuse("production_retention_disposal_not_released")
    refuse("production_retention_root_workflow_unimplemented")
