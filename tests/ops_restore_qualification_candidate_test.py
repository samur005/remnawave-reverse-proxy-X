"""Isolated shape/signature tests only. No production trust key or marker."""
import base64
import copy
import datetime as dt
import hashlib
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"src/modules"))
import ops_restore_qualification_candidate as q

NOW = int(dt.datetime(2026,12,29,5,0,tzinfo=dt.timezone.utc).timestamp())
START="2026-12-29T04:59:00Z"
END="2026-12-29T05:05:00Z"
def h(label):
    return hashlib.sha256(label.encode()).hexdigest()

def binding():
    return {key:h(key+"-disposable-synthetic") for key in q.HOST_FIELDS}

def qualification():
    return dict(schema="restore-host-review-v1",purpose="qualify_actual_restore_host",audience="production",
        release=copy.deepcopy(q.RESTORE_RELEASE),hostBinding=binding(),
        checks={k:{"status":"pass","evidenceSha256":h("synthetic-log-"+k)} for k in q.REQUIRED_CHECKS},
        evidenceBundleSha256=h("synthetic-bundle"),externalReviewSha256=h("synthetic-external-review"),
        challenge=h("synthetic-challenge"),issuedAt=START,expiresAt=END)

def retained():
    return dict(operationId="a"*16,planId="b"*16,phase="completed",hostBinding=binding(),liveIndex=1,
        retainedIndex=15,cacheToken="c"*16,retainedMarker="original",retainedManifestSha256=h("fixture-only-keys"),
        originalOid=12345,stagedOid=12346,archiveSha256=h("fixture-only-archive"),
        archiveVerificationSha256=h("fixture-only-tested-readback"),noActiveRestore=True,writersFenced=True)

def disposal():
    return dict(schema="restore-retention-review-v1",purpose="dispose_only_verified_retained_cache",audience="production",
        release=copy.deepcopy(q.RESTORE_RELEASE),confirmation="explicit_scope_approved",observedRetainedData=retained(),
        independentReviewSha256=h("fixture-only-disposal-review"),nonce=h("fixture-only-single-use"),issuedAt=START,expiresAt=END)

class ProposalTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="rwx-synthetic-review-only-")
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.key=self.root/"fixture.pem";self.other=self.root/"other-fixture.pem"
        for p in (self.key,self.other):
            subprocess.run(["/usr/bin/openssl","genpkey","-algorithm","ED25519","-out",str(p)],
                check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            p.chmod(0o600)
        self.pub=self.public(self.key)
        self.der=subprocess.check_output(["/usr/bin/openssl","pkey","-pubin","-outform","DER"],input=self.pub)
        self.pin=q.digest(self.der)
    def public(self,key):
        return subprocess.check_output(["/usr/bin/openssl","pkey","-in",str(key),"-pubout"])
    def sign(self,doc,key=None):
        # Artificial signer in isolated unit tests only. Production never
        # accepts a caller-provided key or documentary fixture signature.
        path=self.root/"payload";path.write_bytes(q.canonical(doc));path.chmod(0o600)
        sig=subprocess.check_output(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(key or self.key),
            "-rawin","-in",str(path)])
        return base64.b64encode(sig).decode()
    def verified_claim(self,doc,sig,observed=None,now=NOW):
        self.assertEqual(q._verify_signature(doc,sig,self.pub,self.pin),q.digest(q.canonical(doc)))
        return q._qualification_claim(doc,observed or binding(),now)
    def verified_disposal(self,doc,sig,observed=None,now=NOW):
        self.assertEqual(q._verify_signature(doc,sig,self.pub,self.pin),q.digest(q.canonical(doc)))
        return q._disposal_claim(doc,observed or retained(),now)
    def test_fixture_signature_verifies_canonical_document_only(self):
        doc=qualification(); sig=self.sign(doc)
        self.assertTrue(self.verified_claim(doc,sig))
        # This only verifies made-up schema/cryptography, does not claim the
        # synthetic fixture represents any authentic host or production proof.
        self.assertFalse(q.ENROLLMENT_RELEASE_ENABLED)
        self.assertIsNone(q.REVIEWER_PUBLIC_KEY_DER_SHA256)
        with self.assertRaisesRegex(q.ReviewRefused,"not_released"):
            q.production_verify_enrollment(doc,sig)
        self.assertFalse((self.root/"qualified.json").exists())
    def test_signed_claim_tamper_rejects(self):
        doc=qualification();sig=self.sign(doc)
        for key in ("externalReviewSha256","challenge","evidenceBundleSha256"):
            tampered=copy.deepcopy(doc);tampered[key]=h("tampered")
            with self.assertRaisesRegex(q.ReviewRefused,"signature_invalid"):
                q._verify_signature(tampered,sig,self.pub,self.pin)
    def test_copy_different_host_binding_rejects(self):
        doc=qualification();sig=self.sign(doc)
        for key in q.HOST_FIELDS:
            moved=binding();moved[key]=h("different-"+key)
            with self.assertRaisesRegex(q.ReviewRefused,"host_binding_mismatch"):
                self.verified_claim(doc,sig,moved)
    def test_wrong_fixture_key_and_bad_signature_reject(self):
        doc=qualification();sig=self.sign(doc,self.other)
        with self.assertRaisesRegex(q.ReviewRefused,"signature_invalid"):
            q._verify_signature(doc,sig,self.pub,self.pin)
        with self.assertRaisesRegex(q.ReviewRefused,"key_not_pinned"):
            q._verify_signature(doc,sig,self.public(self.other),self.pin)
        with self.assertRaisesRegex(q.ReviewRefused,"signature_invalid"):
            q._verify_signature(doc,"garbage",self.pub,self.pin)
    def test_missing_failed_or_extra_qualification_evidence_reject(self):
        for mode in ("missing","failed","extra"):
            doc=qualification()
            if mode=="missing": del doc["checks"]["kernelFence"]
            elif mode=="failed":doc["checks"]["kernelFence"]["status"]="fail"
            else:doc["checks"]["invented"]={"status":"pass","evidenceSha256":h("invented")}
            with self.assertRaises(q.ReviewRefused):
                self.verified_claim(doc,self.sign(doc))
    def test_wrong_release_scope_clock_reject_even_signed(self):
        for key,value in (("audience","lab"),("purpose","restore"),("expiresAt","2026-12-29T04:59:01Z")):
            doc=qualification();doc[key]=value
            with self.assertRaises(q.ReviewRefused):self.verified_claim(doc,self.sign(doc))
        doc=qualification();doc["release"]["backend"]="0"*40
        with self.assertRaisesRegex(q.ReviewRefused,"release_mismatch"):
            self.verified_claim(doc,self.sign(doc))
    def test_retention_explicit_scoped_review_still_cannot_delete(self):
        doc=disposal();sig=self.sign(doc);self.assertTrue(self.verified_disposal(doc,sig))
        with self.assertRaisesRegex(q.ReviewRefused,"not_released"):
            q.production_verify_retained_disposal(doc,sig)
        self.assertFalse((self.root/"qualified.json").exists())
    def test_disposal_copy_changes_any_exact_observation_rejects(self):
        doc=disposal();sig=self.sign(doc)
        changes={"operationId":"d"*16,"planId":"d"*16,"cacheToken":"d"*16,"originalOid":12344,
            "stagedOid":12347,"retainedManifestSha256":h("changed"),"archiveSha256":h("changed"),
            "archiveVerificationSha256":h("changed"),"retainedIndex":1,"noActiveRestore":False,
            "writersFenced":False,"retainedMarker":"candidate","phase":"app_start_intent"}
        for k,v in changes.items():
            observed=retained();observed[k]=v
            with self.assertRaises(q.ReviewRefused):self.verified_disposal(doc,sig,observed)
        observed=retained();observed["hostBinding"]["externalHostIdentitySha256"]=h("different")
        with self.assertRaisesRegex(q.ReviewRefused,"observation_changed"):
            self.verified_disposal(doc,sig,observed)
    def test_disposal_requires_explicit_confirmation_and_short_expiry(self):
        doc=disposal();doc["confirmation"]="approve_anything"
        with self.assertRaisesRegex(q.ReviewRefused,"wrong_scope"):self.verified_disposal(doc,self.sign(doc))
        doc=disposal();doc["expiresAt"]="2026-12-29T05:15:01Z"
        with self.assertRaisesRegex(q.ReviewRefused,"expired_or_not_yet_valid"):self.verified_disposal(doc,self.sign(doc))
        doc=disposal()
        with self.assertRaisesRegex(q.ReviewRefused,"expired_or_not_yet_valid"):self.verified_disposal(doc,self.sign(doc),now=NOW+1000)
    def test_rollback_spare_marker_is_candidate(self):
        observed=retained();observed.update(phase="rolled_back",retainedMarker="candidate")
        doc=disposal();doc["observedRetainedData"]=observed
        self.assertTrue(self.verified_disposal(doc,self.sign(doc),observed))
    def test_production_gate_even_if_accidentally_enabled_has_no_workflow(self):
        old=q.ENROLLMENT_RELEASE_ENABLED;oldpin=q.REVIEWER_PUBLIC_KEY_DER_SHA256
        try:
            q.ENROLLMENT_RELEASE_ENABLED=True;q.REVIEWER_PUBLIC_KEY_DER_SHA256=self.pin
            with self.assertRaisesRegex(q.ReviewRefused,"workflow_unimplemented"):
                q.production_verify_enrollment(qualification(),self.sign(qualification()))
            with self.assertRaisesRegex(q.ReviewRefused,"workflow_unimplemented"):
                q.production_verify_retained_disposal(disposal(),self.sign(disposal()))
        finally:q.ENROLLMENT_RELEASE_ENABLED=old;q.REVIEWER_PUBLIC_KEY_DER_SHA256=oldpin

if __name__=="__main__":unittest.main()
