# Restore qualification and retained-data review — RC8 design only

This branch is a **source-only, fail-closed proposal**, not an enabled feature. It
does not change the live host marker format or restore gate, install an enrollment
endpoint, invoke the panel, access real customers, or delete any cache or database.
The production entry functions intentionally refuse even if somebody manually
sets the proposed release constant. The existing static host and backend gates
remain false. No production reviewer public key is known or pinned.

## Evidence and limitations

The tested RC7 implementation and RC8 sources are equivalent for restore: the
backend diff is just the direct-cascade gate and its regression tests. Pinned
maintenance RC7-to-RC8 diff changes direct-cascade implementation/tests and release
pins/docs, not the restore daemon/adapter/safety/fence/cache. RC7 ordinary real
HTTP restore, daemon SIGKILL rollback and commit recovery, actual QEMU hard-power
loss recovery on both sides of commit passed on isolated synthetic installations.
See GitHub Actions runs 52449945153, 52451024063, 52450581816 (postcommit job
162255434620), 52450447214 (precommit job 162255003384), and 52451108483.

None is an attestation for Baget. They used fixture-only source gate switches,
synthetic credentials/markers, exact disposable fixed-topology stacks, and
independent actual Docker/PG/Valkey/nft operations. RC8 source comparison is not
a new RC8 artifact restoration test. No destructive live operation is authorized
by this evidence.

## Why same-host cloning is not sufficient

The currently installed adapter hardcodes the exact five service names and
network at /opt/remnawave, host loopback publication ports 3000/3001/3010/6767,
specific local volumes, root nft fencing and restart policy. A project sidecar
would fail its inventory checks or interfere with live services. A separate VM
or VPS can exercise the implementation but gets different container/network
IDs and runtime topology. A full block clone could reproduce Docker IDs,
config hashes, machine-id, and daemon identity; therefore simply copying a
marker from a clone must never be accepted even if the old fingerprints match.

A trusted root on a host can fabricate file content/logs and modify the local
executable. Software hashes alone cannot distinguish an identical disk clone
or cryptographically prove a rehearsal took place. A defensible reviewer must
independently witness the test and bind an externally verified host challenge
to a genuine nontransferable host identity, for example a provider-signed
instance identity or independently witnessed non-exportable hardware-backed
key. No such capability has been confirmed for Baget. Until this is supported,
there is no defensible way to automatically issue an authentic production
attestation; keep the existing gates closed. **Never sign arbitrary
self-reported evidence merely because it matches the JSON schema.**

## Future root-only enrollment contract

1. Explicitly approved maintenance/failover plan and adequate verified disk
   capacity. Root-only collector enumerates exact real installed topology,
   config digest, volume identities, service image and all installed module
   hashes against an immutable reviewed release manifest. Hash and bind local
   machine identity, running kernel, Docker version/daemon identity and nft
   version/executable. Do not export raw configuration or credentials.
   Independently verify a challenge-bound external actual-host identity.
2. A **separate, reviewed root-only** rehearsal coordinator (not web/HTTP,
   no caller-controlled commands or arbitrary paths) needs a narrow explicit
   maintenance permit and exact fresh archive identity. It must perform actual
   approved same-snapshot cutover/crash/reboot tests without requiring or
   fabricating a pre-existing qualified marker. Preserve durable restore journal,
   locks, safety archive, seed guards and fail-closed recovery. Do not use
   the existing apply gate as a hidden bypass.
3. Collect actual evidence for each of eleven checks: exactTopology,
   kernelFence, negativeHostAndPeerTraffic, daemonRestartAndReboot,
   crashRollback, realAppAndIngress, maintenanceGuard, retainedSafetyArchive,
   persistentSeedGuard, restartPolicyReentry and postCommitFenceReentry.
   Aggregate evidence with a release/actual host fingerprint and signed
   challenge. A separate trusted reviewer examines the evidence/calibration,
   actual external identity, host-bound challenge and approves or refuses.
   **Signing key remains offline and never resides on panel or CI fixture.**
4. The future release pins the reviewer's independently controlled Ed25519
   public-key DER SHA-256. A signed canonical review explicitly binds
   production audience, exact RC8/future release, measured local and
   external host identity, exact installation/config fingerprints, all
   eleven PASS evidence hashes and aggregate review/evidence hashes,
   challenge, issue time and expiration. Verify signature using the pinned
   key (no caller/env key selection), externally verified challenge and
   actual current observation. Atomically consume challenge under root-only
   maintenance lock. An unverified/missing signing key, unrecognized host
   identity, drift, missing evidence, wrong audience, failed check,
   expiry, malformed signature, replay or unfinished restore refuses
   enrollment. Use a new versioned marker with signed review rather than
   accepting old unsigned restore-live-v2 markers; retain strict root-local
   state permissions, publish no raw secrets, and reverify on every use.
   Kernel/Docker/nft/release/container/network/config changes invalidate
   the attestation and require reviewed requalification. Preserve known
   unfinished restore root recovery independently of enrollment availability.
5. Neither web clients, scheduled jobs, nor source changes alone can issue
   a qualification marker. After a separate security review, only explicit
   authorized root enrollment on the witnessed actual host may persist
   a validated receipt/marker. Both static release gates remain false
   absent that reviewed implementation and trust material.

The source module here implements bounded canonical schemas and detached
signature verification only. It does not claim to verify evidence truth or
external host provenance, collect a trusted actual-host identity, issue a
marker, consume a nonce durably, or integrate with availability. A test key is
generated only in temporary isolated test directories; production public
entrypoints have no injected key/observation parameter and always refuse.
The internal pure validators are examples for a later reviewed implementation,
not an API that can authorize production.

## Retained-cache archive/disposal design (also not enabled)

Current rollback/commit intentionally retains old/candidate logical cache
database and transaction markers. A second restore safely refuses if any other
logical DB is nonempty. Do not FLUSHDB or purge the retained cache just to make
a new restore pass. Separate maintenance approval is required before deletion.

1. Under the exact current host restore lock and verified kernel writer fence,
   establish a terminal known journal and original/staged PostgreSQL OIDs,
   exact operation ID and plan ID, cache token and marker mapping. Confirm
   no active/recovery/possible-external-write operation and no other data
   consumers. Only the exact retained spare logical DB (15, or 14 if
   current index is 15) may be considered; current DB is never a cleanup
   target. Marker must indicate original after completed commit, candidate
   after rolled-back operation. A stale/incorrect mapping refuses.
2. Create a verified durable private cache snapshot (actual Valkey RDB), exact
   operation metadata and sorted non-secret content digest of the retained
   data, preserve a protected independent copy outside normal pruning.
   Verify archive digest, re-load on an isolated Valkey instance (same
   compatible version, no live socket/network) and compare **all** relevant
   logical database content/type/TTL mappings with the observed snapshot;
   do not mistake a valid RDB header for a successful readback. Preserve
   original active DB separately and keep working cache untouched.
3. Have a separate signer verify these artifacts and explicit scoped operator
   approval. Sign a short-lived (max ten minutes) one-time deletion permit,
   purpose only "dispose_only_verified_retained_cache", exact current
   release and host binding, terminal operation/plan ID, both database OIDs,
   cache token/current and spare indices, marker, retained manifest digest,
   archive SHA and independent archive verification digest, nonce and times.
   Re-observe under the same writer fence/lock, require unchanged matching
   data, compare every field and signature, consume nonce durably before
   any permitted mutation. Never accept approval for another host/operation
   or broad confirmation. Reconcile durable intent after crash; do not retry
   blindly or infer whether an ambiguous deletion ran.
4. **Future separate implementation only:** after independent proof and
   approval, bounded deletion of exactly the retained spare DB, verify the
   current DB and database mappings remain unchanged, verify spare empty,
   persist verified journal/receipt and archive retention. Refuse any
   other logical DB, mismatched marker or active recovery; no broad
   FLUSHALL, no unreviewed arbitrary command. Test actual archive/reload and
   crash-safe cleanup on disposable cache before enabling anything. This
   proposal has no deletion code or production permit consumption.

## Verification boundaries

Tests generate ephemeral Ed25519 keys and sign synthetic documents to test
canonical bytes, exact field matching, missing/failed checks, signature/key
mismatch, mismatched host/release, expiry and explicit disposal scope. A valid
synthetic signature proves cryptographic parsing only. Production entrypoints
still reject it, even under accidental gate/config changes. Byte-identical
clone resistance requires genuine outside identity verification, not this
schema alone. Actual host enrollment, root qualification orchestration,
durable nonce and irreversible disposal remain out of scope until reviewed
external trust and explicit actual-host maintenance authorization exist.
