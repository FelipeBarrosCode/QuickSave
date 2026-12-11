<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Capture/retry storage redesign — native implementation and acceptance

## Implementation status — 2026-12-07

The shared journal and **production Unix/Windows capture integration are implemented**.
This is no longer a plan-only document. It is also **not full redesign acceptance or
one-to-one performance parity**: the remaining boundaries below are material.

- Shared `noland_storage::retry_storage` provides authenticated local/parent/uploaded
  references, append-only generations, pinned replay, a bounded encrypted cache,
  and one aggregate allocation/reservation ledger.
- New Unix captures explicitly freeze `quicksave-unix-capture-v4`. The native bridge
  and service install device-authenticated checkpoint/approval owners; completed
  receipts bypass source opens. Multiple held-source readers and codecs overlap
  bounded rolling and grouped uploads. Small user-state and secret files have a
  separate builder. Each confirmed group member crosses its own durable release
  barrier; a failed sibling retains its original sealed pack for retry. SQLite
  completion flags cannot authorize uploaded backing.
- New Windows captures select `retry_storage_v5`; earlier V4 and legacy layouts
  retain their dispatch. V5 has two readers, two codecs, bounded wave credits and
  rolling uploads, including bounded overlapping sealed-plan recovery. The provider
  remains on its authorized task; a bounded joined executor performs core replay
  verification on both native adapters.
- Parent chunks do not retain plaintext. New payloads remain local until immutable
  upload acknowledgement, native authenticated receipt and journal transition are
  durable. Only then may exact operation-owned files be released. No cloud objects
  or unrelated local artifacts are swept.
- New Unix policies freeze 4 GiB aggregate disk and 2,147,614,720 bytes of encrypted
  cache capacity, preserving No Land's 512 MiB requested target / 1 GiB pack maximum.
  Replay headroom is protected from working allocations; older approved limits and
  pack targets are not enlarged on retry. Windows has its own explicit frozen limits.
- Periodic, allowlisted diagnostics report policy, replay/capture bytes, disk usage,
  reservations, reported limits and actual resource-wait signals. UI warns that
  remote replay can incur provider requests/egress. Missing counters remain absent.
- Ordinary Unix and Windows uploads/autosaves and signed batches reattach original
  authenticated Tracker work without starting a replacement revision. Ordinary retry
  uses a private, device-MACed exact-ID locator. Unix covers an authenticated
  prepared envelope before the first checkpoint, interrupted streaming, final
  prepared state before receipt acceptance and an already-accepted receipt.
  Windows reopens its original device-signed frozen plan and accepted receipt when
  present. Complete receipts bypass source opens; newer Tracker generations stay dirty.
- If native COMMITTED precedes Tracker acknowledgement, completion-only recovery
  verifies the original published catalog, manifest and native drain proof using
  read-only transport. It acknowledges only the historical receipt; it cannot
  resubmit capture, upload packs or issue a new receipt. The desktop and native
  confirmation distinguish this as **Verify completed backup**, not a transfer retry.
- Both adapters persist native append and release intents. A replacement tip is
  accepted only for the exact authenticated next frame and validated chain. Unix
  can finish a short write by appending only the missing bytes of the saved
  authenticated frame, after checking the existing byte prefix. An absent release
  target requires an exact durable intent and renewed directory/volume durability.
  Unexplained missing, altered or unknown artifacts are not swept.

### Validation and remaining boundaries

Latest offline synthetic validation:

| Gate | Result |
| --- | --- |
| Unix retry/admission/overlap/crash boundaries | 39 passed |
| Unix prepared-envelope boundaries | 3 passed |
| Legacy capture pipeline | 49 passed |
| Shared retry core | 19 passed |
| Native device authority and policy compatibility | 11 passed |
| Signed-batch bridge | 12 passed |
| Native diagnostic sanitizer | 8 passed |
| Service capture/COMMITTED/decrypted payload and restart | 18 passed, including completion-only recovery |
| Service signed-policy serialization compatibility | 1 passed |
| Desktop suite | 290 passed; TypeScript and production build passed |
| Native confirmation mode/ticket binding | Passed |
| Windows GNU engine, service and control `--tests` checks | Passed; 21 engine retry fixtures plus service restart and native confirmation fixtures type-checked |

Source-oracle hashes and the immutable 227-file upstream snapshot were independently
verified unchanged. Only reviewed task-owned fork digests were updated. The full repository
guard remains blocked by an oversized file in the active fork; unrelated fingerprints
and generated artifacts were not regenerated or swept.

An earlier broader native bridge run passed 59 tests with 2 installed-rclone
fixtures ignored. Two broader service enrollment/credential tests failed outside
this capture work and were not changed (see authority report). Counts for filtered
suites overlap and must not be added as independent coverage.

**Windows tests have not executed**, and macOS/APFS runtime acceptance is outstanding.
See the reports below for commands, earlier results and known unrelated failures.

Remaining acceptance and intentional fail-closed boundaries:

1. Recovery begins only once sufficient authenticated evidence exists. Before a
   usable prepared-start ticket, a nonmatching/legacy torn append, an unbound seal output,
   an interrupted unlink quarantine or an ambiguous authority CAS can still require
   explicit recovery. There is no automatic salvage, permission repair or cleanup UI.
2. Linux fixtures cover defined persistence and cancellation boundaries, not every
   filesystem/power-loss interleaving. Real provider acceptance, native Windows and
   macOS execution, packaging and physical power-loss checks remain unverified.
3. The replay service is bounded to one decoder lane, and Unix starts replay only
   after its pre-replay drain. Real provider throughput has not been measured.
   Windows V4/V5 intentionally do not use a cross-operation whole-file shortcut
   without independent content proof; watcher silence and timestamps do not suffice.
4. Local authenticated anchors detect journal/checkpoint rollback, not rollback of
   an entire authority directory together. There is no hardware monotonic counter.
5. Conservative metadata/artifact/reference ceilings can stop very large captures.
   Cache reuse avoids repeated network downloads, but currently rereads/reverifies
   whole cached ciphertext for each requested chunk.

Implementation reports:
[core](RETRY-STORAGE-CORE.md), [Unix](RETRY-STORAGE-UNIX.md),
[Windows](RETRY-STORAGE-WINDOWS.md), [Windows service](RETRY-STORAGE-WINDOWS-SERVICE.md),
[Unix service authority](RETRY-STORAGE-AUTHORITY.md),
[Unix restart and crash boundaries](RETRY-STORAGE-BOUNDARIES.md),
[diagnostics/UI](PIPELINE-DIAGNOSTICS-UI.md).

The sections below retain the approved design and acceptance checklist; they are
requirements, not claims that every acceptance case has run.

## Goal and source oracle

Match the local retention behavior of live No Land
`6054cdf4d6223488f19a9a07ad10557b0b102b9f` without discarding QuickSave's
native authenticated retries:

- `docker_upload/filesystem.rs::capture_files` hashes the opened source and
  retains only chunks absent from the authenticated remote chunk set and current
  capture. Its ordinary capture is disposable, not a durable prefix journal.
- `docker_upload.rs::verify_reused_packs` verifies referenced pack availability
  and extent; parent selection is rechecked before publication.
- QuickSave's `backup/capture_pipeline/streaming.rs::PrefixReader` instead
  reconstructs exact FastCDC/BLAKE3 state from verified local prefix bytes before
  reading a live suffix. This is why simply skipping CAS retention breaks retry.
- Windows uses frozen `Header`/`CaptureLayout`, wave and file receipts in
  `crates/quicksave-noland/src/windows/pipeline.rs`. Its replay ownership differs
  from Unix segment receipts. The shared native queue/reader now removes capture
  duplication but does not unify these persistence protocols.

**Implemented direction:** a versioned, shared capture journal with authenticated
local-or-remote chunk backing. Old readers and the remote NLPK/manifest format
remain unchanged; pending operations are not migrated in place.

## Invariants

1. Frozen approved scope, original operation/revision, repository/key binding,
   parent selection and native root identity remain mandatory authority.
2. A chunk hash, remote listing or pack length alone is not proof of its bytes.
   Replay verifies original authenticated index, ciphertext AEAD, decompression
   bounds, exact plaintext length and BLAKE3 chunk hash.
3. Content captured in an interrupted attempt must never be silently replaced by
   newly changed source bytes under the old receipt. A mismatch requires a new
   explicitly frozen revision, not a hidden rebase of the pending operation.
4. Existing same-operation completed file receipts remain zero-source-read.
   Fresh cross-operation unchanged-file reuse is a separate native proof problem.
5. No automatic cloud deletion, retention/convergence, credential acquisition or
   recovery of unrelated jobs. Cancellation joins producer/hash/codec/transfer
   workers before releasing owned handles. Unknown artifacts are retained.
6. Successful transfer is not publication. Keep original receipt acceptance,
   source authority, COMMITTED/catalog and native completion barriers.
7. Never persist internal BLAKE3/FastCDC implementation state as an unversioned
   memory dump. Restart reconstructs state by streaming verified prefix bytes.

## Proposed versioned journal

Use a new explicit format discriminator (tentative `native-capture-v4`; final
number must be checked against all existing readers). Existing Unix journals and
Windows V1/V2/DirectV3 headers are read only by their original decoders. Never
upgrade in place, reinterpret unknown tags or change frozen range IDs on retry.

### Header

Authenticated fields:

- format version, operation UUID, capture revision and scope digest;
- software instance, approved root/layout identities and selection digest;
- repository/provider identity and key-binding identifier (no plaintext key);
- exact parent bundle/commit and authenticated manifest/index digests;
- capture algorithm IDs/parameters, file ordering/ranges and pack policy;
- frozen replay policy and explicit memory/local-disk/network limits;
- native consistency declaration and required proof type.

### Per-chunk reference

Common fields: file ID, ordinal, file offset, plaintext length, chunk hash.
Backing is a strict authenticated enum:

- **LocalSlice**: operation-owned lease/slice identity, offset/length, seal and
  exact native object proof. No arbitrary deserialized source pathname authority.
- **ParentPack**: repository binding, parent commit/index digest, pack UUID,
  complete `PackIndexEntry` and immutable ciphertext identity where available.
- **UploadedPack**: operation pack-plan ID, pack UUID, sealed ciphertext identity,
  authenticated durable upload receipt and complete pack index entry.

A reference to an upload merely queued/in progress is not eligible backing.
Record transitions append authenticated generations; never mutate an older
receipt in place or let a remote reference overwrite newer local proof.

### Per-file completion

Retain original frozen native stamp/identity, complete file hash and ordered
chunk digest, actual captured proof, source/root checks, consistency declaration
and the receipt's original native owner. Segment completion alone is not file
completion. File completion alone is not a committed application backup.

## Capture and local-retention flow

1. Authenticate parent manifest/index and bind it to the frozen operation.
2. Run the shared bounded held-file producer/reader. Check exact reused chunk
   lengths against the authenticated index before choosing a backing.
3. For a verified parent chunk, journal a `ParentPack` reference instead of
   copying plaintext into CAS. This is the source's retention optimization.
4. For a new chunk, reserve local bytes before writing `LocalSlice`; seal and
   sync it before its segment receipt can become durable.
5. Pack new chunks using the source zstd/encryption/size policy. Keep exact
   operation-owned ciphertext until its immutable upload receipt is durable.
6. Append and sync an `UploadedPack` backing transition. Only after the journal
   generation and its directory barrier succeed may the old local lease be
   eligible for explicit operation-owned release.
7. Before final publication, revalidate parent selection/deletion state and all
   referenced pack bounds. A changed parent cannot silently redirect references
   to a different repository or index. Fail/replan according to the frozen policy.

Crash ordering must make either the old local backing or the new authenticated
remote backing recoverable at every point. A remote receipt becoming durable
must precede release eligibility; file deletion must never precede that receipt.

## Retry policy and costs

Freeze one of these policies in each **new** operation; do not change it midway:

### Recommended: verified remote-prefix replay

Use retained local slices when available, otherwise fetch only required
parent/uploaded packs through the shared bounded selective decoder. Stream
verified chunks in original file order into the chunker/file hasher to rebuild
state, then read the original-source suffix only after current identity checks.
Completed-file receipts bypass this work.

- Avoid a whole-pack copy per restored/captured file: share a bounded encrypted
  pack cache and schedule selective records across waiting consumers.
- Bound total outstanding downloads, encrypted cache bytes, decoded chunks and
  retained handles. Backpressure—not an unbounded pending map—controls work.
- Track `replay_remote_bytes`, `replay_local_bytes`, `fresh_source_bytes`, retained
  disk peak and ciphertext cache hits separately. Never label them network-free.
- Remote replay may add provider requests/egress cost. Use existing authorized
  operation access only, expose the policy/cost implication, and require explicit
  authorization if the selected recovery crosses a new credential/cost boundary.
- Missing/truncated/tampered remote backing blocks exact retry. Never quietly
  continue with a newly changed file or mark it saved. Retain recoverable artifacts.

### Optional: recapture and compare

Reread the source prefix and compare every recorded chunk boundary/hash/length
before accepting it as a reconstruction of the original journal. Continue only
on an exact match and current native identity/authority validation. A mismatch
requires a new revision. This trades source I/O for avoiding remote replay; it
must not be a silent fallback that changes the operation's captured bytes.

### Compatibility: retain-local-prefix

Keep the existing strategy for old journals and optionally new operations whose
selected provider/policy does not permit remote replay. Clearly report its local
space requirement. The reduced-retention objective is not met in this mode.

## Disk, memory and ownership

Add one operation-owned budget covering **all simultaneously live backing**:
local plaintext slices, sealed/in-flight ciphertext, temporary encrypted download
cache, journal staging and reserved-but-not-yet-written bytes. Existing in-memory
transfer admission is not a retained-disk quota.

- Reserve before allocation and reconcile actual allocated size, including
  filesystem allocation effects; detect ENOSPC and sparse-file accounting safely.
- Include the shared producer stack/queues, reader workspaces, codec buffers,
  download/decode windows and journal writer in aggregate memory admission.
- Stop scheduling when budget is exhausted; do not consume unlimited disk while
  waiting for a slow provider. Progress reports the limiting resource.
- Release only exact operation-owned objects proven unreferenced by durable
  journal generations and in-flight readers. No global cache/history sweeping.
- Use native no-follow directory handles and identity-checked release; reject
  replacement files, hardlinks/reparse points and foreign artifacts.

## Implementation sequence and acceptance

| Phase | Code responsibility | Required gate |
| --- | --- | --- |
| 1. Shared schema and verifier | New journal module alongside shared native capture primitives; native hosts supply approval/root owners | Round-trip bounds, unknown versions/tags, truncation, tamper, cross-operation/repository/key replay rejection; no change to old readers |
| 2. Capture references | Unix and Windows capture callbacks emit the same ordered reference records | New captures with all-remote chunks retain no plaintext CAS payload; exact file/chunk output matches Docker source |
| 3. Replay reader | Shared ordered local/remote reader using existing selective pack verification | Mixed backing, shared pack fanout, corrupt/missing records, cancellation and exact restored hashes |
| 4. Durable transitions | Shared journal generation writer and operation-owned release accounting | Crash/failure injection before and after every seal, upload receipt, journal fsync and directory barrier |
| 5. Native host cutover | Version-dispatched Unix/Windows adapters, unchanged frozen approval and publication contracts | New-version source-to-commit-to-download fixtures on each OS; old pending jobs still resume via old readers |
| 6. Storage admission and UI | One disk budget plus bounded diagnostics and explicit retry policy | Slow provider, ENOSPC, shared chunks, bounded peak disk/memory/handles and clear blocked-state reporting |
| 7. Acceptance | Synthetic source/provider fixtures, then separately authorized native/provider validation | No stale saved status after mutation, exact history, measured fresh/retry I/O; Windows/macOS/Linux runtime evidence |

### Failure matrix required before enabling by default

- Crash after local seal but before receipt; after receipt but before pack seal;
  after remote upload but before local acknowledgement; after backing transition
  but before old lease release; during manifest/COMMITTED/catalog publication.
- Provider timeout with ambiguous immutable completion; partial downloads;
  auth expiry/revocation; missing/tombstoned parent; concurrent catalog-head change.
- Source mutation/replacement, same-stamp mmap mutation, permission revocation,
  selected-leaf scope change, hardlink/reparse insertion and app/root removal.
- Retry with wrong operation/revision/repository/key/native owner or modified
  ranges; unknown journal version; corrupt local slice; truncated remote pack.
- Cancellation while producer is blocked, hash worker is reading, pack is syncing,
  decoder is waiting and publication is at its final authority barrier.
- Many small files and one huge file; duplicate chunks across files/ranges;
  aggregate disk/handle ceilings; zero new payload retention for fully inherited
  content; no redundant whole-pack downloads for shared references.

## Decisions to freeze before implementation

1. Default new-operation policy: recommend verified remote-prefix replay where
   authorized, otherwise explicit retain-local-prefix; never silent downgrade.
2. Initial disk/cache ceilings and whether limits are user-configurable. Select
   using measured bounded fixtures, not source workload timing claims.
3. Exact ownership/key separation of the journal generation authentication and
   operation-native receipt. Repository authentication alone must not grant
   access to local native roots or authorize publication.
4. Version name and compatibility lifetime. Existing pending operations must not
   be migrated merely to obtain lower disk usage.

The approved redesign is now implemented in the new native capture paths described
at the top of this document. Exact operation-owned release is enabled only after
its durable backing transitions; automatic cloud deletion or unrelated artifact
cleanup is not enabled. The incomplete recovery and platform acceptance boundaries
remain explicit rather than being treated as successful recovery.
