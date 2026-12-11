<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Native change APIs and QuickSave's reuse boundary

## Answer

Yes: native APIs exist and should be used. They are not interchangeable, nor is
there a universal API on every filesystem that proves unchanged content while
arbitrary writers remain active. Change discovery, historical continuity,
stable read views, and application consistency are four separate capabilities.

| Platform | Native mechanism | Useful guarantee / required handling |
| --- | --- | --- |
| Windows / NTFS | USN change journal; `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_READ_USN_JOURNAL`; `ReadDirectoryChangesW` for live hints | Persist volume identity, journal ID and cursor; reject journal replacement/truncation/gaps. Reasons can coalesce across an open writer, so a quiet cursor alone does not prove a file stayed unchanged during capture. Journal access has volume/filesystem/permission requirements. |
| macOS | Per-device FSEvents with saved event ID and volume UUID; stream flush APIs | Resume historical notifications and synchronize delivery. Handle dropped events, `MustScanSubDirs`, root changes, wrap and volume identity changes. Apple explicitly describes the event history as advisory and recommends periodic full sweeps for backups. A flush is not a writer freeze. |
| Linux | inotify / fanotify; filesystem-specific snapshot or change facilities where supported | inotify gives an efficiently drainable live queue, not persistent replay across process exit. It explicitly misses mmap/msync/munmap modifications and remote network-filesystem changes. Handle overflow, new subtrees and invalidated watches. Do not assume fanotify or inode timestamps remove these gaps. |

Snapshot facilities such as Windows VSS, APFS snapshots, and Btrfs/ZFS snapshots
are a different axis. They need platform/filesystem-specific permissions,
lifecycle and scope handling. A filesystem snapshot supplies a stable view;
application-consistent state additionally requires the application's own
quiescence/writer protocol. Neither is automatically authorized by ordinary
folder tracking. QuickSave does not install a privileged service, enable a
journal, create snapshots or freeze applications as part of this change.

## What this revision implements

- Retained native watcher sessions across indexing, reconciliation and subsequent
  scans, with bounded draining, revision leases, invalidation and reinstall.
- Linux descriptor-bound inotify installed before enumeration, shared across the
  later lifecycle rather than discarded after initial publication.
- Existing native notify backends on Windows/macOS, not fabricated USN/FSEvents
  historical replay.
- Fresh full reads and independent native verification when watch installation
  is unavailable; no tracking trust or cached-hash reuse from that fallback.
- No source-content reuse based only on a matching timestamp, watcher epoch, or
  saved metadata index. Existing authenticated same-operation replay remains.

USN historical replay, explicit per-device FSEvents cursor/flush integration,
filesystem snapshot adapters and cooperative writer exclusion are **not
implemented** by this revision. They are candidates for a separate capability
layer, not things the retained-watcher implementation should pretend to provide.

## Capability layer for the next incremental optimization

Use separate explicit facts rather than a `watcher_available => safe_to_reuse`
boolean:

1. **Scope:** approved root IDs, volume/filesystem IDs, path-policy revision and
   authenticated parent capture/repository binding.
2. **Coverage:** native API, session or journal ID, cursor range, loss epoch,
   supported event classes, scope coverage and observed limitations.
3. **Read view:** live stable-file validation, owned immutable snapshot, or a
   cooperative writer-exclusion token. Never deserialize a UI-provided token as
   authority; only native owners can issue it.
4. **Reuse:** prior file hash/chunks and exact current proof. Conservatively read
   again when continuity, writer closure, native semantics or snapshot lineage
   cannot establish that proof. Check required state/save/config roots separately
   as the Docker reference does.

Persist a journal cursor only after its corresponding index update is durable.
On restart, identity changes, revoked permissions, a journal gap, unsupported
filesystem or ambiguous open-writer history, invalidate reuse and reconcile.
No automatic USN journal creation/deletion, FSEvents purge or privilege escalation.

The Docker reference remains the behavior oracle for its managed applications:
`docker_upload/tracking.rs::prepare` holds a launch lock and reconciles the
supervisor write audit before granting its reuse baseline. Native change APIs
can supply parts of that evidence; a generic event callback is not equivalent
to the complete protocol.

## References checked for this revision

- Microsoft: [Change Journals](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals).
- Microsoft: [Change Journal Records](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journal-records): repeated writes can coalesce until close; old records may be removed.
- Apple: [Using the File System Events API](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/UsingtheFSEventsFramework/UsingtheFSEventsFramework.html): persistence, volume identity, dropped events, monitoring before enumeration, advisory history and flush semantics.
- Linux man-pages: [inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html), especially limitations and mmap/network filesystems.

These references justify the native adaptations. They do not replace the live
No Land source as the capture/pack/restore algorithm reference.
