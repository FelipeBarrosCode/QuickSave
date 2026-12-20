// SPDX-License-Identifier: GPL-3.0-only
//! Retained watch-before-scan sessions derived from No Land 6054cdf4 tracking.rs.
//! This is not a launch lock, write audit, or proof of application consistency.
use crate::{model::ApprovedRoot, scan::IoCounters};
use anyhow::{ensure, Result};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
mod backend {
    use super::*;
    use crate::model::is_secret_component;
    use anyhow::bail;
    use rustix::fs::{fstat, inotify, FileType};
    use std::{
        collections::BTreeSet,
        mem::MaybeUninit,
        os::fd::{AsRawFd, BorrowedFd, OwnedFd},
    };

    pub(crate) struct ScanWatch {
        fd: OwnedFd,
        selected: Option<BTreeSet<String>>,
        lost: AtomicBool,
        revision: std::sync::atomic::AtomicU64,
        device: u64,
        directories: usize,
        identities: BTreeSet<(u64, u64)>,
        budget: WatchBudget,
    }

    impl ScanWatch {
        pub(crate) fn begin(
            root: &ApprovedRoot,
            directory: BorrowedFd<'_>,
            stop: &AtomicBool,
            counters: &IoCounters,
            budget: &mut WatchBudget,
        ) -> Result<Self> {
            ensure!(
                !stop.load(Ordering::Acquire),
                "tracking stopped during watch installation"
            );
            let mut watch = Self {
                fd: inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?,
                selected: root.allowed_files.clone(),
                lost: AtomicBool::new(false),
                revision: std::sync::atomic::AtomicU64::new(0),
                device: root.identity.device,
                directories: 0,
                identities: BTreeSet::new(),
                budget: budget.clone(),
            };
            // Tree directories are installed by SafeRoot's pre-enumeration
            // visitor, not by a separate recursive registration walk.
            if root.allowed_files.is_some() {
                watch.register_directory("", directory, stop, counters, budget)?;
                watch.verify()?;
            }
            Ok(watch)
        }

        pub(crate) fn register_directory(
            &mut self,
            relative: &str,
            directory: BorrowedFd<'_>,
            stop: &AtomicBool,
            counters: &IoCounters,
            budget: &mut WatchBudget,
        ) -> Result<()> {
            ensure!(
                !stop.load(Ordering::Acquire),
                "tracking stopped during watch installation"
            );
            ensure!(
                !relative.split('/').any(is_secret_component),
                "scan watch contains excluded material; select narrower roots"
            );
            let before = fstat(directory)?;
            ensure!(
                before.st_dev == self.device
                    && FileType::from_raw_mode(before.st_mode) == FileType::Directory,
                "scan watch is not a directory on the approved filesystem"
            );

            if self.identities.contains(&(before.st_dev, before.st_ino)) {
                return Ok(());
            }
            budget.reserve()?;
            // The kernel resolves our already-open directory, never a mutable
            // application pathname. Register BEFORE reading its child names.
            let path = format!("/proc/self/fd/{}", directory.as_raw_fd());
            let installed = inotify::add_watch(
                &self.fd,
                path.as_str(),
                inotify::WatchFlags::CREATE
                    | inotify::WatchFlags::DELETE
                    | inotify::WatchFlags::MOVED_FROM
                    | inotify::WatchFlags::MOVED_TO
                    | inotify::WatchFlags::ATTRIB
                    | inotify::WatchFlags::MODIFY
                    | inotify::WatchFlags::CLOSE_WRITE
                    | inotify::WatchFlags::DELETE_SELF
                    | inotify::WatchFlags::MOVE_SELF
                    | inotify::WatchFlags::ONLYDIR,
            );
            if let Err(error) = installed {
                budget.directories.fetch_sub(1, Ordering::AcqRel);
                return Err(error.into());
            }
            counters.watch_directories.fetch_add(1, Ordering::Relaxed);
            self.directories += 1;
            self.identities.insert((before.st_dev, before.st_ino));
            Ok(())
        }

        pub(crate) fn directory_count(&self) -> usize {
            self.directories
        }

        pub(crate) fn verify(&self) -> Result<()> {
            ensure!(
                self.checkpoint()? == 0,
                "source changed while native scan watches were active"
            );
            Ok(())
        }

        pub(crate) fn checkpoint(&self) -> Result<u64> {
            ensure!(
                self.directories > 0,
                "scan directory watches have not been installed"
            );
            ensure!(
                !self.lost.load(Ordering::Acquire),
                "native scan fence is already invalid"
            );
            let result = self.drain();
            if result.is_err() {
                self.lost.store(true, Ordering::Release);
            }
            result?;
            Ok(self.revision.load(Ordering::Acquire))
        }

        fn drain(&self) -> Result<()> {
            let mut buffer = [MaybeUninit::uninit(); 32768];
            let mut events = inotify::Reader::new(&self.fd, &mut buffer);
            // Bound even an unapproved-sibling event storm. No mutation payload
            // is retained, and overflow/ignored/unmount never become clean.
            for _ in 0..8192 {
                let event = match events.next() {
                    Err(rustix::io::Errno::WOULDBLOCK) => return Ok(()),
                    Err(error) => return Err(error.into()),
                    Ok(event) => event,
                };
                let flags = event.events();
                if flags.bits() & noland_state_core::native_scope::WATCH_LOST != 0 {
                    bail!("native scan watch continuity was lost; retry reconciliation");
                }
                if let Some(selected) = &self.selected {
                    if let Some(name) = event.file_name().and_then(|name| name.to_str().ok()) {
                        if !selected.contains(name) {
                            continue;
                        }
                    }
                }
                if noland_state_core::native_scope::subtree_changed(flags.bits()) {
                    bail!("native subtree coverage changed; rebuild watches");
                }
                crate::increment_epoch(&self.revision)
                    .map_err(|_| anyhow::anyhow!("native watch revision exhausted"))?;
            }
            bail!("native scan event drain bound exceeded; retry reconciliation")
        }
    }

    impl Drop for ScanWatch {
        fn drop(&mut self) {
            self.budget
                .directories
                .fetch_sub(self.directories, Ordering::AcqRel);
        }
    }

    /// Shared across all retained sessions and concurrent scans in one tracker.
    /// Reservations are released only when the kernel watch owner is dropped.
    #[derive(Clone, Default)]
    pub(crate) struct WatchBudget {
        directories: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl WatchBudget {
        #[cfg(test)]
        pub(crate) fn used(&self) -> usize {
            self.directories.load(Ordering::Acquire)
        }

        #[cfg(test)]
        pub(crate) fn set_used(&self, used: usize) {
            self.directories.store(used, Ordering::Release);
        }

        fn reserve(&self) -> Result<()> {
            let mut current = self.directories.load(Ordering::Acquire);
            loop {
                ensure!(current < 100_000, "scan watch directory bound exceeded");
                match self.directories.compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Ok(()),
                    Err(actual) => current = actual,
                }
            }
        }
    }

    #[cfg(test)]
    mod budget_tests {
        use super::*;
        #[test]
        fn parallel_roots_share_one_registration_ceiling() {
            let budget = WatchBudget::default();
            budget.directories.store(99_999, Ordering::Release);
            let other = budget.clone();
            let thread = std::thread::spawn(move || other.reserve().is_ok());
            let own = budget.reserve().is_ok();
            assert_ne!(own, thread.join().unwrap());
            assert_eq!(budget.directories.load(Ordering::Acquire), 100_000);
            assert!(budget.reserve().is_err());
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod backend {
    use super::*;
    use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::Arc;

    pub(crate) struct ScanWatch {
        _watcher: RecommendedWatcher,
        changed: Arc<std::sync::atomic::AtomicU64>,
        lost: Arc<AtomicBool>,
    }
    impl ScanWatch {
        pub(crate) fn begin(
            root: &ApprovedRoot,
            stop: &AtomicBool,
            counters: &IoCounters,
        ) -> Result<Self> {
            ensure!(
                !stop.load(Ordering::Acquire),
                "tracking stopped during watch installation"
            );
            let changed = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let callback = changed.clone();
            let lost = Arc::new(AtomicBool::new(false));
            let callback_loss = lost.clone();
            let route = root.clone();
            let mut watcher = RecommendedWatcher::new(
                move |event: notify::Result<Event>| {
                    use notify::event::{CreateKind, ModifyKind, RemoveKind};
                    #[cfg(all(test, windows))]
                    if let Ok(observed) = &event {
                        eprintln!("fixture watch event: {:?}", observed.kind);
                    }
                    if event.as_ref().map_or(true, |event| {
                        event.need_rescan()
                            || event.paths.is_empty()
                            || event.paths.len() > 1024
                            || matches!(
                                event.kind,
                                EventKind::Create(
                                    CreateKind::Folder | CreateKind::Any | CreateKind::Other
                                ) | EventKind::Remove(
                                    RemoveKind::Folder | RemoveKind::Any | RemoveKind::Other
                                ) | EventKind::Modify(ModifyKind::Name(_))
                            )
                    }) {
                        callback_loss.store(true, Ordering::Release);
                    }
                    let relevant = match event {
                        Err(_) => true,
                        Ok(event)
                            if event.need_rescan()
                                || event.paths.is_empty()
                                || event.paths.len() > 1024 =>
                        {
                            true
                        }
                        Ok(event)
                            if matches!(event.kind, EventKind::Access(kind)
                            if kind != notify::event::AccessKind::Close(notify::event::AccessMode::Write)) =>
                        {
                            false
                        }
                        Ok(event) => event.paths.iter().any(|path| {
                            path == &route.path
                                || (path.starts_with(&route.path)
                                    && route.allowed_files.as_ref().is_none_or(|leaves| {
                                        path.strip_prefix(&route.path)
                                            .ok()
                                            .and_then(|p| p.to_str())
                                            .is_some_and(|p| leaves.contains(p))
                                    }))
                        }),
                    };
                    if relevant && crate::increment_epoch(&callback).is_err() {
                        callback_loss.store(true, Ordering::Release);
                    }
                },
                notify::Config::default().with_follow_symlinks(false),
            )?;
            // FSEvents can deliver the fixture's own mkdir batch to a stream
            // opened immediately afterwards. Keep setup outside the test lease.
            #[cfg(all(test, target_os = "macos"))]
            std::thread::sleep(std::time::Duration::from_millis(100));
            watcher.watch(
                &root.path,
                if root.allowed_files.is_some() {
                    RecursiveMode::NonRecursive
                } else {
                    RecursiveMode::Recursive
                },
            )?;
            counters.watch_directories.fetch_add(1, Ordering::Relaxed);
            Ok(Self {
                _watcher: watcher,
                changed,
                lost,
            })
        }
        pub(crate) fn directory_count(&self) -> usize {
            1
        }

        pub(crate) fn checkpoint(&self) -> Result<u64> {
            // FSEvents/ReadDirectoryChangesW callbacks are asynchronous. This is
            // an additional rejection fence, NOT a synchronous kernel barrier.
            ensure!(
                !self.lost.load(Ordering::Acquire),
                "native asynchronous watch coverage lost"
            );
            Ok(self.changed.load(Ordering::Acquire))
        }
    }
}

pub(crate) use backend::ScanWatch;

/// A session shared by scanning, publication and the tracker worker. Installation
/// failure is untracked; mutations advance revisions and coverage loss is sticky.
/// Neither state grants authority to reuse payload hashes.
pub(crate) struct Session {
    root: ApprovedRoot,
    watch: std::sync::Mutex<Option<ScanWatch>>,
    revoked: AtomicBool,
    retained: AtomicBool,
    notified: std::sync::atomic::AtomicU64,
}

impl Session {
    #[cfg(test)]
    pub(crate) fn test_revision(&self) -> Result<Option<u64>> {
        self.checkpoint()
    }

    /// Synchronize fixtures with actual asynchronous OS delivery, never a
    /// filesystem poll or a production freshness guarantee.
    #[cfg(test)]
    pub(crate) fn wait_for_test_revision(&self, before: Option<u64>) -> Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match self.checkpoint() {
                Ok(after) if after == before => {}
                // Loss is also a delivered invalidation. The subsequent real
                // acquisition must replace the invalid session normally.
                _ => return Ok(()),
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "native fixture event was not delivered"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub(crate) fn new(root: &ApprovedRoot, watch: Option<ScanWatch>) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            root: root.clone(),
            watch: std::sync::Mutex::new(watch),
            revoked: AtomicBool::new(false),
            retained: AtomicBool::new(false),
            notified: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub(crate) fn verify(&self) -> Result<()> {
        self.checkpoint().map(|_| ())
    }

    fn checkpoint(&self) -> Result<Option<u64>> {
        ensure!(
            !self.revoked.load(Ordering::Acquire),
            "retained watch scope was replaced"
        );
        let watch = self
            .watch
            .lock()
            .map_err(|_| anyhow::anyhow!("watch lock poisoned"))?;
        watch.as_ref().map(ScanWatch::checkpoint).transpose()
    }

    pub(crate) fn covered(&self) -> bool {
        !self.revoked.load(Ordering::Acquire)
            && self.watch.lock().is_ok_and(|watch| watch.is_some())
    }

    fn directory_count(&self) -> usize {
        self.watch.lock().map_or(0, |watch| {
            watch.as_ref().map_or(0, ScanWatch::directory_count)
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn register_directory(
        &self,
        relative: &str,
        directory: std::os::fd::BorrowedFd<'_>,
        stop: &AtomicBool,
        counters: &IoCounters,
        budget: &mut WatchBudget,
    ) -> Result<()> {
        ensure!(
            !stop.load(Ordering::Acquire),
            "tracking stopped during watch installation"
        );
        let mut watch = self
            .watch
            .lock()
            .map_err(|_| anyhow::anyhow!("watch lock poisoned"))?;
        if let Some(active) = watch.as_mut() {
            // Resource/backend failure disables observation, not the safe native
            // inventory. Its own confinement/identity checks still run normally.
            if active
                .register_directory(relative, directory, stop, counters, budget)
                .is_err()
            {
                if self.retained.load(Ordering::Acquire) {
                    self.revoked.store(true, Ordering::Release);
                }
                *watch = None;
            }
        }
        Ok(())
    }
}

/// Owned by one tracker (via its scan context), never global or serialized.
/// The worker prunes revoked scopes; active publication leases remain invalidated.
#[derive(Default)]
pub(crate) struct Sessions {
    // Serialize claiming a session revision with delivering its app epoch.
    pub(crate) dispatch: std::sync::Mutex<()>,
    entries: std::sync::Mutex<Vec<std::sync::Arc<Session>>>,
    pub(crate) changed: AtomicBool,
    pub(crate) loss: AtomicBool,
    #[cfg(target_os = "linux")]
    pub(crate) budget: WatchBudget,
}

// Match ApprovedRoot::authority without serializing leaf sets on every poll.
// Discovery can refresh signed provenance during re-enrollment without changing
// what the kernel watches. Revoking that lease would fence out the new scan.
fn same_watch_scope(a: &ApprovedRoot, b: &ApprovedRoot) -> bool {
    a.id == b.id
        && a.path == b.path
        && a.identity == b.identity
        && a.role == b.role
        && a.allowed_files == b.allowed_files
}

impl Sessions {
    pub(crate) fn acquire(&self, root: &ApprovedRoot) -> Option<std::sync::Arc<Session>> {
        let mut entries = self.entries.lock().ok()?;
        let index = entries
            .iter()
            .position(|entry| entry.root.path == root.path && entry.root.id == root.id)?;
        let entry = &entries[index];
        if same_watch_scope(&entry.root, root) && entry.covered() && entry.verify().is_ok() {
            return Some(entry.clone());
        }
        entries.remove(index).revoked.store(true, Ordering::Release);
        self.loss.store(true, Ordering::Release);
        self.changed.store(true, Ordering::Release);
        None
    }

    pub(crate) fn retain(&self, session: &std::sync::Arc<Session>) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries
            .iter()
            .any(|entry| std::sync::Arc::ptr_eq(entry, session))
        {
            return;
        }
        if !session.covered() || session.verify().is_err() {
            return;
        }
        // Concurrent scans of the same scope must not silently replace a lease
        // whose caller is still publishing. Keep the first healthy registration.
        if entries
            .iter()
            .any(|entry| same_watch_scope(&entry.root, &session.root))
        {
            return;
        }
        if entries.len() >= crate::model::MAX_ROOTS
            || entries
                .iter()
                .map(|entry| entry.directory_count())
                .sum::<usize>()
                + session.directory_count()
                > 100_000
        {
            return;
        }
        session.retained.store(true, Ordering::Release);
        entries.push(session.clone());
        self.changed.store(true, Ordering::Release);
    }

    pub(crate) fn contains(&self, root: &ApprovedRoot) -> bool {
        self.entries.lock().is_ok_and(|entries| {
            entries.iter().any(|entry| {
                same_watch_scope(&entry.root, root) && entry.covered() && entry.verify().is_ok()
            })
        })
    }

    pub(crate) fn poll<'a>(
        &self,
        roots: impl Iterator<Item = &'a ApprovedRoot> + Clone,
    ) -> (Vec<ApprovedRoot>, bool) {
        let Ok(mut entries) = self.entries.lock() else {
            return (Vec::new(), true);
        };
        let mut lost = false;
        let mut changed = Vec::new();
        entries.retain(|entry| {
            // Unpublished cold scopes have no worker route yet. Their caller
            // owns the lease and defers rebuild/pruning until publication ends.
            let Some(current) = roots
                .clone()
                .find(|root| same_watch_scope(root, &entry.root))
            else {
                return true;
            };
            let checkpoint = entry.checkpoint();
            if let Ok(Some(revision)) = checkpoint.as_ref() {
                if entry.notified.swap(*revision, Ordering::AcqRel) != *revision {
                    changed.push(current.clone());
                }
            }
            let keep = entry.covered() && checkpoint.is_ok();
            if !keep {
                entry.revoked.store(true, Ordering::Release);
                lost = true;
            }
            keep
        });
        (changed, lost)
    }

    pub(crate) fn prune(&self, roots: &[ApprovedRoot]) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.retain(|entry| {
                let keep = roots.iter().any(|root| same_watch_scope(root, &entry.root));
                if !keep {
                    entry.revoked.store(true, Ordering::Release);
                }
                keep
            });
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            for entry in entries.drain(..) {
                entry.revoked.store(true, Ordering::Release);
            }
        }
    }
}

pub(crate) struct Lease {
    pub(crate) session: std::sync::Arc<Session>,
    revision: Option<u64>,
}

impl Lease {
    pub(crate) fn begin(session: std::sync::Arc<Session>) -> Result<Self> {
        // A new tree is not covered until the pre-enumeration visitor runs.
        let revision = session
            .watch
            .lock()
            .map_err(|_| anyhow::anyhow!("watch lock poisoned"))?
            .as_ref()
            .map(|watch| {
                if watch.directory_count() == 0 {
                    Ok(0)
                } else {
                    watch.checkpoint()
                }
            })
            .transpose()?;
        Ok(Self { session, revision })
    }

    fn verify(&self) -> Result<()> {
        let current = self.session.checkpoint()?;
        // Initial registration failure falls back to a full read. A retained
        // session becoming unavailable instead revokes all outstanding leases.
        if current.is_some() {
            ensure!(
                current == self.revision,
                "source changed during retained watch lease"
            );
        }
        Ok(())
    }
}

impl std::ops::Deref for Lease {
    type Target = Session;
    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

/// Owned observation lease, never serialized into a snapshot or cache tag.
/// Keep it through publication; absence of events is not payload reuse proof.
#[derive(Default)]
pub(crate) struct ScanFence {
    watches: Vec<Lease>,
    directories: usize,
}

impl ScanFence {
    pub(crate) fn from_watches(watches: Vec<Lease>) -> Result<Self> {
        let fence = Self {
            directories: watches.iter().map(|watch| watch.directory_count()).sum(),
            watches,
        };
        ensure!(
            fence.directories <= 100_000,
            "scan watch directory bound exceeded"
        );
        fence.verify()?;
        Ok(fence)
    }

    pub(crate) fn retain(&self, sessions: &Sessions) {
        for watch in &self.watches {
            sessions.retain(&watch.session);
        }
    }

    pub(crate) fn covered(&self) -> bool {
        self.watches.iter().all(|watch| watch.covered())
    }

    pub(crate) fn append(&mut self, other: Self) -> Result<()> {
        ensure!(
            self.watches.len() + other.watches.len() <= crate::model::MAX_ROOTS
                && self.directories + other.directories <= 100_000,
            "retained scan watch bound exceeded"
        );
        self.directories += other.directories;
        self.watches.extend(other.watches);
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<()> {
        for watch in &self.watches {
            watch.verify()?;
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
pub(crate) use backend::WatchBudget;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::model::RootIdentity;
    use rustix::fs::{open, Mode, OFlags};
    use std::{collections::BTreeSet, os::fd::AsFd};

    fn root(path: std::path::PathBuf, selected: Option<BTreeSet<String>>) -> ApprovedRoot {
        let identity = quicksave_platform::SafeRoot::open(&path)
            .unwrap()
            .identity()
            .unwrap();
        ApprovedRoot {
            id: "fixture".into(),
            path,
            role: "installation".into(),
            identity: RootIdentity {
                device: identity.device,
                file_id: identity.file_id,
            },
            allowed_files: selected,
            source: None,
        }
    }

    fn observed_watch(
        root: &ApprovedRoot,
        directory: std::os::fd::BorrowedFd<'_>,
        stop: &AtomicBool,
        counters: &IoCounters,
        budget: &mut WatchBudget,
    ) -> Result<ScanWatch> {
        let mut watch = ScanWatch::begin(root, directory, stop, counters, budget)?;
        if root.allowed_files.is_none() {
            quicksave_platform::SafeRoot::open(&root.path)?
                .metadata_entries_with_directory_visitor(|relative, directory| {
                    watch.register_directory(relative, directory.as_fd(), stop, counters, budget)
                })?;
        }
        watch.verify()?;
        Ok(watch)
    }

    fn capture_fixture(
        root: &ApprovedRoot,
        counters: &IoCounters,
    ) -> Result<(crate::model::Snapshot, ScanFence)> {
        crate::scan::capture_index_observed_with_pin(
            std::slice::from_ref(root),
            None,
            true,
            crate::scan::CaptureMode::Metadata(crate::scan::MetadataCensus::Tracking),
            &crate::TrackingPolicy::new(root.path.parent().unwrap().join("private-state")),
            &AtomicBool::new(false),
            counters,
            None,
            None,
        )
    }

    #[test]
    fn retained_sessions_survive_publication_and_reuse_registration_after_file_changes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("file"), b"before").unwrap();
        let root = root(path.clone(), None);
        let counters = IoCounters::default();
        let (_, fence) = capture_fixture(&root, &counters).unwrap();
        let original = counters.sessions.acquire(&root).unwrap();
        assert!(fence.covered());
        drop(fence); // The publication caller no longer owns a lease.
        let (_, later) = capture_fixture(&root, &counters).unwrap();
        assert_eq!(counters.watch_directories.load(Ordering::Acquire), 1);
        std::fs::write(path.join("file"), b"after!").unwrap();
        assert!(later.verify().is_err());
        let (changed, lost) = counters.sessions.poll(std::iter::once(&root));
        assert_eq!(changed, vec![root.clone()]);
        assert!(!lost);
        let (_, fresh) = capture_fixture(&root, &counters).unwrap();
        assert!(fresh.verify().is_ok());
        assert!(std::sync::Arc::ptr_eq(
            &original,
            &counters.sessions.acquire(&root).unwrap()
        ));
        assert_eq!(counters.watch_directories.load(Ordering::Acquire), 1);
        let content = crate::scan::capture_index_mode(
            std::slice::from_ref(&root),
            None,
            true,
            crate::scan::CaptureMode::Content,
            &crate::TrackingPolicy::new(temp.path().join("private-state")),
            &AtomicBool::new(false),
            &counters,
        )
        .unwrap();
        assert!(content.content_captured);
        assert_eq!(counters.bytes_read.load(Ordering::Acquire), 6);
        assert_eq!(counters.watch_directories.load(Ordering::Acquire), 1);
    }

    #[test]
    fn refreshed_discovery_evidence_keeps_watch_and_routes_changes_to_current_root() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("file"), b"before").unwrap();
        let mut approved = root(path.clone(), None);
        let counters = IoCounters::default();
        let (_, old) = capture_fixture(&approved, &counters).unwrap();
        approved.source = Some(serde_json::json!({"policyHash":"expanded"}));
        let (_, new) = capture_fixture(&approved, &counters).unwrap();
        counters.sessions.prune(std::slice::from_ref(&approved));
        assert!(counters.sessions.contains(&approved));
        assert!(!counters.sessions.loss.load(Ordering::Acquire));
        assert_eq!(counters.watch_directories.load(Ordering::Acquire), 1);
        old.verify().unwrap();
        new.verify().unwrap();
        std::fs::write(path.join("file"), b"after!").unwrap();
        assert!(old.verify().is_err() && new.verify().is_err());
        let (changed, lost) = counters.sessions.poll(std::iter::once(&approved));
        assert!(!lost);
        assert_eq!(changed, vec![approved]);
    }

    #[test]
    fn retained_scope_replacement_and_restart_revoke_outstanding_leases() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("file"), b"fixture").unwrap();
        let mut root = root(path, None);
        let counters = IoCounters::default();
        let (_, old) = capture_fixture(&root, &counters).unwrap();
        root.allowed_files = Some(["file".into()].into());
        let (_, narrowed) = capture_fixture(&root, &counters).unwrap();
        assert!(old.verify().is_err());
        assert!(counters.sessions.loss.load(Ordering::Acquire));
        assert!(narrowed.verify().is_ok());
        counters.sessions.clear();
        assert!(narrowed.verify().is_err());
        assert!(counters.sessions.acquire(&root).is_none());
        let (_, restarted) = capture_fixture(&root, &counters).unwrap();
        assert!(restarted.verify().is_ok());
        assert_eq!(counters.watch_directories.load(Ordering::Acquire), 3);
        counters.sessions.prune(&[]);
        assert!(restarted.verify().is_err());
    }

    #[test]
    fn retained_subtree_loss_rebuilds_before_new_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::create_dir(&path).unwrap();
        let root = root(path.clone(), None);
        let counters = IoCounters::default();
        let (_, old) = capture_fixture(&root, &counters).unwrap();
        std::fs::create_dir(path.join("new")).unwrap();
        std::fs::write(path.join("new/file"), b"fixture").unwrap();
        assert!(old.verify().is_err());
        assert!(counters.sessions.poll(std::iter::once(&root)).1);
        let (_, fresh) = capture_fixture(&root, &counters).unwrap();
        assert!(fresh.verify().is_ok());
        assert_eq!(counters.watch_directories.load(Ordering::Acquire), 3);
        std::fs::write(path.join("new/file"), b"changed").unwrap();
        assert!(fresh.verify().is_err());
    }

    #[test]
    fn unavailable_watches_full_read_without_coverage_then_retry() {
        for selected in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("source");
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("file"), b"fixture").unwrap();
            let root = root(path, selected.then(|| ["file".into()].into()));
            let counters = IoCounters::default();
            counters.sessions.budget.set_used(100_000);
            let (snapshot, fallback) = capture_fixture(&root, &counters).unwrap();
            assert!(!fallback.covered());
            assert!(fallback.verify().is_ok());
            assert!(snapshot.nodes.values().all(|node| node.hash.is_none()));
            assert_eq!(counters.bytes_read.load(Ordering::Acquire), 0);
            assert_eq!(counters.watch_fallbacks.load(Ordering::Acquire), 1);
            // Inventory is metadata-only. A content capture still needs a
            // full read when there is no watcher to support cached reuse.
            let policy = crate::TrackingPolicy::new(temp.path().join("private-state"));
            let (snapshot, _) = crate::scan::capture_index_observed_with_pin(
                std::slice::from_ref(&root),
                Some(&snapshot),
                false,
                crate::scan::CaptureMode::Content,
                &policy,
                &AtomicBool::new(false),
                &counters,
                None,
                None,
            )
            .unwrap();
            assert!(snapshot.nodes.values().all(|node| node.hash.is_some()));
            assert_eq!(counters.bytes_read.load(Ordering::Acquire), 7);
            assert_eq!(counters.watch_fallbacks.load(Ordering::Acquire), 2);
            assert!(counters.sessions.acquire(&root).is_none());
            policy
                .faults
                .deny(&root.path, "open_payload", Some("file"), 5);
            assert!(
                crate::scan::capture_index_observed_with_pin(
                    std::slice::from_ref(&root),
                    Some(&snapshot),
                    false,
                    crate::scan::CaptureMode::Content,
                    &policy,
                    &AtomicBool::new(false),
                    &counters,
                    None,
                    None,
                )
                .is_err(),
                "unavailable watch must reread, not reuse a supplied cached hash"
            );
            counters.sessions.budget.set_used(0);
            let (_, watched) = capture_fixture(&root, &counters).unwrap();
            assert!(watched.covered());
            assert!(watched.verify().is_ok());
            // Cold indexing remains metadata-only once coverage is available.
            assert_eq!(counters.bytes_read.load(Ordering::Acquire), 7);
        }
    }

    #[test]
    fn watch_reservations_are_released_only_after_the_last_lease() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::create_dir(&path).unwrap();
        let root = root(path, None);
        let counters = IoCounters::default();
        let (_, fence) = capture_fixture(&root, &counters).unwrap();
        counters.sessions.clear();
        assert!(fence.verify().is_err());
        assert_eq!(counters.sessions.budget.used(), 1);
        drop(fence);
        assert_eq!(counters.sessions.budget.used(), 0);
        // The final slot can be installed after release.
        counters.sessions.budget.set_used(99_999);
        let (_, last_slot) = capture_fixture(&root, &counters).unwrap();
        assert!(last_slot.covered());
    }

    #[test]
    fn visitor_registration_catches_writes_before_children_are_enumerated() {
        let temp = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::create_dir(path.join("nested")).unwrap();
        std::fs::write(path.join("nested/file"), b"before").unwrap();
        let root = root(path.clone(), None);
        let directory = open(&path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let stop = AtomicBool::new(false);
        let counters = IoCounters::default();
        let mut budget = WatchBudget::default();
        let mut watch =
            ScanWatch::begin(&root, directory.as_fd(), &stop, &counters, &mut budget).unwrap();
        assert!(
            watch.verify().is_err(),
            "an uninstalled tree fence cannot claim coverage"
        );
        quicksave_platform::SafeRoot::open(&path)
            .unwrap()
            .metadata_entries_with_directory_visitor(|relative, directory| {
                watch.register_directory(
                    relative,
                    directory.as_fd(),
                    &stop,
                    &counters,
                    &mut budget,
                )?;
                if relative == "nested" {
                    std::fs::write(path.join("nested/file"), b"after!")?;
                }
                Ok(())
            })
            .unwrap();
        assert!(watch.verify().is_err());
        assert_eq!(counters.watch_walks.load(Ordering::Relaxed), 0);
        assert_eq!(counters.watch_directories.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn nested_changes_and_new_subtrees_are_fenced_without_polling_or_payload_reads() {
        let temp = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::create_dir(path.join("nested")).unwrap();
        std::fs::write(path.join("nested/file"), b"before").unwrap();
        let root = root(path.clone(), None);
        let directory = open(&path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let counters = IoCounters::default();
        let stop = AtomicBool::new(false);
        let watch = observed_watch(
            &root,
            directory.as_fd(),
            &stop,
            &counters,
            &mut WatchBudget::default(),
        )
        .unwrap();
        assert_eq!(counters.watch_directories.load(Ordering::Relaxed), 2);
        assert_eq!(counters.bytes_read.load(Ordering::Relaxed), 0);
        watch.verify().unwrap();
        std::fs::write(path.join("nested/file"), b"after!").unwrap();
        assert!(watch.verify().is_err());
        assert!(watch.verify().is_err());
        drop(watch);
        let watch = observed_watch(
            &root,
            directory.as_fd(),
            &stop,
            &counters,
            &mut WatchBudget::default(),
        )
        .unwrap();
        std::fs::create_dir(path.join("new")).unwrap();
        std::fs::write(path.join("new/file"), b"new subtree").unwrap();
        assert!(watch.verify().is_err());
    }

    #[test]
    fn selected_leaf_watch_never_enumerates_siblings_but_root_loss_is_fatal() {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        let path = base.join("source");
        std::fs::create_dir(&path).unwrap();
        std::fs::create_dir(path.join(".ssh")).unwrap();
        std::fs::write(path.join("selected"), b"selected").unwrap();
        let root = root(path.clone(), Some(BTreeSet::from(["selected".into()])));
        let directory = open(&path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let counters = IoCounters::default();
        let watch = observed_watch(
            &root,
            directory.as_fd(),
            &AtomicBool::new(false),
            &counters,
            &mut WatchBudget::default(),
        )
        .unwrap();
        std::fs::write(path.join("unapproved"), b"sibling").unwrap();
        watch.verify().unwrap();
        assert_eq!(counters.watch_walks.load(Ordering::Relaxed), 0);
        assert_eq!(counters.watch_directories.load(Ordering::Relaxed), 1);
        std::fs::rename(&path, base.join("moved")).unwrap();
        assert!(watch.verify().is_err());
    }

    #[test]
    fn unapproved_sibling_storm_exhausts_the_drain_budget_without_becoming_clean() {
        let temp = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(temp.path()).unwrap();
        let root = root(path.clone(), Some(BTreeSet::from(["selected".into()])));
        let directory = open(&path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let watch = observed_watch(
            &root,
            directory.as_fd(),
            &AtomicBool::new(false),
            &IoCounters::default(),
            &mut WatchBudget::default(),
        )
        .unwrap();
        // Distinct names prevent kernel coalescing. Each generates create,
        // modify and close-write. Either a smaller kernel queue overflows or
        // the explicit 8,192-event drain limit rejects this bounded fixture.
        for index in 0..3000 {
            std::fs::write(path.join(format!("sibling-{index}")), b"x").unwrap();
        }
        assert!(watch.verify().is_err());
        assert!(watch.verify().is_err());
    }

    #[test]
    fn stopped_installation_cannot_seed_a_watch_and_restart_is_a_new_fence() {
        let temp = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(temp.path()).unwrap();
        let root = root(path.clone(), None);
        let directory = open(&path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let counters = IoCounters::default();
        assert!(observed_watch(
            &root,
            directory.as_fd(),
            &AtomicBool::new(true),
            &counters,
            &mut WatchBudget::default()
        )
        .is_err());
        let watch = observed_watch(
            &root,
            directory.as_fd(),
            &AtomicBool::new(false),
            &counters,
            &mut WatchBudget::default(),
        )
        .unwrap();
        std::fs::write(path.join("one"), b"one").unwrap();
        assert!(watch.verify().is_err());
        drop(watch);
        let restarted = observed_watch(
            &root,
            directory.as_fd(),
            &AtomicBool::new(false),
            &counters,
            &mut WatchBudget::default(),
        )
        .unwrap();
        restarted.verify().unwrap(); // A new scan is still required; no baseline is carried.
    }
}
