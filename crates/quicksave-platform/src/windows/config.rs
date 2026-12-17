// SPDX-License-Identifier: GPL-3.0-only
//! Scoped OS locks and compare-before-commit private configuration replacement.

use super::*;
use std::{
    io::{Read, Write},
    sync::Arc,
};
use windows_sys::{
    Wdk::Storage::FileSystem::FILE_OPEN_IF,
    Win32::{
        Storage::FileSystem::{LockFileEx, UnlockFileEx, FILE_WRITE_DATA, LOCKFILE_EXCLUSIVE_LOCK},
        System::IO::OVERLAPPED,
    },
};

const MAX_PRIVATE_BYTES: usize = 8 * 1024 * 1024;

pub struct PrivateDirectory {
    root: Arc<Root>,
    writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateFileVersion {
    stamp: FileStamp,
}

pub struct PrivateLock {
    root: Arc<Root>,
    name: String,
    file: File,
    identity: Identity,
}

impl PrivateDirectory {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_impl(path, true)
    }

    /// Validate and pin an existing private directory without creating it or
    /// requiring authority to flush the volume. Not write admission.
    pub fn open_existing(path: &Path) -> Result<Self> {
        Self::open_impl(path, false)
    }

    fn open_impl(path: &Path, writable: bool) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "private configuration directory must be absolute"
        );
        let root = Root::open_impl(path, writable)?;
        privacy::verify(root.file(), true)?;
        if writable {
            durability::Barrier::new(root.file())?.flush()?;
        }
        root.check()?;
        Ok(Self {
            root: Arc::new(root),
            writable,
        })
    }

    fn check(&self) -> Result<()> {
        self.root.check()?;
        privacy::verify(self.root.file(), true)?;
        self.root.check()
    }

    pub fn flush(&self) -> Result<()> {
        self.check()?;
        durability::Barrier::new(self.root.file())?.flush()?;
        self.check()
    }

    pub fn lock(&self, name: &str) -> Result<PrivateLock> {
        ensure!(
            self.writable,
            "private configuration was opened for inspection only"
        );
        self.lock_impl(name, true)
    }

    /// Coordinate with the existing writer lock without creating or writing it.
    pub fn lock_existing(&self, name: &str) -> Result<PrivateLock> {
        self.lock_impl(name, false)
    }

    fn lock_impl(&self, name: &str, create: bool) -> Result<PrivateLock> {
        validate_windows_component(name)?;
        self.check()?;
        let descriptor = create.then(privacy::Descriptor::new).transpose()?;
        let file = open_options(
            self.root.file(),
            name,
            Some(false),
            FILE_READ_ATTRIBUTES
                | FILE_READ_DATA
                | READ_CONTROL
                | SYNCHRONIZE
                | if create { FILE_WRITE_DATA } else { 0 },
            if create { FILE_OPEN_IF } else { FILE_OPEN },
            descriptor
                .as_ref()
                .map_or(ptr::null(), privacy::Descriptor::pointer),
            false,
            false,
        )?;
        privacy::verify(&file, false)?;
        let identity = identity(&metadata(&file, false)?);
        let mut overlapped = OVERLAPPED::default();
        ensure!(
            unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    1,
                    0,
                    &mut overlapped,
                )
            } != 0,
            "lock private native configuration: {}",
            io::Error::last_os_error()
        );
        let lock = PrivateLock {
            root: Arc::clone(&self.root),
            name: name.to_owned(),
            file,
            identity,
        };
        lock.check()?;
        Ok(lock)
    }

    fn current(&self, name: &str, data: bool) -> Result<Option<File>> {
        validate_windows_component(name)?;
        self.check()?;
        let access = FILE_READ_ATTRIBUTES
            | READ_CONTROL
            | SYNCHRONIZE
            | if data { FILE_READ_DATA } else { 0 };
        match open_options(
            self.root.file(),
            name,
            Some(false),
            access,
            FILE_OPEN,
            ptr::null(),
            false,
            true,
        ) {
            Ok(file) => {
                privacy::verify(&file, false)?;
                Ok(Some(file))
            }
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(None)
            }
            Err(error) => Err(error).context("open private native configuration"),
        }
    }

    fn version(&self, name: &str) -> Result<Option<PrivateFileVersion>> {
        self.current(name, false)?
            .map(|file| {
                Ok(PrivateFileVersion {
                    stamp: metadata(&file, false)?,
                })
            })
            .transpose()
    }

    pub fn read(&self, name: &str, limit: usize) -> Result<Option<(Vec<u8>, PrivateFileVersion)>> {
        ensure!(
            limit <= MAX_PRIVATE_BYTES,
            "private configuration read bound exceeds 8 MiB"
        );
        let Some(mut file) = self.current(name, true)? else {
            return Ok(None);
        };
        let before = metadata(&file, false)?;
        ensure!(
            before.size <= limit as u64,
            "private configuration exceeds read limit"
        );
        let mut bytes = Vec::new();
        (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= limit,
            "private configuration exceeds read limit"
        );
        privacy::verify(&file, false)?;
        ensure!(
            metadata(&file, false)? == before,
            "private configuration changed during read"
        );
        let version = PrivateFileVersion { stamp: before };
        ensure!(
            self.version(name)?.as_ref() == Some(&version),
            "private configuration name changed during read"
        );
        self.check()?;
        Ok(Some((bytes, version)))
    }

    /// Caller holds its persistent PrivateLock over read/replace. The observed
    /// version is mandatory: None means a previously observed absent file.
    pub fn replace(
        &self,
        name: &str,
        bytes: &[u8],
        observed: Option<&PrivateFileVersion>,
    ) -> Result<()> {
        ensure!(
            self.writable,
            "private configuration was opened for inspection only"
        );
        validate_windows_component(name)?;
        ensure!(
            bytes.len() <= MAX_PRIVATE_BYTES,
            "private configuration exceeds 8 MiB"
        );
        self.check()?;
        ensure!(
            self.version(name)?.as_ref() == observed,
            "private configuration changed after locked read"
        );
        let barrier = durability::Barrier::new(self.root.file())?;
        barrier.flush()?;
        let mut stage = write::Stage::new(self.root.file())?;
        let outcome: Result<FileStamp> = (|| {
            stage.file.write_all(bytes)?;
            stage.check()?;
            let verified = stage.seal()?;
            barrier.flush()?;
            self.check()?;
            ensure!(
                stage.check()? == verified,
                "staged private configuration changed"
            );
            ensure!(
                self.version(name)?.as_ref() == observed,
                "private configuration changed before atomic commit"
            );
            let published = stage.publish(name, observed.is_some())?;
            Ok(published)
        })();
        let published = match outcome {
            Ok(published) => published,
            Err(error) => {
                let cleanup = stage.cleanup();
                drop(stage);
                let flush = barrier.flush();
                if let Err(cleanup) = cleanup {
                    return Err(error.context(format!(
                        "owned configuration staging cleanup failed: {cleanup:#}"
                    )));
                }
                if let Err(flush) = flush {
                    return Err(
                        error.context(format!("configuration cleanup flush failed: {flush:#}"))
                    );
                }
                return Err(error);
            }
        };
        // The writer closed under the private staging name. Keep the sealed
        // no-write/no-delete control handle through the actual volume barrier.
        barrier.flush()?;
        self.check()?;
        ensure!(
            metadata(&stage.file, false)? == published
                && self.version(name)?.as_ref() == Some(&PrivateFileVersion { stamp: published }),
            "published private configuration changed during durability check"
        );
        Ok(())
    }
}

impl std::os::windows::io::AsHandle for PrivateLock {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

impl PrivateLock {
    pub fn check(&self) -> Result<()> {
        self.root.check()?;
        privacy::verify(self.root.file(), true)?;
        privacy::verify(&self.file, false)?;
        ensure!(
            identity(&metadata(&self.file, false)?) == self.identity,
            "native configuration lock handle changed"
        );
        let current = write::observation(self.root.file(), &self.name, false)?;
        ensure!(
            identity(&metadata(&current, false)?) == self.identity,
            "native configuration lock inode was replaced"
        );
        self.root.check()
    }
}

impl Drop for PrivateLock {
    fn drop(&mut self) {
        let mut overlapped = OVERLAPPED::default();
        unsafe { UnlockFileEx(self.file.as_raw_handle(), 0, 1, 0, &mut overlapped) };
    }
}

/// Adapter for native databases whose journaling code owns the directory
/// handle. This flushes the actual volume and does not claim SQLite transaction
/// semantics or repair a caller's ACLs.
pub fn flush_native_directory(directory: &File) -> Result<()> {
    metadata(directory, true)?;
    durability::Barrier::new(directory)?.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_private_config_can_be_inspected_without_write_admission() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let parent = Root::open(temporary.path())?;
        // Fixture-only creation with protected native ACLs, so the test runs
        // even when the real publication barrier is denied to this token.
        let seeded = write::create_private(parent.file(), "fixture", true, false)?;
        write::create_private(&seeded, "state.lock", false, false)?;
        write::create_private(&seeded, "state.json", false, false)?.write_all(b"fixture")?;
        let path = temporary.path().join("fixture");
        let directory = PrivateDirectory::open_existing(&path)?;
        let lock = directory.lock_existing("state.lock")?;
        let (bytes, version) = directory.read("state.json", 64)?.unwrap();
        assert_eq!(bytes, b"fixture");
        assert!(directory
            .replace("state.json", b"changed", Some(&version))
            .is_err());
        assert!(directory.lock("new.lock").is_err());
        assert!(directory.lock_existing("new.lock").is_err());
        assert!(directory.read("new.lock", 64)?.is_none());
        lock.check()?;
        assert_eq!(directory.read("state.json", 64)?.unwrap().0, bytes);
        assert!(PrivateDirectory::open_existing(&path.join("missing")).is_err());
        assert!(!path.join("missing").try_exists()?);
        Ok(())
    }
}
