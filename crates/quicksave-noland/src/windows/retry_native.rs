// SPDX-License-Identifier: GPL-3.0-only
//! Windows ownership adapters for retry-storage. No path-based open/unlink fallback.
use super::*;
use noland_cas::native::PrivateRoot;
use quicksave_platform::{PrivateDirectory, PrivateFileVersion, PrivateLock};
use std::io::{Seek, SeekFrom};
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    FileStandardInfo, GetFileInformationByHandleEx, ReOpenFile, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_SHARE_READ, FILE_STANDARD_INFO,
};

pub(super) const METADATA_RESERVATION: u64 = 128 * 1024 * 1024;
const ANCHOR: &str = "retry-native-tip.enc";
const ANCHOR_LIMIT: usize = 8 * 1024 * 1024;

pub(super) fn allocation(file: &impl AsHandle) -> Result<u64> {
    let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe {
            GetFileInformationByHandleEx(
                file.as_handle().as_raw_handle(),
                FileStandardInfo,
                (&mut info as *mut FILE_STANDARD_INFO).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        } != 0,
        "cannot observe retry artifact allocation: {}",
        std::io::Error::last_os_error()
    );
    ensure!(
        info.AllocationSize >= 0 && info.NumberOfLinks == 1 && !info.DeletePending,
        "retry artifact is linked/deleting or has invalid allocation"
    );
    Ok(info.AllocationSize as u64)
}
pub(super) fn pin_ciphertext(
    directory: &ReceiptDirectory,
    name: &str,
    proof: [u64; 3],
    pack: &BuiltPack,
    check: impl Fn() -> Result<()>,
) -> Result<File> {
    let (file, _) = directory.read_file(name)?;
    // ReOpenFile derives authority from the already-confined handle. Deny write
    // AND replacement through immutable transfer and native receipt publication.
    let raw = unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    ensure!(
        !raw.is_null() && raw != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
        "cannot pin immutable retry ciphertext: {}",
        std::io::Error::last_os_error()
    );
    let mut pinned = unsafe { File::from_raw_handle(raw) };
    ensure!(
        identity(&pinned)? == proof && pinned.metadata()?.len() == pack.bytes,
        "retry ciphertext native proof changed"
    );
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 65536];
    loop {
        check()?;
        let count = pinned.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    ensure!(
        *hasher.finalize().as_bytes() == checksum(&pack.checksum)?,
        "sealed retry ciphertext checksum changed"
    );
    Ok(pinned)
}
pub(super) fn identity(file: &File) -> Result<[u64; 3]> {
    verify_private_file(file)?;
    let id = noland_snapshot::native_metadata::identity_from_file(file).map_err(source_error)?;
    Ok([id.volume, id.file_id[0], id.file_id[1]])
}
pub(super) fn bound(bytes: u64) -> Result<u64> {
    bytes
        .checked_add(65535)
        .map(|n| n / 65536 * 65536 + 65536)
        .context("retry allocation bound overflow")
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    Local,
    Pack,
    Cache,
}
impl Kind {
    fn disk(self) -> rs::DiskKind {
        match self {
            Self::Local => rs::DiskKind::LocalPayload,
            Self::Pack => rs::DiskKind::SealedPack,
            Self::Cache => rs::DiskKind::DownloadCache,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Object {
    pub name: String,
    pub kind: Kind,
    pub reserved: u64,
    pub identity: Option<[u64; 3]>,
    pub local: Option<rs::LocalSlice>,
    // Durable release intent follows journal transition, never precedes it.
    pub releasing: bool,
    pub released: bool,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingFrame {
    tip: rs::JournalTip,
    len: u64,
    tail: Option<(Uuid, u64, u64)>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    operation: Uuid,
    binding: rs::Digest,
    directory_identity: quicksave_platform::RootIdentity,
    tip: Option<rs::JournalTip>,
    journal_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_frame: Option<PendingFrame>,
    tails: BTreeMap<Uuid, (u64, u64)>,
    objects: BTreeMap<Uuid, Object>,
    remote_reserved: u64,
}

pub(super) struct Inventory {
    pub directory: Arc<ReceiptDirectory>,
    pub root: PrivateRoot,
    config: PrivateDirectory,
    _lock: PrivateLock,
    version: Option<PrivateFileVersion>,
    master: MasterKey,
    anchor: Anchor,
    pub budget: rs::DiskBudget,
    // Leases survive native failures. Drop is not deletion or uncharging.
    pub leases: BTreeMap<Uuid, rs::DiskLease>,
    metadata_allocated: u64,
    metadata_charge: Option<rs::DiskLease>,
    pending_on_disk: bool,
    absent_reservations: Vec<Uuid>,
    poisoned: bool,
    #[cfg(test)]
    pub fault: Option<Fault>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    FrameWrite,
    FramePublished,
    FrameBarrier,
    TipReplace,
    TipReplaced,
    ReceiptWrite,
    ReceiptPublished,
    ReleaseBarrier,
}

impl Inventory {
    fn fault(&mut self, at: Fault) -> Result<()> {
        #[cfg(test)]
        if self.fault == Some(at) {
            self.fault = None;
            use windows_sys::Win32::Foundation::{ERROR_DISK_FULL, ERROR_IO_DEVICE};
            let code = if matches!(at, Fault::FrameWrite | Fault::ReceiptWrite) {
                ERROR_DISK_FULL
            } else {
                ERROR_IO_DEVICE
            };
            return Err(std::io::Error::from_raw_os_error(code as i32))
                .context("injected retry syscall failure");
        }
        let _ = at;
        Ok(())
    }
    pub fn open(
        directory: Arc<ReceiptDirectory>,
        path: &Path,
        master: &MasterKey,
        header: &rs::Header,
    ) -> Result<Self> {
        let budget = rs::DiskBudget::new(
            header.operation,
            header.limits.disk_bytes,
            header.limits.max_artifacts,
        )
        .map_err(source_error)?;
        let metadata_charge = budget
            .reserve(
                journal_id(header.operation),
                rs::DiskKind::Journal,
                METADATA_RESERVATION,
            )
            .map_err(source_error)?;
        let config = PrivateDirectory::open(path)?;
        let lock = config.lock("retry-native.lock")?;
        let root = PrivateRoot::open(path).map_err(source_error)?;
        let binding = header.binding_digest().map_err(source_error)?;
        let saved = config.read(ANCHOR, ANCHOR_LIMIT)?;
        let (anchor, version) = if let Some((bytes, version)) = saved {
            let anchor: Anchor = open_anchor(&directory, master, header.operation, bytes)?;
            ensure!(
                anchor.operation == header.operation
                    && anchor.binding == binding
                    && anchor.directory_identity == directory.identity()?,
                "native retry inventory binding changed"
            );
            (anchor, Some(version))
        } else {
            (
                Anchor {
                    operation: header.operation,
                    binding,
                    directory_identity: directory.identity()?,
                    tip: None,
                    journal_bytes: 0,
                    pending_frame: None,
                    tails: BTreeMap::new(),
                    objects: BTreeMap::new(),
                    remote_reserved: 0,
                },
                None,
            )
        };
        let mut inventory = Self {
            directory,
            root,
            config,
            _lock: lock,
            version,
            master: master.clone(),
            anchor,
            budget,
            leases: BTreeMap::new(),
            metadata_allocated: 0,
            metadata_charge: Some(metadata_charge),
            pending_on_disk: false,
            absent_reservations: Vec::new(),
            poisoned: false,
            #[cfg(test)]
            fault: None,
        };
        // Inventory the entire operation before admitting any writes. Unknown files
        // are retained and block recovery rather than escaping aggregate accounting.
        for (id, object) in &inventory.anchor.objects {
            let prefix = match object.kind {
                Kind::Local => "retry-local",
                Kind::Pack => "retry-packs",
                Kind::Cache => "retry-cache",
            };
            ensure!(
                object.name == format!("{prefix}-{id}"),
                "native retry inventory contains a foreign name"
            );
        }
        let expected_frames = inventory.anchor.frame_count()?;
        let pending = inventory.anchor.pending_frame;
        if let Some(pending) = pending {
            ensure!(
                pending.tip.generation == expected_frames
                    && (1..=rs::MAX_FRAME_BYTES as u64).contains(&pending.len),
                "invalid native retry append intent"
            );
        }
        let mut frame_count = 0u64;
        let mut pending_seen = false;
        let mut object_bytes = BTreeMap::<Uuid, u64>::new();
        let mut seen_objects = BTreeSet::new();
        for entry in inventory.directory.entries()? {
            if entry.is_directory {
                let (&id, object) = inventory
                    .anchor
                    .objects
                    .iter()
                    .find(|(_, object)| {
                        object.kind == Kind::Pack && object.name == entry.relative_path
                    })
                    .context("unknown retry directory retained; explicit recovery required")?;
                ensure!(
                    !object.released || object.identity.is_some(),
                    "retired retry directory reappeared"
                );
                if let Some(expected) = object.identity {
                    let root = inventory
                        .root
                        .subdirectory(&object.name, false)
                        .map_err(source_error)?;
                    let actual = root.native_identity();
                    ensure!(
                        expected == [actual.volume, actual.file_id[0], actual.file_id[1]],
                        "retry pack directory identity changed"
                    );
                }
                seen_objects.insert(id);
                inventory.metadata_allocated += 65536;
                continue;
            }
            let name = &entry.relative_path;
            // Our own exclusive writer lock cannot be reopened as a deny-write
            // source. Charge its actual allocation via the verified held handle.
            if name == "retry-native.lock" {
                inventory._lock.check()?;
                inventory.metadata_allocated = inventory
                    .metadata_allocated
                    .checked_add(allocation(&inventory._lock)?.max(4096))
                    .context("retry lock accounting overflow")?;
                continue;
            }
            let (file, _) = inventory.directory.read_file(name)?;
            let allocated = allocation(&file)?;
            if let Some((id, object)) = inventory.anchor.objects.iter().find(|(_, object)| {
                name == &object.name
                    || (object.kind == Kind::Pack && name.starts_with(&format!("{}/", object.name)))
            }) {
                ensure!(!object.released, "released retry artifact reappeared");
                seen_objects.insert(*id);
                *object_bytes.entry(*id).or_default() += allocated;
                if object.kind != Kind::Pack && object.identity.is_some() {
                    ensure!(
                        object.identity == Some(identity(&file)?),
                        "retry artifact identity changed"
                    );
                }
            } else {
                ensure!(
                    metadata_name(name),
                    "unknown retry artifact retained; explicit recovery required"
                );
                inventory.metadata_allocated = inventory
                    .metadata_allocated
                    .checked_add(allocated.max(4096))
                    .context("retry metadata accounting overflow")?;
                if let Some(suffix) = name.strip_prefix("retry-frame-") {
                    let generation = u64::from_str_radix(suffix, 16)?;
                    ensure!(
                        name == &frame_name(generation),
                        "noncanonical retry frame name"
                    );
                    if generation < expected_frames {
                        frame_count += 1;
                    } else {
                        ensure!(
                            pending.is_some_and(|p| p.tip.generation == generation),
                            "ambiguous retry journal tail; no automatic truncation"
                        );
                        pending_seen = true;
                    }
                }
            }
        }
        ensure!(
            frame_count == expected_frames,
            "anchored retry journal frame is missing"
        );
        // The native volume barrier also covers a receipt that was renamed but
        // returned a durability error in the prior process. Receipt authentication
        // and exact plan/owner checks are still mandatory at each use.
        inventory.config.flush()?;
        inventory.pending_on_disk = pending_seen;
        ensure!(
            inventory.metadata_allocated < METADATA_RESERVATION / 2,
            "retry metadata budget exhausted"
        );
        for (id, object) in &inventory.anchor.objects {
            let allocated = object_bytes.remove(id).unwrap_or(0);
            if object.released {
                continue;
            }
            if !seen_objects.contains(id) && object.identity.is_none() {
                // No artifact was sealed. Retire only a natively proven absent
                // reservation, not an extant file without identity authority.
                match inventory.root.metadata(&object.name) {
                    Err(StateError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                        inventory.absent_reservations.push(*id);
                        continue;
                    }
                    Err(error) => return Err(source_error(error)),
                    Ok(_) => bail!("retry reservation appeared during recovery"),
                }
            }
            ensure!(
                seen_objects.contains(id) || (object.releasing && object.kind != Kind::Pack),
                "owned retry backing disappeared"
            );
            let mut lease = inventory
                .budget
                .reserve(*id, object.kind.disk(), object.reserved)
                .map_err(source_error)?;
            lease.reconcile(allocated).map_err(source_error)?;
            inventory.leases.insert(*id, lease);
        }
        if inventory.version.is_none() {
            inventory.persist()?;
        }
        Ok(inventory)
    }
    fn retire_absent_reservations(&mut self) -> Result<()> {
        if self.absent_reservations.is_empty() {
            return Ok(());
        }
        for id in &self.absent_reservations {
            match self.root.metadata(&self.object(*id)?.name) {
                Err(StateError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(source_error(error)),
                Ok(_) => bail!("retry reservation appeared during recovery"),
            }
        }
        for id in self.absent_reservations.drain(..) {
            self.anchor.objects.get_mut(&id).unwrap().released = true;
        }
        self.persist()
    }
    fn verify_pending_frame(&self, pending: PendingFrame) -> Result<()> {
        let name = frame_name(pending.tip.generation);
        let (file, stamp) = self.directory.read_file(&name)?;
        verify_private_file(&file)?;
        ensure!(
            stamp.size == pending.len,
            "native retry append intent length changed"
        );
        let mut frame = Vec::new();
        file.take(pending.len + 1).read_to_end(&mut frame)?;
        self.directory.verify_file(&name, &stamp)?;
        ensure!(
            frame.len() as u64 == pending.len
                && *blake3::hash(&frame).as_bytes() == pending.tip.frame_digest,
            "native retry append intent digest changed"
        );
        Ok(())
    }
    fn persist(&mut self) -> Result<()> {
        ensure!(
            !self.poisoned,
            "ambiguous native retry inventory durability; reopen required"
        );
        self.poisoned = true;
        self._lock.check()?;
        let aad = format!(
            "quicksave-windows-retry-native-tip-v1:{}",
            self.anchor.operation
        );
        let envelope = noland_storage::seal_metadata(
            &derive_keys(&self.master).manifest,
            aad.as_bytes(),
            &self.anchor,
        )
        .map_err(source_error)?
        .envelope;
        let mac = self.directory.mac(aad.as_bytes(), &envelope)?;
        let mut bytes = mac.to_vec();
        bytes.extend_from_slice(&envelope);
        ensure!(
            bytes.len() <= ANCHOR_LIMIT,
            "native retry inventory exceeds frozen metadata admission"
        );
        self.config.replace(ANCHOR, &bytes, self.version.as_ref())?;
        self.version = Some(
            self.config
                .read(ANCHOR, ANCHOR_LIMIT)?
                .context("native retry tip disappeared")?
                .1,
        );
        self.poisoned = false;
        Ok(())
    }
    fn persist_frame_tip(&mut self, frame: PendingFrame) -> Result<()> {
        if let Err(error) = self.fault(Fault::TipReplace) {
            self.poisoned = true;
            return Err(error);
        }
        self.anchor.journal_bytes = self
            .anchor
            .journal_bytes
            .checked_add(frame.len)
            .context("native retry journal size overflow")?;
        self.anchor.tip = Some(frame.tip);
        self.anchor.pending_frame = None;
        if let Some((file, count, bytes)) = frame.tail {
            self.anchor.tails.insert(file, (count, bytes));
        }
        self.persist()?;
        if let Err(error) = self.fault(Fault::TipReplaced) {
            self.poisoned = true;
            return Err(error);
        }
        Ok(())
    }
    pub fn reserve(&mut self, id: Uuid, kind: Kind, name: String, bytes: u64) -> Result<()> {
        ensure!(!self.poisoned, "native retry inventory poisoned");
        ensure!(
            self.anchor.objects.len() < 8192,
            "native persistent artifact inventory exhausted"
        );
        validate_relative(&name)?;
        let lease = self
            .budget
            .reserve(id, kind.disk(), bytes)
            .map_err(source_error)?;
        ensure!(
            !self.anchor.objects.contains_key(&id),
            "retry artifact ID was reused"
        );
        self.leases.insert(id, lease);
        self.anchor.objects.insert(
            id,
            Object {
                name,
                kind,
                reserved: bytes,
                identity: None,
                local: None,
                releasing: false,
                released: false,
            },
        );
        self.persist()
    }
    pub fn object(&self, id: Uuid) -> Result<&Object> {
        self.anchor
            .objects
            .get(&id)
            .context("foreign native retry artifact")
    }
    pub fn objects(&self) -> impl Iterator<Item = (&Uuid, &Object)> {
        self.anchor.objects.iter()
    }
    pub fn seal(
        &mut self,
        id: Uuid,
        proof: [u64; 3],
        local: Option<rs::LocalSlice>,
        allocated: u64,
    ) -> Result<()> {
        let object = self
            .anchor
            .objects
            .get_mut(&id)
            .context("missing native reservation")?;
        ensure!(
            object.identity.is_none(),
            "native retry seal already exists"
        );
        object.identity = Some(proof);
        object.local = local;
        let reconcile = self
            .leases
            .get_mut(&id)
            .context("missing retry disk lease")?
            .reconcile(allocated)
            .map_err(source_error);
        self.persist()?;
        reconcile
    }
    pub fn verify_local(&self, local: &rs::LocalSlice) -> Result<(File, FileStamp)> {
        let object = self.object(local.artifact)?;
        ensure!(
            object.kind == Kind::Local
                && !object.released
                && !object.releasing
                && object.local.as_ref() == Some(local),
            "local retry seal/owner mismatch"
        );
        let (file, stamp) = self.directory.read_file(&object.name)?;
        ensure!(
            Some(identity(&file)?) == object.identity && stamp.size == local.object_bytes,
            "local retry native identity/extent changed"
        );
        Ok((file, stamp))
    }
    pub fn release_local(&mut self, permit: &rs::ReleasePermit) -> Result<()> {
        let id = permit.local().artifact;
        let object = self.object(id)?.clone();
        ensure!(
            object.local.as_ref() == Some(permit.local()),
            "release permit owner mismatch"
        );
        release_target(&self.root, &object)?;
        self.anchor.objects.get_mut(&id).unwrap().releasing = true;
        self.persist()?;
        let root = self.root.clone();
        let mut lease = self
            .leases
            .remove(&id)
            .context("missing local release charge")?;
        let result = lease.release_owned(Some(permit), || {
            exact_remove(&root, &object, || self.fault(Fault::ReleaseBarrier))
                .map_err(native_capture_error)
        });
        if let Err(error) = result {
            self.leases.insert(id, lease);
            return Err(source_error(error));
        }
        self.anchor.objects.get_mut(&id).unwrap().released = true;
        self.persist()
    }
    pub fn verify_pack_directory(&self, id: Uuid) -> Result<PrivateRoot> {
        let object = self.object(id)?;
        ensure!(
            object.kind == Kind::Pack
                && !object.released
                && object.name == format!("retry-packs-{id}"),
            "native pack owner changed"
        );
        let root = self
            .root
            .subdirectory(&object.name, false)
            .map_err(source_error)?;
        let proof = root.native_identity();
        ensure!(
            object.identity == Some([proof.volume, proof.file_id[0], proof.file_id[1]]),
            "native pack directory identity changed"
        );
        Ok(root)
    }
    pub fn release_pack(&mut self, plan: &PackPlan, path: &Path) -> Result<()> {
        let object = self.object(plan.id)?.clone();
        ensure!(
            object.kind == Kind::Pack,
            "native pack release owner changed"
        );
        if object.released {
            return Ok(());
        }
        let root = self.verify_pack_directory(plan.id)?;
        let expected_names = plan
            .packs
            .iter()
            .map(|pack| format!("{}.pack", pack.pack_id))
            .collect::<BTreeSet<_>>();
        ensure!(
            root.names()
                .map_err(source_error)?
                .iter()
                .all(|name| expected_names.contains(name)),
            "foreign pack-directory artifact retained; refusing group release"
        );
        let mut files = Vec::new();
        for (pack, proof) in plan.packs.iter().zip(&plan.identities) {
            let name = format!("{}.pack", pack.pack_id);
            ensure!(
                pack.path == path.join(&object.name).join(&name),
                "native release pack path mismatch"
            );
            let file = Object {
                name,
                kind: Kind::Pack,
                reserved: 0,
                identity: Some(*proof),
                local: None,
                releasing: object.releasing,
                released: false,
            };
            release_target(&root, &file)?;
            files.push(file);
        }
        self.anchor.objects.get_mut(&plan.id).unwrap().releasing = true;
        self.persist()?;
        let mut lease = self
            .leases
            .remove(&plan.id)
            .context("missing pack release charge")?;
        let result = lease.release_owned(None, || {
            (|| -> Result<()> {
                for file in &files {
                    exact_remove(&root, file, || self.fault(Fault::ReleaseBarrier))?;
                }
                root.flush().map_err(source_error)?;
                ensure!(
                    root.names().map_err(source_error)?.is_empty(),
                    "pack-directory allocation remains after owned release"
                );
                Ok(())
            })()
            .map_err(native_capture_error)
        });
        if let Err(error) = result {
            self.leases.insert(plan.id, lease);
            return Err(source_error(error));
        }
        self.anchor.objects.get_mut(&plan.id).unwrap().released = true;
        self.persist()
    }
    pub fn reserve_remote_attempt(&mut self, bytes: u64, limit: u64) -> Result<()> {
        self.anchor.remote_reserved = self
            .anchor
            .remote_reserved
            .checked_add(bytes)
            .filter(|total| *total <= limit)
            .context("persistent frozen remote retry budget exhausted")?;
        self.persist()
    }
    pub fn remote_reserved(&self) -> u64 {
        self.anchor.remote_reserved
    }
    pub fn create_pack_directory(&mut self, id: Uuid) -> Result<()> {
        let object = self.object(id)?.clone();
        ensure!(
            object.kind == Kind::Pack && object.identity.is_none(),
            "retry pack directory already owned"
        );
        ensure!(
            self.metadata_allocated + 65536 < METADATA_RESERVATION / 2,
            "retry directory budget exhausted"
        );
        self.root
            .source(&object.name)
            .map_err(source_error)?
            .create_private_directory()
            .map_err(source_error)?;
        self.metadata_allocated += 65536;
        Ok(())
    }
    pub fn observe_pack(&mut self, id: Uuid) -> Result<()> {
        let object = self.object(id)?.clone();
        let mut allocated = 0u64;
        for name in self
            .root
            .subdirectory(&object.name, false)
            .map_err(source_error)?
            .names()
            .map_err(source_error)?
        {
            let relative = format!("{}/{}", object.name, name);
            let (file, _) = self.directory.read_file(&relative)?;
            allocated = allocated
                .checked_add(allocation(&file)?)
                .context("retry pack allocation overflow")?;
        }
        self.leases
            .get_mut(&id)
            .context("missing retry pack charge")?
            .reconcile(allocated)
            .map_err(source_error)
    }
    pub fn release_recovered_caches(&mut self) -> Result<()> {
        let ids = self
            .anchor
            .objects
            .iter()
            .filter_map(|(id, object)| {
                (object.kind == Kind::Cache && !object.released && object.identity.is_some())
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in ids {
            let object = self.object(id)?.clone();
            release_target(&self.root, &object)?;
            self.anchor.objects.get_mut(&id).unwrap().releasing = true;
            self.persist()?;
            let mut lease = self
                .leases
                .remove(&id)
                .context("missing recovered cache charge")?;
            let root = self.root.clone();
            let result = lease.release_owned(None, || {
                exact_remove(&root, &object, || self.fault(Fault::ReleaseBarrier))
                    .map_err(native_capture_error)
            });
            if let Err(error) = result {
                self.leases.insert(id, lease);
                return Err(source_error(error));
            }
            self.anchor.objects.get_mut(&id).unwrap().released = true;
            self.persist()?;
        }
        Ok(())
    }
    pub fn tail(&self, file: Uuid) -> (u64, u64) {
        self.anchor.tails.get(&file).copied().unwrap_or_default()
    }
    fn check_tails(&self, journal: &rs::Journal, pending: Option<PendingFrame>) -> Result<()> {
        let mut tails = self.anchor.tails.clone();
        if let Some((file, count, bytes)) = pending.and_then(|frame| frame.tail) {
            let (old_count, old_bytes) = self.tail(file);
            ensure!(
                old_count.checked_add(1) == Some(count),
                "native retry append intent does not extend the anchored tail by one chunk"
            );
            let token = journal.replay_ref(file, old_count).map_err(source_error)?;
            let reference = token.reference();
            ensure!(
                reference.file_offset == old_bytes
                    && old_bytes.checked_add(u64::from(reference.plaintext_len)) == Some(bytes),
                "native retry append intent changed the anchored tail extent"
            );
            tails.insert(file, (count, bytes));
        }
        let mut count = 0usize;
        for (file, (chunks, bytes)) in tails {
            let mut end = 0;
            for ordinal in 0..chunks {
                let token = journal.replay_ref(file, ordinal).map_err(source_error)?;
                ensure!(
                    token.reference().file_offset == end,
                    "native retry tail gap"
                );
                end += u64::from(token.reference().plaintext_len);
                count += 1;
            }
            ensure!(end == bytes, "native retry tail byte count changed");
        }
        ensure!(
            count == journal.reference_count(),
            "native retry tail omitted references"
        );
        Ok(())
    }
    pub fn write_receipt<T: Serialize>(&mut self, name: &str, document: &T) -> Result<()> {
        ensure!(!self.poisoned, "native retry inventory poisoned");
        let encoded = serde_json::to_vec(document)?;
        ensure!(
            self.metadata_allocated
                .saturating_add(bound(encoded.len() as u64 * 2)?)
                < METADATA_RESERVATION / 2,
            "native retry receipt disk admission exhausted"
        );
        self.fault(Fault::ReceiptWrite)?;
        let result = write_document(
            &self.directory,
            name,
            &self.master,
            self.anchor.operation,
            document,
        );
        if let Ok((file, _)) = self.directory.read_file(name) {
            self.metadata_allocated += allocation(&file)?.max(4096);
        }
        result?;
        self.fault(Fault::ReceiptPublished)
    }

    pub fn require_settled_journal(&self) -> Result<()> {
        ensure!(
            self.anchor.tip.is_some() && self.anchor.pending_frame.is_none(),
            "retry publication requires a settled native journal"
        );
        Ok(())
    }
}
impl Anchor {
    fn frame_count(&self) -> Result<u64> {
        match self.tip {
            Some(tip) => tip
                .generation
                .checked_add(1)
                .context("retry generation overflow"),
            None => Ok(0),
        }
    }
}
fn metadata_name(name: &str) -> bool {
    matches!(
        name,
        "header.enc" | "prepared.enc" | "retry-header.enc" | ANCHOR | "retry-native.lock"
    ) || name.starts_with("retry-frame-")
        || name.starts_with("retry-file-")
        || name.starts_with("retry-plan-")
        || name.starts_with("retry-upload-")
}
fn open_anchor(
    directory: &ReceiptDirectory,
    master: &MasterKey,
    operation: Uuid,
    bytes: Vec<u8>,
) -> Result<Anchor> {
    ensure!(bytes.len() > 32, "truncated native retry tip");
    let aad = format!("quicksave-windows-retry-native-tip-v1:{operation}");
    let mac = directory.mac(aad.as_bytes(), &bytes[32..])?;
    ensure!(
        bytes[..32]
            .iter()
            .zip(mac)
            .fold(0u8, |d, (a, b)| d | (*a ^ b))
            == 0,
        "native retry tip authentication failed"
    );
    noland_storage::open_metadata(
        &derive_keys(master).manifest,
        aad.as_bytes(),
        bytes[32..].to_vec(),
    )
    .map_err(source_error)
}
fn release_target(root: &PrivateRoot, object: &Object) -> Result<Option<[u64; 3]>> {
    let expected = object.identity.context("missing native release identity")?;
    let file = match root.read(&object.name) {
        Ok(file) => file,
        Err(StateError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound && object.releasing =>
        {
            return Ok(None);
        }
        Err(error) => return Err(source_error(error)),
    };
    ensure!(
        identity(&file)? == expected,
        "refusing replacement retry artifact release"
    );
    Ok(Some(expected))
}
fn exact_remove(
    root: &PrivateRoot,
    object: &Object,
    before_barrier: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if let Some(expected) = release_target(root, object)? {
        root.remove_file(
            &object.name,
            noland_snapshot::NativeIdentity {
                volume: expected[0],
                file_id: [expected[1], expected[2]],
            },
        )
        .map_err(source_error)?;
    }
    // An earlier unlink may have failed its post-delete barrier.
    before_barrier()?;
    root.flush().map_err(source_error)
}

pub(super) struct NativeIo {
    pub inventory: Arc<Mutex<Inventory>>,
    pending: Option<(Uuid, u64, u64)>,
    bytes: u64,
    generation: u64,
}
impl NativeIo {
    pub fn new(inventory: Arc<Mutex<Inventory>>) -> Result<Self> {
        let owner = inventory.lock().map_err(poison)?;
        let bytes = owner.anchor.journal_bytes;
        let generation = owner.anchor.frame_count()?;
        drop(owner);
        Ok(Self {
            inventory,
            pending: None,
            bytes,
            generation,
        })
    }
    pub fn stage_capture_tail(&mut self, reference: &rs::ChunkReference) -> Result<()> {
        self.pending = Some((
            reference.file,
            reference
                .ordinal
                .checked_add(1)
                .context("retry capture ordinal overflow")?,
            reference
                .file_offset
                .checked_add(u64::from(reference.plaintext_len))
                .context("retry capture offset overflow")?,
        ));
        Ok(())
    }
    pub fn clear_capture_tail(&mut self) {
        self.pending = None;
    }
    pub fn recover_or_create(
        &mut self,
        header: rs::Header,
        key: rs::JournalKey,
    ) -> Result<rs::Journal> {
        let mut inventory = self.inventory.lock().map_err(poison)?;
        let mut charge = inventory
            .metadata_charge
            .take()
            .context("retry journal owner already active")?;
        charge
            .reconcile(inventory.metadata_allocated)
            .map_err(source_error)?;
        let pending = inventory.anchor.pending_frame;
        let candidate = if let Some(pending) = pending {
            if inventory.pending_on_disk {
                inventory.verify_pending_frame(pending)?;
                Some(pending)
            } else {
                // Only a proven missing canonical name can abandon an intent.
                match inventory
                    .directory
                    .read_file(&frame_name(pending.tip.generation))
                {
                    Err(error)
                        if error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                    {
                        None
                    }
                    _ => bail!("native retry append intent changed during reopen"),
                }
            }
        } else {
            None
        };
        if let Some(tip) = candidate.map(|frame| frame.tip).or(inventory.anchor.tip) {
            let mut reader = Frames {
                directory: Arc::clone(&inventory.directory),
                next: 0,
                count: tip
                    .generation
                    .checked_add(1)
                    .context("retry generation overflow")?,
                current: None,
                read_bytes: 0,
            };
            let journal = rs::Journal::recover_from_reader(header, key, charge, &mut reader, tip)
                .map_err(source_error)?;
            ensure!(
                reader.read_bytes
                    == inventory
                        .anchor
                        .journal_bytes
                        .checked_add(candidate.map_or(0, |frame| frame.len))
                        .context("retry journal size overflow")?,
                "native retry journal byte count changed"
            );
            inventory.check_tails(&journal, candidate)?;
            if let Some(candidate) = candidate {
                // The exact intended frame survived. Reestablish durability,
                // authenticate the complete chain above, then advance the anchor.
                inventory.root.flush().map_err(source_error)?;
                inventory.verify_pending_frame(candidate)?;
                inventory.persist_frame_tip(candidate)?;
            } else if pending.is_some() {
                inventory.anchor.pending_frame = None;
                inventory.persist()?;
            }
            inventory.retire_absent_reservations()?;
            self.bytes = inventory.anchor.journal_bytes;
            self.generation = inventory.anchor.frame_count()?;
            Ok(journal)
        } else {
            if pending.is_some() {
                inventory.anchor.pending_frame = None;
                inventory.persist()?;
            }
            inventory.retire_absent_reservations()?;
            drop(inventory);
            rs::Journal::create(header, key, charge, self).map_err(source_error)
        }
    }
}
fn journal_id(operation: Uuid) -> Uuid {
    super::stable_id(operation, b"journal")
}
fn frame_name(generation: u64) -> String {
    format!("retry-frame-{generation:016x}")
}
impl rs::JournalIo for NativeIo {
    fn allocation_bound(&self, _: u64) -> noland_state_core::Result<u64> {
        Ok(METADATA_RESERVATION)
    }
    fn append_and_sync(&mut self, offset: u64, frame: &[u8]) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            ensure!(offset == self.bytes, "native retry append offset changed");
            let mut owner = self.inventory.lock().map_err(poison)?;
            ensure!(
                owner
                    .metadata_allocated
                    .saturating_add(bound(frame.len() as u64)?)
                    < METADATA_RESERVATION / 2,
                "native retry journal metadata admission exhausted"
            );
            ensure!(
                owner.anchor.pending_frame.is_none() && owner.anchor.journal_bytes == offset,
                "native retry append already pending or offset changed"
            );
            let intent = PendingFrame {
                tip: rs::JournalTip {
                    generation: self.generation,
                    frame_digest: *blake3::hash(frame).as_bytes(),
                },
                len: frame.len() as u64,
                tail: self.pending.take(),
            };
            // Persist the exact digest before creating a name. A complete frame
            // alone (even one with valid core AEAD) cannot authorize tail adoption.
            owner.anchor.pending_frame = Some(intent);
            owner.persist()?;
            let outcome = (|| -> Result<()> {
                let name = frame_name(self.generation);
                let directory = Arc::clone(&owner.directory);
                let write = directory.write_new(&name, |file| {
                    #[cfg(test)]
                    if owner.fault == Some(Fault::FrameWrite) {
                        file.write_all(&frame[..frame.len().min(16)])?;
                    }
                    owner.fault(Fault::FrameWrite)?;
                    file.write_all(frame)?;
                    Ok(())
                });
                if let Ok((file, _)) = directory.read_file(&name) {
                    owner.metadata_allocated += allocation(&file)?.max(4096);
                }
                write?;
                owner.fault(Fault::FramePublished)?;
                self.bytes += intent.len;
                Ok(())
            })();
            if outcome.is_err() {
                owner.poisoned = true;
            }
            outcome
        })()
        .map_err(native_capture_error)
    }
    fn sync_directory(&mut self) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            let mut owner = self.inventory.lock().map_err(poison)?;
            let result = owner
                .fault(Fault::FrameBarrier)
                .and_then(|()| owner.root.flush().map_err(source_error));
            if result.is_err() {
                owner.poisoned = true;
            }
            result
        })()
        .map_err(native_capture_error)
    }
    fn persist_tip_and_sync(&mut self, tip: rs::JournalTip) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            ensure!(
                tip.generation == self.generation,
                "native retry tip generation mismatch"
            );
            let mut owner = self.inventory.lock().map_err(poison)?;
            let intent = owner
                .anchor
                .pending_frame
                .context("native retry append intent missing")?;
            ensure!(
                intent.tip == tip
                    && owner.anchor.journal_bytes.checked_add(intent.len) == Some(self.bytes),
                "native retry append intent changed"
            );
            owner.persist_frame_tip(intent)?;
            self.generation += 1;
            Ok(())
        })()
        .map_err(native_capture_error)
    }
    fn allocated_bytes(&self) -> noland_state_core::Result<u64> {
        self.inventory
            .lock()
            .map(|owner| owner.metadata_allocated + ANCHOR_LIMIT as u64 * 2)
            .map_err(|_| native_capture_error(anyhow::anyhow!("inventory poisoned")))
    }
}
struct Frames {
    directory: Arc<ReceiptDirectory>,
    next: u64,
    count: u64,
    current: Option<(File, FileStamp, String)>,
    read_bytes: u64,
}
impl Read for Frames {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some((file, stamp, name)) = &mut self.current {
                let count = file.read(out)?;
                if count != 0 {
                    self.read_bytes += count as u64;
                    return Ok(count);
                }
                self.directory
                    .verify_file(name, stamp)
                    .map_err(std::io::Error::other)?;
                self.current = None;
            }
            if self.next == self.count {
                return Ok(0);
            }
            let name = frame_name(self.next);
            let (file, stamp) = self
                .directory
                .read_file(&name)
                .map_err(std::io::Error::other)?;
            if stamp.size > rs::MAX_FRAME_BYTES as u64 {
                return Err(std::io::Error::other("oversize retry frame"));
            }
            self.current = Some((file, stamp, name));
            self.next += 1;
        }
    }
}

#[derive(Clone)]
pub(super) struct Local(pub Arc<Mutex<Inventory>>);
impl rs::LocalReplay for Local {
    fn read_exact(
        &self,
        operation: Uuid,
        local: &rs::LocalSlice,
        output: &mut [u8],
    ) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            let owner = self.0.lock().map_err(poison)?;
            ensure!(
                owner.anchor.operation == operation,
                "local replay operation mismatch"
            );
            let (mut file, stamp) = owner.verify_local(local)?;
            ensure!(
                local.offset == 0 && local.object_bytes == output.len() as u64,
                "native local slice extent changed"
            );
            file.read_exact(output)?;
            ensure!(
                *blake3::hash(output).as_bytes() == local.seal,
                "native local retry seal changed"
            );
            owner
                .directory
                .verify_file(&owner.object(local.artifact)?.name, &stamp)
        })()
        .map_err(native_capture_error)
    }
}
pub(super) struct CacheFactory {
    inventory: Arc<Mutex<Inventory>>,
    next_bound: AtomicU64,
}
impl CacheFactory {
    pub fn new(inventory: Arc<Mutex<Inventory>>) -> Self {
        Self {
            inventory,
            next_bound: AtomicU64::new(0),
        }
    }
}
struct CacheFile {
    owner: Arc<Mutex<Inventory>>,
    id: Uuid,
    file: Option<File>,
    identity: [u64; 3],
}
impl Read for CacheFile {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.file.as_mut().unwrap().read(out)
    }
}
impl Write for CacheFile {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.file.as_mut().unwrap().write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.as_mut().unwrap().sync_all()
    }
}
impl Seek for CacheFile {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.file.as_mut().unwrap().seek(position)
    }
}
impl rs::CacheFile for CacheFile {
    fn truncate(&mut self) -> noland_state_core::Result<()> {
        self.file.as_ref().unwrap().set_len(0)?;
        Ok(())
    }
    fn allocated_bytes(&self) -> noland_state_core::Result<u64> {
        allocation(self.file.as_ref().unwrap()).map_err(native_capture_error)
    }
    fn verify(&self) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            let owner = self.owner.lock().map_err(poison)?;
            owner.root.check().map_err(source_error)?;
            ensure!(
                identity(self.file.as_ref().context("cache already released")?)? == self.identity
                    && owner.object(self.id)?.identity == Some(self.identity),
                "retry cache native identity changed"
            );
            let named = owner
                .root
                .source(&owner.object(self.id)?.name)
                .map_err(source_error)?
                .native_identity()
                .map_err(source_error)?;
            ensure!(
                self.identity == [named.volume, named.file_id[0], named.file_id[1]],
                "retry cache namespace changed"
            );
            Ok(())
        })()
        .map_err(native_capture_error)
    }
    fn release(&mut self) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            let mut owner = self.owner.lock().map_err(poison)?;
            let object = owner.object(self.id)?.clone();
            ensure!(
                identity(self.file.as_ref().context("cache already released")?)? == self.identity,
                "retry cache release identity changed"
            );
            // The cache still holds its writer. Use the share-compatible native
            // metadata handle here; exact_remove reopens after the writer closes.
            let named = owner
                .root
                .source(&object.name)
                .map_err(source_error)?
                .native_identity()
                .map_err(source_error)?;
            ensure!(
                object.identity == Some(self.identity)
                    && self.identity == [named.volume, named.file_id[0], named.file_id[1]],
                "retry cache release namespace changed"
            );
            owner.anchor.objects.get_mut(&self.id).unwrap().releasing = true;
            owner.persist()?;
            drop(self.file.take());
            let root = owner.root.clone();
            exact_remove(&root, &object, || owner.fault(Fault::ReleaseBarrier))?;
            owner.anchor.objects.get_mut(&self.id).unwrap().released = true;
            owner.persist()
        })()
        .map_err(native_capture_error)
    }
}
impl rs::CacheFactory for CacheFactory {
    fn allocation_bound(&self, bytes: u64) -> noland_state_core::Result<u64> {
        let bound = bound(bytes).map_err(native_capture_error)?;
        // The coordinator invokes create serially after reserving this bound.
        self.next_bound.store(bound, Ordering::Release);
        Ok(bound)
    }
    fn create(
        &mut self,
        operation: Uuid,
        id: Uuid,
    ) -> noland_state_core::Result<Box<dyn rs::CacheFile>> {
        (|| -> Result<Box<dyn rs::CacheFile>> {
            let reserved = self.next_bound.swap(0, Ordering::AcqRel);
            ensure!(
                reserved != 0,
                "native replay cache lacks prior allocation admission"
            );
            let mut owner = self.inventory.lock().map_err(poison)?;
            ensure!(
                operation == owner.anchor.operation,
                "cache operation mismatch"
            );
            // The core already holds this artifact's reservation in the SAME ledger.
            ensure!(
                owner.anchor.objects.len() < 8192 && !owner.anchor.objects.contains_key(&id),
                "native replay inventory bound/identity exceeded"
            );
            let name = format!("retry-cache-{id}");
            owner.anchor.objects.insert(
                id,
                Object {
                    name: name.clone(),
                    kind: Kind::Cache,
                    reserved,
                    identity: None,
                    local: None,
                    releasing: false,
                    released: false,
                },
            );
            owner.persist()?;
            let file = owner.root.create_file(&name).map_err(source_error)?;
            let proof = identity(&file)?;
            owner.anchor.objects.get_mut(&id).unwrap().identity = Some(proof);
            owner.persist()?;
            Ok(Box::new(CacheFile {
                owner: Arc::clone(&self.inventory),
                id,
                file: Some(file),
                identity: proof,
            }))
        })()
        .map_err(native_capture_error)
    }
}
