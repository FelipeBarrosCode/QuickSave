// SPDX-License-Identifier: GPL-3.0-only
//! Approval-only proof for two pinned directories on one full ext4 mount.
//! Without a nested mount or directory hard links, ext4's native directory
//! ancestry is sufficient. This is a revalidated observation, not a namespace
//! lock or a check of payload access.

use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

const MAX_MOUNTINFO_BYTES: usize = 512 * 1024;
const MAX_MOUNTINFO_ROW_BYTES: usize = 16 * 1024;
const MAX_MOUNTS: usize = 512;
const PATH_CAP: usize = 4096;
const EXT4_ROOT_INODE: u64 = 2;
const PATH_DIR_FLAGS: libc::c_int =
    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;

type Device = (u32, u32);
type MountTable = BTreeMap<u64, Mount>;

#[derive(Clone, Copy, Eq, PartialEq)]
struct MountKey {
    id: u64,
    device: Device,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Pin {
    mount: MountKey,
    inode: u64,
}

struct Mount {
    parent: u64,
    device: Device,
    full_root: bool,
    point: NativePath,
    ext4: bool,
}

#[derive(Debug, Eq, PartialEq)]
struct NativePath(Vec<u8>);

impl NativePath {
    fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.first() != Some(&b'/')
            || bytes.len() >= PATH_CAP
            || bytes.ends_with(b" (deleted)")
            || bytes
                .iter()
                .any(|byte| !matches!(byte, b' '..=b'~' | b'\t' | b'\n'))
            || (bytes != b"/"
                && bytes[1..].split(|&byte| byte == b'/').any(|part| {
                    part.is_empty() || part == b"." || part == b".." || part.len() > 255
                }))
        {
            return None;
        }
        Some(Self(bytes))
    }

    fn as_path(&self) -> &Path {
        Path::new(std::ffi::OsStr::from_bytes(&self.0))
    }

    fn is_root(&self) -> bool {
        self.0 == b"/"
    }

    fn components(&self) -> impl Iterator<Item = &[u8]> {
        self.0[1..]
            .split(|&byte| byte == b'/')
            .filter(|part| !part.is_empty())
    }

    fn covers_folded(&self, candidate: &Self) -> bool {
        // Both paths are ASCII. Treat case differences as ambiguous even on
        // ext4 volumes that do not enable case folding for these directories.
        let mut candidate = candidate.components();
        self.components().all(|part| {
            candidate
                .next()
                .is_some_and(|next| part.eq_ignore_ascii_case(next))
        })
    }
}

impl Root {
    pub(crate) fn ext4_overlap_proof(&self, protected: &Self) -> Result<Option<bool>> {
        // The caller revalidates both original handle chains. Any unavailable
        // proof (including an overlap) goes through the normal identity census.
        Ok(prove_disjoint(self, protected).map(|()| false))
    }
}

fn prove_disjoint(selected: &Root, protected: &Root) -> Option<()> {
    if selected.ancestors_overlap(protected) {
        return None;
    }
    let pins = [ext4_pin(selected)?, ext4_pin(protected)?];
    if pins[0].mount != pins[1].mount {
        return None;
    }

    let thread = open_proc_thread()?;
    let (watch, before) = mountinfo(&thread)?;
    let mounts = parse_mountinfo(&before)?;
    let fds = open_proc_entry(&thread, c"fd", PATH_DIR_FLAGS, false)?;
    let paths = [
        descriptor_path(&fds, selected.file())?,
        descriptor_path(&fds, protected.file())?,
    ];
    let mount = admitted_mount(&mounts, pins.map(|pin| pin.mount), &paths)?;
    verify_ancestry(&paths, pins, &mount.point)?;

    let (_, after) = mountinfo(&thread)?;
    if before != after {
        return None;
    }
    verify_ancestry(&paths, pins, &mount.point)?;
    if [ext4_pin(selected)?, ext4_pin(protected)?] != pins
        || [
            descriptor_path(&fds, selected.file())?,
            descriptor_path(&fds, protected.file())?,
        ] != paths
    {
        return None;
    }
    // mountinfo also signals namespace events on the original open file. Equal
    // bytes alone could miss a mount/unmount between reads (or during a read).
    let mut event = libc::pollfd {
        fd: watch.as_raw_fd(),
        events: libc::POLLPRI,
        revents: 0,
    };
    // SAFETY: one live pollfd, zero timeout; the mountinfo file remains open.
    ((unsafe { libc::poll(&mut event, 1, 0) }) == 0 && event.revents == 0).then_some(())
}

fn admitted_mount<'a>(
    mounts: &'a MountTable,
    keys: [MountKey; 2],
    paths: &[NativePath; 2],
) -> Option<&'a Mount> {
    let key = keys[0];
    let mount = mounts.get(&key.id)?;
    if key != keys[1]
        || !mount.ext4
        || mount.device != key.device
        || !mount.full_root
        || paths
            .iter()
            .any(|path| !path.as_path().starts_with(mount.point.as_path()))
        || mounts.iter().any(|(&id, other)| {
            id != key.id
                && (mount.point.0.eq_ignore_ascii_case(&other.point.0)
                    || paths.iter().any(|root| root.covers_folded(&other.point)))
        })
    {
        return None;
    }
    Some(mount)
}

fn verify_ancestry(paths: &[NativePath; 2], pins: [Pin; 2], point: &NativePath) -> Option<()> {
    let selected = reopen(&paths[0], pins[0], point)?;
    let protected = reopen(&paths[1], pins[1], point)?;
    selected.check().ok()?;
    protected.check().ok()?;
    (!selected.ancestors_overlap(&protected)).then_some(())
}

fn reopen(path: &NativePath, expected: Pin, point: &NativePath) -> Option<Root> {
    let root = Root::open_impl_flags(path.as_path(), false, PATH_DIR_FLAGS).ok()?;
    let on_mount = root.ancestors.get(point.components().count()..)?;
    let mut last = None;
    for (index, directory) in on_mount.iter().enumerate() {
        let pin = directory_pin(directory)?;
        if pin.mount != expected.mount || (index == 0 && pin.inode != EXT4_ROOT_INODE) {
            return None;
        }
        last = Some(pin);
    }
    // The retained descriptors pin their mount, so its ID cannot be recycled
    // while we compare. A bind/replacement with the same inode is not enough.
    (last == Some(expected)).then_some(root)
}

fn ext4_pin(root: &Root) -> Option<Pin> {
    if !has_magic(root.file(), libc::EXT4_SUPER_MAGIC as u64) {
        return None;
    }
    directory_pin(root.ancestors.last()?)
}

#[allow(clippy::unnecessary_cast)] // libc's native stat aliases vary by target.
fn directory_pin(directory: &Directory) -> Option<Pin> {
    const MASK: u32 = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_NLINK | libc::STATX_MNT_ID;
    let mut stat = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: AT_EMPTY_PATH inspects the live descriptor and stat is writable.
    if unsafe {
        libc::syscall(
            libc::SYS_statx,
            directory.file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            MASK,
            stat.as_mut_ptr(),
        )
    } != 0
    {
        return None;
    }
    // SAFETY: statx succeeded; the returned mask below guards field use.
    let stat = unsafe { stat.assume_init() };
    if stat.stx_mask & MASK != MASK {
        return None;
    }
    let device = (stat.stx_dev_major, stat.stx_dev_minor);
    if stat.stx_mnt_id == 0
        || u32::from(stat.stx_mode) & libc::S_IFMT as u32 != libc::S_IFDIR as u32
        || stat.stx_nlink == 0
        || stat.stx_ino == 0
        || stat.stx_ino != directory.identity.inode
        || libc::makedev(device.0, device.1) as u64 != directory.identity.device
    {
        return None;
    }
    Some(Pin {
        mount: MountKey {
            id: stat.stx_mnt_id,
            device,
        },
        inode: stat.stx_ino,
    })
}

fn has_magic(file: &File, magic: u64) -> bool {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is live; successful fstatfs initializes stat.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    unsafe { stat.assume_init() }.f_type as u64 == magic
}

fn open_proc_thread() -> Option<File> {
    // SAFETY: a static C string and no creation flags.
    let procfs = file_from_result(unsafe { libc::open(c"/proc".as_ptr(), PATH_DIR_FLAGS) }).ok()?;
    if !has_magic(&procfs, libc::PROC_SUPER_MAGIC as u64) {
        return None;
    }
    // thread-self is a relative procfs symlink. No bind mount of another
    // task's directory or mountinfo file may intervene below the proc anchor.
    open_proc_entry(
        &procfs,
        c"thread-self",
        PATH_DIR_FLAGS & !libc::O_NOFOLLOW,
        true,
    )
}

fn open_proc_entry(
    parent: &File,
    name: &CStr,
    flags: libc::c_int,
    thread_link: bool,
) -> Option<File> {
    // Linux openat2 UAPI. openat2 predates STATX_MNT_ID; if either syscall
    // is unavailable or filtered, there is no proof.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const NO_XDEV: u64 = 0x01;
    const NO_MAGICLINKS: u64 = 0x02;
    const NO_SYMLINKS: u64 = 0x04;
    const BENEATH: u64 = 0x08;
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: BENEATH | NO_XDEV | NO_MAGICLINKS | if thread_link { 0 } else { NO_SYMLINKS },
    };
    // SAFETY: descriptor, C string and sized UAPI struct are live.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        )
    };
    file_from_result(RawFd::try_from(fd).ok()?).ok()
}

fn mountinfo(thread: &File) -> Option<(File, Vec<u8>)> {
    let file = open_proc_entry(thread, c"mountinfo", READ_FLAGS, false)?;
    if !has_magic(&file, libc::PROC_SUPER_MAGIC as u64)
        || fstat(&file).ok()?.st_mode & libc::S_IFMT != libc::S_IFREG
    {
        return None;
    }
    let mut bytes = Vec::new();
    (&file)
        .take((MAX_MOUNTINFO_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= MAX_MOUNTINFO_BYTES).then_some((file, bytes))
}

fn descriptor_path(fds: &File, file: &File) -> Option<NativePath> {
    let name = CString::new(file.as_raw_fd().to_string()).ok()?;
    // Open the proc magic link itself: don't follow it or a substituted mount.
    let link = open_proc_entry(
        fds,
        &name,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        false,
    )?;
    let mut bytes = [0u8; PATH_CAP];
    // SAFETY: empty-path readlinkat addresses the held link; the buffer is writable.
    let length = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    let length = usize::try_from(length).ok()?;
    if length >= bytes.len() {
        return None;
    }
    NativePath::new(bytes[..length].to_vec())
}

fn parse_mountinfo(bytes: &[u8]) -> Option<MountTable> {
    if bytes.len() > MAX_MOUNTINFO_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes.strip_suffix(b"\n")?).ok()?;
    let mut mounts = MountTable::new();
    for row in text.split('\n') {
        if mounts.len() >= MAX_MOUNTS
            || row.len() > MAX_MOUNTINFO_ROW_BYTES
            || !row.bytes().all(|byte| matches!(byte, b' '..=b'~'))
        {
            return None;
        }
        let (id, mount) = parse_row(row)?;
        if mounts.insert(id, mount).is_some() {
            return None;
        }
    }
    validate_mount_tree(&mounts)?;
    Some(mounts)
}

fn parse_row(row: &str) -> Option<(u64, Mount)> {
    let (left, right) = row.split_once(" - ")?;
    let mut fields = left.split(' ');
    let id = mount_id(fields.next()?)?;
    let parent = mount_id(fields.next()?)?;
    let (major, minor) = fields.next()?.split_once(':')?;
    let device = (decimal(major)?, decimal(minor)?);
    let root = fields.next()?;
    let point = mount_path(fields.next()?)?;
    if !mount_options(fields.next()?) {
        return None;
    }
    let mut tags = BTreeSet::new();
    for field in fields {
        let tag = if field == "unbindable" {
            field
        } else {
            let (tag, value) = field.split_once(':')?;
            if !matches!(tag, "shared" | "master" | "propagate_from") {
                return None;
            }
            mount_id(value)?;
            tag
        };
        if !tags.insert(tag) {
            return None;
        }
    }
    if (tags.contains("propagate_from") && !tags.contains("master"))
        || (tags.contains("unbindable") && tags.len() != 1)
    {
        return None;
    }
    let mut fields = right.split(' ');
    let kind = fields.next()?;
    let source = fields.next()?;
    if kind.is_empty()
        || kind == "-"
        || source.is_empty()
        || !mount_options(fields.next()?)
        || fields.next().is_some()
    {
        return None;
    }
    // Namespace files (e.g. a Snap mount namespace) have a kernel label,
    // not an absolute root path. Their mountpoints still participate in the
    // topology check; a label can never qualify as a full ext4 root.
    if mount_path(root).is_none() && !(kind == "nsfs" && namespace_label(root)) {
        return None;
    }
    Some((
        id,
        Mount {
            parent,
            device,
            full_root: root == "/",
            point,
            ext4: kind == "ext4",
        },
    ))
}

fn namespace_label(root: &str) -> bool {
    root.split_once(":[").is_some_and(|(kind, inode)| {
        !kind.is_empty()
            && kind
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            && inode
                .strip_suffix(']')
                .and_then(decimal)
                .is_some_and(|id| id != 0)
    })
}

fn decimal(field: &str) -> Option<u32> {
    if (field.len() > 1 && field.starts_with('0'))
        || !field.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    field.parse().ok()
}

fn mount_id(field: &str) -> Option<u64> {
    let id = decimal(field)?;
    (id != 0 && id <= i32::MAX as u32).then_some(u64::from(id))
}

fn mount_options(field: &str) -> bool {
    let mut opts = field.split(',');
    matches!(opts.next(), Some("ro" | "rw")) && opts.all(|option| !option.is_empty())
}

fn mount_path(field: &str) -> Option<NativePath> {
    let mut raw = field.bytes();
    let mut decoded = Vec::with_capacity(field.len().min(PATH_CAP));
    while let Some(byte) = raw.next() {
        let byte = if byte == b'\\' {
            match [raw.next()?, raw.next()?, raw.next()?] {
                [b'0', b'4', b'0'] => b' ',
                [b'0', b'1', b'1'] => b'\t',
                [b'0', b'1', b'2'] => b'\n',
                [b'1', b'3', b'4'] => b'\\',
                _ => return None,
            }
        } else {
            byte
        };
        if decoded.len() == PATH_CAP - 1 {
            return None;
        }
        decoded.push(byte);
    }
    NativePath::new(decoded)
}

fn validate_mount_tree(mounts: &MountTable) -> Option<()> {
    let mut root_id = None;
    for (&id, mount) in mounts {
        match mounts.get(&mount.parent).filter(|_| mount.parent != id) {
            Some(parent) if mount.point.as_path().starts_with(parent.point.as_path()) => {}
            // The namespace root can refer to itself or to an unreported
            // parent outside the process root. No other holes are admitted.
            None if mount.point.is_root() && root_id.is_none() => root_id = Some(id),
            _ => return None,
        }
    }
    // Stacked mounts can legitimately have the same path. Require every ID
    // to reach the visible root, even through chains of equal mountpoints.
    let mut checked = BTreeSet::from([root_id?]);
    for &id in mounts.keys() {
        let mut chain = Vec::new();
        let mut next = id;
        while !checked.contains(&next) {
            if chain.len() == mounts.len() {
                return None;
            }
            chain.push(next);
            next = mounts.get(&next)?.parent;
        }
        checked.extend(chain);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    const BASE: &str = "10 9 0:7 / / rw - tmpfs tmpfs rw\n\
                        20 10 8:1 / /data rw,relatime shared:4 - ext4 /dev/test rw\n";
    const KEY: MountKey = MountKey {
        id: 20,
        device: (8, 1),
    };

    fn path(text: &str) -> NativePath {
        NativePath::new(text.as_bytes().to_vec()).unwrap()
    }

    fn admits(input: &str, keys: [MountKey; 2], paths: [&str; 2]) -> bool {
        let mounts = parse_mountinfo(input.as_bytes()).expect("valid fixture mountinfo");
        admitted_mount(&mounts, keys, &paths.map(path)).is_some()
    }

    #[test]
    fn nested_mounts_of_any_kind_and_case_aliases_decline_the_proof() {
        let roots = ["/data/game", "/data/runtime"];
        assert!(admits(BASE, [KEY; 2], roots));
        for row in [
            "21 20 0:8 / /data/game/mods rw - tmpfs tmpfs rw\n",
            "21 20 8:1 /other /data/runtime/alias rw - ext4 /dev/test rw\n",
            "21 20 0:8 / /data/GAME rw - tmpfs tmpfs rw\n",
            "21 20 0:8 / /data/RuNtImE/mods rw - tmpfs tmpfs rw\n",
            "21 10 0:8 / /DATA rw - tmpfs tmpfs rw\n",
        ] {
            assert!(!admits(&format!("{BASE}{row}"), [KEY; 2], roots), "{row:?}");
        }
        // A similar component name and an unrelated stack aren't descendants.
        let unrelated = "21 20 8:1 /other /data/game-cache rw - ext4 /dev/test rw\n\
                         22 21 0:8 / /data/game-cache rw - tmpfs tmpfs rw\n";
        assert!(admits(&format!("{BASE}{unrelated}"), [KEY; 2], roots));
    }

    #[test]
    fn namespace_file_mounts_do_not_hide_mount_boundaries() {
        let roots = ["/data/game", "/data/runtime"];
        let row = "21 20 0:4 mnt:[4026532533] /data/snap.mnt rw - nsfs nsfs rw\n";
        assert!(admits(&format!("{BASE}{row}"), [KEY; 2], roots));
        let nested = row.replace("/data/snap.mnt", "/data/runtime/snap.mnt");
        assert!(!admits(&format!("{BASE}{nested}"), [KEY; 2], roots));
        for invalid in [
            row.replace("nsfs", "ext4"),
            row.replace("4026532533", "abc"),
        ] {
            assert!(parse_mountinfo(format!("{BASE}{invalid}").as_bytes()).is_none());
        }
    }

    #[test]
    fn requires_the_same_full_ext4_mount_and_kernel_device() {
        let roots = ["/data/game", "/data/runtime"];
        let other_id = MountKey { id: 21, ..KEY };
        let other_device = MountKey {
            device: (8, 2),
            ..KEY
        };
        for keys in [
            [KEY, other_id],
            [other_id; 2],
            [KEY, other_device],
            [other_device; 2],
        ] {
            assert!(!admits(BASE, keys, roots));
        }
        let subtree = BASE.replace("8:1 / /data", "8:1 /subtree /data");
        assert!(!admits(&subtree, [KEY; 2], roots));
        let ext3 = BASE.replace("- ext4", "- ext3");
        assert!(!admits(&ext3, [KEY; 2], roots));
        assert!(!admits(BASE, [KEY; 2], ["/DATA/game", "/data/runtime"]));
    }

    #[test]
    fn decodes_only_kernel_path_escapes_and_screens_whole_components() {
        let row = "21 20 0:8 / /data/Game\\040Files/cache\\134new\\011\\012 rw - tmpfs tmpfs rw\n";
        assert_eq!(
            mount_path(r"/data/Game\040Files/cache\134new\011\012"),
            Some(path("/data/Game Files/cache\\new\t\n"))
        );
        assert!(!admits(
            &format!("{BASE}{row}"),
            [KEY; 2],
            ["/data/game files", "/data/runtime"]
        ));
        for invalid in [
            r"/data/a\057b",
            r"/data/a\000b",
            r"/data/a\01",
            "/data/../alias",
            "/data//alias",
            "/data/alias/",
            "/data/álîas",
        ] {
            assert!(mount_path(invalid).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn malformed_truncated_and_ambiguous_mountinfo_is_unsupported() {
        assert!(parse_mountinfo(BASE.trim_end_matches('\n').as_bytes()).is_none());
        for row in [
            "\n",
            "21 20 0:8 / /data/bad rw tmpfs tmpfs rw\n",
            "21 20 0:8 / /data/bad rw - tmpfs rw\n",
            "21 20 0:8 / /data/bad rw - tmpfs tmpfs rw extra\n",
            "21 20 0:8 / /data/\0bad rw - tmpfs tmpfs rw\n",
            "21 20 0:8 / /data/áb rw - tmpfs tmpfs rw\n",
            "21 20 0:8 / /data/\\057bad rw - tmpfs tmpfs rw\n",
            "21 20 0:8 / /data/bad rw shared:4 shared:5 - tmpfs tmpfs rw\n",
            "21 20 0:4294967296 / /data/bad rw - tmpfs tmpfs rw\n",
            "21 99 0:8 / /data/bad rw - tmpfs tmpfs rw\n",
            "20 10 0:8 / /duplicate rw - tmpfs tmpfs rw\n",
            "21 20 0:8 / /wrong-parent rw - tmpfs tmpfs rw\n",
            "21 22 0:8 / /data/loop rw - tmpfs tmpfs rw\n\
             22 21 0:9 / /data/loop rw - tmpfs tmpfs rw\n",
        ] {
            assert!(
                parse_mountinfo(format!("{BASE}{row}").as_bytes()).is_none(),
                "{row:?}"
            );
        }
    }

    #[test]
    fn mountinfo_has_byte_row_and_record_budgets() {
        assert!(parse_mountinfo(&vec![b'\n'; MAX_MOUNTINFO_BYTES + 1]).is_none());
        let wide = format!(
            "{BASE}21 20 0:8 / /data/new rw - tmpfs tmpfs rw,opt={}\n",
            "x".repeat(MAX_MOUNTINFO_ROW_BYTES)
        );
        assert!(parse_mountinfo(wide.as_bytes()).is_none());

        let mut many = BASE.to_owned();
        for id in 100..100 + MAX_MOUNTS {
            writeln!(many, "{id} 20 0:8 / /data/m{id} rw - tmpfs tmpfs rw").unwrap();
        }
        assert!(parse_mountinfo(many.as_bytes()).is_none());
    }

    fn make_over_depth(root: &Path) -> Result<()> {
        let mut deep = root.to_path_buf();
        for _ in 0..=MAX_DEPTH {
            deep.push("d");
            std::fs::create_dir(&deep)?;
        }
        Ok(())
    }

    #[test]
    fn ambiguous_native_paths_take_the_full_census() -> Result<()> {
        use crate::{
            DirectoryIdentityInspectionFailure, DirectoryIdentityInspectionSide, SafeRoot,
        };

        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let protected = base.join("protégé");
        std::fs::create_dir(&protected)?;
        make_over_depth(&protected)?;
        let selected = base.join("selected");
        std::fs::create_dir(&selected)?;
        let selected = SafeRoot::open(&selected)?;
        let protected = SafeRoot::open(&protected)?;
        assert_eq!(selected.inner.ext4_overlap_proof(&protected.inner)?, None);
        let error = selected.overlaps_for_approval(&protected).unwrap_err();
        let failure = error
            .downcast_ref::<DirectoryIdentityInspectionFailure>()
            .context("expected a typed error from the fallback census")?;
        assert_eq!(failure.side, DirectoryIdentityInspectionSide::Protected);
        assert!(failure.relative_path.is_some());
        Ok(())
    }

    #[test]
    #[ignore = "requires a supported full ext4 mount for the isolated temporary directory"]
    fn native_ext4_siblings_bypass_the_census_but_stale_and_overlapping_pins_do_not() -> Result<()>
    {
        use crate::{
            DirectoryIdentityInspectionFailure, DirectoryIdentityInspectionSide, SafeRoot,
        };

        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let selected_path = base.join("selected");
        let protected_path = base.join("protected");
        std::fs::create_dir_all(selected_path.join("child"))?;
        std::fs::create_dir(&protected_path)?;
        make_over_depth(&protected_path)?;
        let selected = SafeRoot::open(&selected_path)?;
        let child = SafeRoot::open(&selected_path.join("child"))?;
        let protected = SafeRoot::open(&protected_path)?;
        assert!(selected.overlaps_directory_identities(&protected).is_err());
        assert_eq!(
            selected.inner.ext4_overlap_proof(&protected.inner)?,
            Some(false)
        );
        assert!(!selected.overlaps_for_approval(&protected)?);
        assert!(!protected.overlaps_for_approval(&selected)?);
        assert!(selected.overlaps_for_approval(&child)?);
        assert!(child.overlaps_for_approval(&selected)?);
        assert!(selected.overlaps_for_approval(&selected)?);
        std::fs::rename(&selected_path, base.join("old-selected"))?;
        std::fs::create_dir(&selected_path)?;
        let error = selected.overlaps_for_approval(&protected).unwrap_err();
        let failure = error
            .downcast_ref::<DirectoryIdentityInspectionFailure>()
            .context("expected typed invalid selected pin")?;
        assert_eq!(failure.side, DirectoryIdentityInspectionSide::Selected);
        Ok(())
    }
}
