// SPDX-License-Identifier: GPL-3.0-only
//! Exact user-only ACL inheritance for app-owned rclone config replacements.
//! Snapshot's original strict private ACL remains the first accepted policy.
//! No source/import ACL, provider authority, or general filesystem policy changes.
use noland_snapshot::{NativeEntryKind, WindowsMetadata};
use noland_state_core::{Result, StateError};
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Write},
    mem::{offset_of, size_of},
    os::windows::io::AsRawHandle,
    ptr,
};
type Handle = *mut c_void;

#[repr(C)]
struct TokenUser {
    sid: Handle,
    attributes: u32,
}
#[repr(C)]
struct Acl {
    revision: u8,
    reserved: u8,
    size: u16,
    count: u16,
    reserved2: u16,
}
#[repr(C)]
struct AllowedAce {
    kind: u8,
    flags: u8,
    size: u16,
    mask: u32,
    sid: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LocalFree(memory: Handle) -> Handle;
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenThreadToken(thread: Handle, access: u32, self_open: i32, token: *mut Handle) -> i32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: i32,
        info: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn GetKernelObjectSecurity(
        file: Handle,
        info: u32,
        descriptor: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn SetKernelObjectSecurity(file: Handle, info: u32, descriptor: *const c_void) -> i32;
    fn IsValidSecurityDescriptor(descriptor: *const c_void) -> i32;
    fn GetSecurityDescriptorOwner(
        descriptor: *const c_void,
        owner: *mut Handle,
        defaulted: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorControl(
        descriptor: *const c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *const c_void,
        present: *mut i32,
        acl: *mut *mut Acl,
        defaulted: *mut i32,
    ) -> i32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> i32;
    fn IsValidSid(sid: Handle) -> i32;
    fn EqualSid(left: Handle, right: Handle) -> i32;
    fn GetLengthSid(sid: Handle) -> u32;
    fn ConvertSidToStringSidW(sid: Handle, output: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut Handle,
        size: *mut u32,
    ) -> i32;
}
fn denied() -> StateError {
    StateError::UnsafePath("credential ACL is not the exact current-user-only native policy".into())
}
fn check(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(denied())
    }
}
fn win(status: i32) -> Result<()> {
    if status == 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}
struct Token(Handle);
impl Drop for Token {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
struct Local(Handle);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}
struct User {
    _storage: Vec<u64>,
    sid: Handle,
}
impl User {
    fn current() -> Result<Self> {
        let mut token = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), 8, 1, &mut token) } == 0 {
            check(io::Error::last_os_error().raw_os_error() == Some(1008))?;
            win(unsafe { OpenProcessToken(GetCurrentProcess(), 8, &mut token) })?;
        }
        let token = Token(token);
        let mut needed = 0;
        let status = unsafe { GetTokenInformation(token.0, 1, ptr::null_mut(), 0, &mut needed) };
        check(
            status == 0
                && io::Error::last_os_error().raw_os_error() == Some(122)
                && (size_of::<TokenUser>() as u32..=65536).contains(&needed),
        )?;
        let mut storage = vec![0u64; (needed as usize).div_ceil(8)];
        win(unsafe {
            GetTokenInformation(token.0, 1, storage.as_mut_ptr().cast(), needed, &mut needed)
        })?;
        let sid = unsafe { (*storage.as_ptr().cast::<TokenUser>()).sid };
        check(
            !sid.is_null()
                && unsafe { IsValidSid(sid) } != 0
                && (8..=68).contains(&unsafe { GetLengthSid(sid) }),
        )?;
        Ok(Self {
            _storage: storage,
            sid,
        })
    }
}

fn log_verify_failure(
    mut output: impl Write,
    directory: bool,
    check: &'static str,
    ace_flags: Option<u8>,
    error: &StateError,
) -> io::Result<()> {
    let (reason, code) = match error {
        StateError::Io(error) => ("os_error", error.raw_os_error().unwrap_or(0)),
        StateError::UnsafePath(_) => ("policy_rejected", 0),
        _ => ("check_failed", 0),
    };
    let object = if directory {
        "session_directory"
    } else {
        "file"
    };
    write!(output,
        "[QuickSave credential ACL] object={object} check={check} outcome=failed reason={reason} os_code={code}")?;
    if let Some(flags) = ace_flags {
        write!(output, " ace_flags={flags}")?;
    }
    writeln!(output)
}

pub(crate) fn verify(file: &File, directory: bool) -> Result<()> {
    // Only static check names and numeric OS error codes cross the log boundary.
    // Keep exactly the same checks and return the original error to the caller.
    let mut stage = "filesystem";
    let mut ace_flags = None;
    let result = verify_inner(file, directory, &mut stage, &mut ace_flags);
    if let Err(error) = &result {
        let _ = log_verify_failure(io::stderr().lock(), directory, stage, ace_flags, error);
    }
    result
}

fn verify_inner(
    file: &File,
    directory: bool,
    stage: &mut &'static str,
    ace_flags: &mut Option<u8>,
) -> Result<()> {
    super::native_windows::verify_filesystem(file)?;
    *stage = "file_metadata";
    let before = WindowsMetadata::from_file(file)?;
    *stage = "entry_kind";
    check(
        before.kind
            == if directory {
                NativeEntryKind::Directory
            } else {
                NativeEntryKind::File
            },
    )?;
    *stage = "link_count";
    check(directory || before.number_of_links == 1)?;
    *stage = "current_user";
    let user = User::current()?;
    *stage = "descriptor_size";
    let mut needed = 0;
    let status = unsafe {
        GetKernelObjectSecurity(file.as_raw_handle(), 1 | 4, ptr::null_mut(), 0, &mut needed)
    };
    check(
        status == 0
            && io::Error::last_os_error().raw_os_error() == Some(122)
            && (20..=65536).contains(&needed),
    )?;
    let mut storage = vec![0u64; (needed as usize).div_ceil(8)];
    let descriptor = storage.as_mut_ptr().cast();
    *stage = "descriptor_read";
    win(unsafe {
        GetKernelObjectSecurity(file.as_raw_handle(), 1 | 4, descriptor, needed, &mut needed)
    })?;
    *stage = "descriptor_validity";
    check(unsafe { IsValidSecurityDescriptor(descriptor) } != 0)?;
    let mut owner = ptr::null_mut();
    let mut defaulted = 0;
    let mut control = 0;
    let mut revision = 0;
    let mut present = 0;
    let mut acl = ptr::null_mut();
    *stage = "owner_read";
    win(unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) })?;
    *stage = "control_read";
    win(unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) })?;
    *stage = "dacl_read";
    win(unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) })?;
    *stage = "owner_match";
    check(
        !owner.is_null()
            && unsafe { IsValidSid(owner) } != 0
            && unsafe { EqualSid(owner, user.sid) } != 0,
    )?;
    *stage = "dacl_present";
    check(present != 0 && defaulted == 0 && !acl.is_null())?;
    let header = unsafe { &*acl };
    *stage = "dacl_layout";
    check(header.revision == 2 && header.count == if directory { 2 } else { 1 })?;
    // Directory: protected normal user ACE + file-only/inherit-only user ACE.
    // Rclone replacement: exactly its one inherited user ACE, no other grant.
    *stage = "dacl_protection";
    check(if directory {
        control & 4096 != 0
    } else {
        control & 4096 == 0
    })?;
    let mut flags_seen = 0u32;
    for index in 0..header.count as u32 {
        let mut raw = ptr::null_mut();
        *stage = "ace_read";
        win(unsafe { GetAce(acl, index, &mut raw) })?;
        check(!raw.is_null())?;
        let ace = unsafe { &*raw.cast::<AllowedAce>() };
        *stage = "ace_kind_mask_size";
        check(
            ace.kind == 0 && ace.mask == 0x1f01ff && ace.size as usize >= size_of::<AllowedAce>(),
        )?;
        *stage = "ace_inheritance";
        *ace_flags = Some(ace.flags);
        let bit = match (directory, ace.flags) {
            (true, 0) => 1,
            (true, 9) => 2,   // OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE
            (false, 16) => 4, // INHERITED_ACE, file-effective user-only ACE
            _ => return Err(denied()),
        };
        check(flags_seen & bit == 0)?;
        flags_seen |= bit;
        *ace_flags = None;
        let sid = ptr::addr_of!(ace.sid).cast_mut().cast();
        *stage = "ace_principal";
        check(
            unsafe { IsValidSid(sid) } != 0
                && unsafe { EqualSid(sid, user.sid) } != 0
                && offset_of!(AllowedAce, sid) + unsafe { GetLengthSid(sid) } as usize
                    == ace.size as usize,
        )?;
    }
    *stage = "ace_set";
    check(flags_seen == if directory { 3 } else { 4 })?;
    *stage = "file_changed";
    check(before.same_file_state(&WindowsMetadata::from_file(file)?))
}

/// Only a newly created strict Snapshot-private directory can opt into this
/// policy. It grants no new principal access and does not repair source data.
pub(crate) fn enable_config_inheritance(directory: &File) -> Result<()> {
    noland_snapshot::native_metadata::verify_private_directory(directory)?;
    let expected = WindowsMetadata::from_file(directory)?.identity;
    let user = User::current()?;
    let mut sid = ptr::null_mut();
    win(unsafe { ConvertSidToStringSidW(user.sid, &mut sid) })?;
    let memory = Local(sid.cast());
    let mut length = 0;
    while length < 184 && unsafe { *sid.add(length) } != 0 {
        length += 1;
    }
    check(length < 184)?;
    let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(sid, length) })
        .map_err(|_| denied())?;
    drop(memory);
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})(A;OIIO;FA;;;{sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut raw = ptr::null_mut();
    let mut size = 0;
    win(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut raw, &mut size)
    })?;
    let descriptor = Local(raw);
    check((20..=65536).contains(&size) && unsafe { IsValidSecurityDescriptor(descriptor.0) } != 0)?;
    let control = super::native_windows::directory_acl_control(directory)?;
    win(unsafe {
        SetKernelObjectSecurity(control.as_raw_handle(), 4 | 0x8000_0000, descriptor.0)
    })?;
    check(WindowsMetadata::from_file(&control)?.identity == expected)?;
    verify(&control, true)?;
    noland_snapshot::native_metadata::flush_directory(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    struct AclFixture(PathBuf);

    impl AclFixture {
        fn new() -> io::Result<Self> {
            let root = std::env::temp_dir()
                .join(format!("quicksave-acl-fixture-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&root)?;
            Ok(Self(root))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for AclFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn acl_diagnostics_do_not_format_private_error_bodies() {
        let mut output = Vec::new();
        log_verify_failure(
            &mut output,
            false,
            "owner_match",
            None,
            &StateError::UnsafePath("synthetic-private-path-and-token".into()),
        )
        .unwrap();
        log_verify_failure(
            &mut output,
            true,
            "descriptor_read",
            None,
            &StateError::Io(io::Error::from_raw_os_error(5)),
        )
        .unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), concat!(
            "[QuickSave credential ACL] object=file check=owner_match outcome=failed reason=policy_rejected os_code=0\n",
            "[QuickSave credential ACL] object=session_directory check=descriptor_read outcome=failed reason=os_error os_code=5\n",
        ));
    }

    #[test]
    fn file_alias_rejection_reports_the_link_check() -> Result<()> {
        let temp = AclFixture::new()?;
        let path = temp.path().join("synthetic-config");
        std::fs::write(&path, b"fixture")?;
        std::fs::hard_link(&path, temp.path().join("alias"))?;
        let file = File::open(&path)?;
        let mut stage = "filesystem";
        assert!(matches!(
            verify_inner(&file, false, &mut stage, &mut None),
            Err(StateError::UnsafePath(_))
        ));
        assert_eq!(stage, "link_count");
        Ok(())
    }

    #[test]
    #[ignore = "requires the packaged Windows rclone executable and a native private temp directory"]
    fn local_rclone_rewrite_uses_an_accepted_config_acl() -> Result<()> {
        use crate::native_fs;
        use std::process::{Command, Stdio};
        let exe = PathBuf::from(
            std::env::var_os("QUICKSAVE_TEST_RCLONE_EXE")
                .expect("set an absolute path to the verified packaged helper"),
        );
        assert!(exe.is_absolute() && exe.is_file());
        let temp = AclFixture::new()?;
        let session = temp.path().join("session");
        native_fs::create_private_directory(&session)?;
        let directory = native_fs::directory_handle(&session)?;
        enable_config_inheritance(&directory)?;
        let config = session.join("rclone.conf");
        {
            // Use the same explicit private-file creation as the real session.
            let mut file = noland_snapshot::SourcePath::new(&config)?.open_partial_private(true)?;
            file.write_all(b"[first_fixture]\ntype = local\n")?;
            file.sync_all()?;
        }
        native_fs::verify_private_file(&File::open(&config)?)
            .expect("initial private config must pass before starting rclone");
        let status = Command::new(exe)
            .env_clear()
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").expect("Windows system root"),
            )
            .args(["config", "create", "second_fixture", "local", "--config"])
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        assert!(status.success(), "local-only config rewrite failed");
        native_fs::verify_private_file(&File::open(&config)?)
            .expect("config ACL after the packaged rclone rewrite");
        let rewritten = std::fs::read_to_string(config)?;
        assert!(rewritten.contains("[second_fixture]"));
        Ok(())
    }
}
