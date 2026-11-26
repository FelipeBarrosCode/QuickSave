// SPDX-License-Identifier: GPL-3.0-only
//! SCM-side broker for one configured local volume and one configured user.

use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use windows_sys::Win32::{
    Foundation::{
        LocalFree, ERROR_BROKEN_PIPE, ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE,
        ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED,
        ERROR_SERVICE_NOT_ACTIVE, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_FAILED,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
            SDDL_REVISION_1,
        },
        EqualSid, GetTokenInformation, RevertToSelf, TokenUser, SECURITY_ATTRIBUTES,
        SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        GetDriveTypeW, GetVolumeInformationW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        PIPE_ACCESS_DUPLEX, SYNCHRONIZE,
    },
    System::{
        Pipes::{
            CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
            PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        },
        Services::{
            RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
            SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STOP,
            SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
            SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        },
        Threading::{
            CreateEventW, GetCurrentThread, OpenThreadToken, SetEvent, WaitForSingleObject,
        },
        WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
    },
};

use crate::{
    decode_request, flush_device, open_device, pipe, verify_device, wide, Filesystem, VolumeGuid,
    ACK, RECEIVED, REQUEST_SIZE,
};

const IO_TIMEOUT_MS: u32 = 2_000;
const CLIENT_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

struct Config {
    guid: VolumeGuid,
    user_sid: String,
}

struct Dispatch {
    config: Option<Config>,
    control: Option<Control>,
    result: Option<io::Result<()>>,
}

struct Control {
    status: Status,
    stop: Arc<OwnedHandle>,
    stop_report: Option<io::Result<()>>,
}

// Callbacks have no borrowed context. Removing Control under this lock disarms
// the handler before the last stop-event reference or the SCM status is released.
static DISPATCH: Mutex<Option<Dispatch>> = Mutex::new(None);

fn dispatch() -> MutexGuard<'static, Option<Dispatch>> {
    DISPATCH.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Connect a dedicated service process to the SCM. Returns after the service stops.
/// The SID must be a canonical local/domain account SID or Entra account SID.
/// If shutdown cannot be signaled or reported, the dedicated process exits.
pub fn run(guid: VolumeGuid, user_sid: &str) -> io::Result<()> {
    if !supported_sid(user_sid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported or non-canonical volume flush user SID",
        ));
    }
    let mut name = wide(&guid.service_name());
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    {
        let mut slot = dispatch();
        if slot.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "volume flush service already dispatching",
            ));
        }
        *slot = Some(Dispatch {
            config: Some(Config {
                guid,
                user_sid: user_sid.to_owned(),
            }),
            control: None,
            result: None,
        });
    }

    // SCM owns the dispatch loop; the terminated table and its name outlive it.
    let dispatched = win(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) });
    let finished = dispatch().take();
    dispatched?;
    finished.and_then(|entry| entry.result).unwrap_or_else(|| {
        Err(io::Error::from_raw_os_error(
            ERROR_SERVICE_NOT_ACTIVE as i32,
        ))
    })
}

#[derive(Clone, Copy)]
struct Status(SERVICE_STATUS_HANDLE);

// SCM status handles are opaque and SetServiceStatus can be called from either
// SCM callback thread. The dispatch lock serializes transitions once armed.
unsafe impl Send for Status {}

impl Status {
    fn report(self, state: u32, error: u32) -> io::Result<()> {
        let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP
            } else {
                0
            },
            dwWin32ExitCode: error,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: u32::from(pending),
            dwWaitHint: if pending { 30_000 } else { 0 },
        };
        win(unsafe { SetServiceStatus(self.0, &status) })
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let config = dispatch().as_mut().and_then(|entry| entry.config.take());
    let Some(config) = config else { return };
    // The SCM's start parameters cannot alter either configured identity.
    let name = wide(&config.guid.service_name());
    let status = Status(unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), ptr::null())
    });
    if status.0.is_null() {
        // Without registration we cannot report STOPPED to end dispatch.
        exit_service(io::Error::last_os_error());
    }
    let result = status
        .report(SERVICE_START_PENDING, NO_ERROR)
        .and_then(|()| run_pipe(&config, status));

    let mut slot = dispatch();
    if let Some(entry) = slot.as_mut() {
        let stop_report = entry
            .control
            .take()
            .and_then(|control| control.stop_report)
            .unwrap_or(Ok(()));
        let result = result.and(stop_report);
        let exit_code = result.as_ref().err().map_or(NO_ERROR, win32_error);
        // The pipe is closed and the handler is disarmed. Publish the outcome
        // before STOPPED, which allows the dispatcher to return immediately.
        entry.result = Some(result);
        if let Err(error) = status.report(SERVICE_STOPPED, exit_code) {
            exit_service(error);
        }
    }
}

unsafe extern "system" fn control_handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        SERVICE_CONTROL_STOP => {
            let mut slot = dispatch();
            let Some(entry) = slot.as_mut().and_then(|entry| entry.control.as_mut()) else {
                return ERROR_SERVICE_NOT_ACTIVE;
            };
            if entry.stop_report.is_none() {
                if unsafe { SetEvent(entry.stop.as_raw_handle()) } == 0 {
                    exit_service(io::Error::last_os_error());
                }
                // An already-started synchronous volume flush cannot be cancelled
                // here; signal the worker and tell the SCM it is stopping.
                entry.stop_report = Some(entry.status.report(SERVICE_STOP_PENDING, NO_ERROR));
            }
            entry
                .stop_report
                .as_ref()
                .and_then(|result| result.as_ref().err())
                .map_or(NO_ERROR, win32_error)
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn run_pipe(config: &Config, status: Status) -> io::Result<()> {
    let root = wide(&config.guid.root_name());
    volume_format(&root)?;
    let sid = LocalAllocation::new(|out| unsafe {
        ConvertStringSidToSidW(wide(&config.user_sid).as_ptr(), out)
    })?;
    let stop = Arc::new(owned_handle(unsafe {
        CreateEventW(ptr::null(), 1, 0, ptr::null())
    })?);
    let server = create_pipe(config)?;
    {
        let mut slot = dispatch();
        let entry = slot
            .as_mut()
            .ok_or_else(|| io::Error::from_raw_os_error(ERROR_SERVICE_NOT_ACTIVE as i32))?;
        entry.control = Some(Control {
            status,
            stop: Arc::clone(&stop),
            stop_report: None,
        });
        status.report(SERVICE_RUNNING, NO_ERROR)?;
    }
    let server = server.as_raw_handle();
    let stop = stop.as_raw_handle();
    while !stopping(stop)? {
        match pipe::connect(server, stop) {
            Ok(()) => {
                let exchange = serve_client(config, &root, sid.0, server, stop);
                let _ = exchange.and(disconnect(server))?;
            }
            Err(_) if stopping(stop)? => break,
            Err(error) if client_disconnected(&error) => disconnect(server)?,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn create_pipe(config: &Config) -> io::Result<OwnedHandle> {
    let name = wide(&config.guid.pipe_name());
    let sddl = wide(&pipe_sddl(&config.user_sid));
    let descriptor = LocalAllocation::new(|out| unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            out,
            ptr::null_mut(),
        )
    })?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    owned_handle(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64,
            64,
            IO_TIMEOUT_MS,
            &attributes,
        )
    })
}

fn serve_client(
    config: &Config,
    root: &[u16],
    sid: *mut c_void,
    server: HANDLE,
    stop: HANDLE,
) -> io::Result<Option<()>> {
    let mut message = [0; REQUEST_SIZE + 1];
    let Some(n) = client_io(
        pipe::read(server, &mut message, IO_TIMEOUT_MS, Some(stop)),
        stop,
    )?
    else {
        return Ok(None);
    };
    let Some(identity) = message.get(..n).and_then(decode_request) else {
        return Ok(None);
    };
    if !authenticate(server, sid)? || stopping(stop)? {
        return Ok(None);
    }

    // No request bytes are used to open a handle. Correlate the caller's
    // pinned identity to the configured root and to the raw device being
    // flushed, not just a drive name or the low 32-bit filesystem serial.
    let expected_format = (identity.filesystem, identity.serial);
    if volume_format(root).ok() != Some(expected_format) || stopping(stop)? {
        return Ok(None);
    }
    let flushed = open_device(&config.guid).and_then(|device| {
        verify_device(&device, identity)?;
        if stopping(stop)? {
            return Err(io::ErrorKind::Interrupted.into());
        }
        flush_device(&device)
    });
    if flushed.is_err() || stopping(stop)? || volume_format(root).ok() != Some(expected_format) {
        // A request-local storage failure sends no ACK; a later request may
        // succeed after media recovery without restarting the service.
        return Ok(None);
    }

    if client_io(pipe::write(server, &ACK, IO_TIMEOUT_MS, Some(stop)), stop)?.is_none() {
        return Ok(None);
    }
    // Do not flush the pipe: a peer can stall that indefinitely. The receipt
    // confirms consumption of ACK; an invalid receipt also ends the connection.
    let mut receipt = [0; 2];
    let Some(n) = client_io(
        pipe::read(server, &mut receipt, IO_TIMEOUT_MS, Some(stop)),
        stop,
    )?
    else {
        return Ok(None);
    };
    Ok((receipt.get(..n) == Some(RECEIVED.as_slice())).then_some(()))
}

fn authenticate(server: HANDLE, expected: *mut c_void) -> io::Result<bool> {
    // The pipe identifies the security context of the last message read. Open
    // the thread token as the service so SecurityIdentification is sufficient.
    if unsafe { ImpersonateNamedPipeClient(server) } == 0 {
        return Ok(false);
    }
    let mut token = ptr::null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    if unsafe { RevertToSelf() } == 0 {
        // Win32 requires termination rather than continuing as the client.
        std::process::abort();
    }
    if opened == 0 {
        return Ok(false);
    }
    let token = owned_handle(token)?;

    #[repr(C)]
    struct UserBuffer {
        user: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut user = UserBuffer {
        user: TOKEN_USER::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut returned = 0;
    win(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::from_mut(&mut user).cast(),
            std::mem::size_of::<UserBuffer>() as u32,
            &mut returned,
        )
    })?;
    // A matching SID as a group in the pipe DACL is not sufficient.
    Ok(!user.user.User.Sid.is_null() && unsafe { EqualSid(user.user.User.Sid, expected) } != 0)
}

fn volume_format(root: &[u16]) -> io::Result<(Filesystem, u32)> {
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE
    ) {
        return Err(io::Error::from_raw_os_error(ERROR_NOT_SUPPORTED as i32));
    }
    let mut serial = 0;
    let mut name = [0; 32];
    win(unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            ptr::null_mut(),
            0,
            &mut serial,
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    })?;
    let filesystem = filesystem(&name)
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_NOT_SUPPORTED as i32))?;
    Ok((filesystem, serial))
}

fn filesystem(name: &[u16]) -> Option<Filesystem> {
    let end = name.iter().position(|&word| word == 0)?;
    let words = &name[..end];
    if words.iter().copied().eq("NTFS".encode_utf16()) {
        Some(Filesystem::Ntfs)
    } else if words.iter().copied().eq("ReFS".encode_utf16()) {
        Some(Filesystem::Refs)
    } else {
        None
    }
}

fn supported_sid(sid: &str) -> bool {
    fn component(text: &str) -> Option<u32> {
        if text.is_empty()
            || (text.len() > 1 && text.starts_with('0'))
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        text.parse().ok()
    }

    let (rest, account) = if let Some(rest) = sid.strip_prefix("S-1-5-21-") {
        (rest, true)
    } else if let Some(rest) = sid.strip_prefix("S-1-12-1-") {
        (rest, false)
    } else {
        return false;
    };
    // Bound parsing by the largest canonical four-u32 suffix.
    if rest.len() > 43 {
        return false;
    }
    let mut parts = rest.split('-');
    let (Some(a), Some(b), Some(c), Some(d)) = (
        parts.next().and_then(component),
        parts.next().and_then(component),
        parts.next().and_then(component),
        parts.next().and_then(component),
    ) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if account {
        // Allow the built-in Administrator user, but not reserved group RIDs.
        (a | b | c) != 0 && (d == 500 || d >= 1000)
    } else {
        (a | b | c | d) != 0
    }
}

fn pipe_sddl(sid: &str) -> String {
    // The client gets data rights, not GENERIC_WRITE (which includes the
    // overlapping FILE_APPEND_DATA / FILE_CREATE_PIPE_INSTANCE bit).
    format!("O:SYD:P(A;;GA;;;SY)(A;;0x{CLIENT_ACCESS:08x};;;{sid})S:(ML;;NW;;;ME)")
}

fn client_disconnected(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
    ) || error.kind() == io::ErrorKind::BrokenPipe
}

fn client_io<T>(result: io::Result<T>, stop: HANDLE) -> io::Result<Option<T>> {
    if stopping(stop)? {
        return Ok(None);
    }
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if client_disconnected(&error)
                || error.raw_os_error() == Some(ERROR_MORE_DATA as i32)
                || matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::InvalidData
                ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn disconnect(server: HANDLE) -> io::Result<()> {
    match win(unsafe { DisconnectNamedPipe(server) }) {
        Err(error) if client_disconnected(&error) => Ok(()),
        result => result,
    }
}

fn stopping(stop: HANDLE) -> io::Result<bool> {
    match unsafe { WaitForSingleObject(stop, 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        _ => Err(io::Error::from_raw_os_error(ERROR_GEN_FAILURE as i32)),
    }
}

fn win(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn win32_error(error: &io::Error) -> u32 {
    error
        .raw_os_error()
        .filter(|&code| code != 0)
        .map_or(ERROR_GEN_FAILURE, |code| code as u32)
}

fn exit_service(error: io::Error) -> ! {
    std::process::exit(win32_error(&error) as i32)
}

fn owned_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // Each caller supplies a newly created or opened, owned Win32 handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

struct LocalAllocation(*mut c_void);

impl LocalAllocation {
    fn new(allocate: impl FnOnce(*mut *mut c_void) -> i32) -> io::Result<Self> {
        let mut allocation = ptr::null_mut();
        win(allocate(&mut allocation))?;
        Ok(Self(allocation))
    }
}

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permits_only_canonical_account_sid_forms() {
        for sid in [
            "S-1-5-21-1-2-3-1000",
            "S-1-5-21-1-2-3-500",
            "S-1-12-1-4294967295-0-3-4",
        ] {
            assert!(supported_sid(sid), "{sid}");
        }
        for sid in [
            "SY",
            "S-1-1-0",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-512",
            "S-1-5-21-1-2-3-999",
            "S-1-5-21-0-0-0-1000",
            "S-1-12-1-0-0-0-0",
            "s-1-5-21-1-2-3-1000",
            "S-1-5-21-01-2-3-1000",
            "S-1-5-21-+1-2-3-1000",
            "S-1-5-21-4294967296-2-3-1000",
            "S-1-5-21-1-2-3",
            "S-1-12-1-1-2-3-4-5",
            "S-1-5-21-1-2-3-1000\0",
            "S-1-5-21-1-2-3-1000)(A;;GA;;;WD",
        ] {
            assert!(!supported_sid(sid), "{sid:?}");
        }
    }

    #[test]
    fn descriptor_gives_client_only_exact_rights() {
        assert_eq!(
            pipe_sddl("S-1-5-21-1-2-3-1000"),
            "O:SYD:P(A;;GA;;;SY)(A;;0x00100183;;;S-1-5-21-1-2-3-1000)S:(ML;;NW;;;ME)"
        );
    }

    #[test]
    fn request_must_be_one_exact_message() {
        let identity = crate::VolumeIdentity {
            filesystem: Filesystem::Refs,
            serial: u32::MAX,
            native: 0xfedc_ba98_7654_3210,
        };
        let message = crate::request(identity);
        assert_eq!(decode_request(&message), Some(identity));
        assert_eq!(decode_request(&message[..REQUEST_SIZE - 1]), None);
        assert_eq!(decode_request(&[message.as_slice(), &[0]].concat()), None);
        let mut invalid = message;
        invalid[4] = 0;
        assert_eq!(decode_request(&invalid), None);
        invalid = message;
        invalid[3] = b'2';
        assert_eq!(decode_request(&invalid), None);
    }

    #[test]
    fn native_filesystem_name_must_be_supported_and_terminated() {
        assert_eq!(filesystem(&wide("NTFS")), Some(Filesystem::Ntfs));
        assert_eq!(filesystem(&wide("ReFS")), Some(Filesystem::Refs));
        assert_eq!(filesystem(&wide("exFAT")), None);
        assert_eq!(filesystem(&wide("NTFSx")), None);
        assert_eq!(filesystem(&[78, 84, 70, 83]), None);
    }
}
