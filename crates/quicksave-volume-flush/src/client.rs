// SPDX-License-Identifier: GPL-3.0-only
use std::{
    fs::File,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PRIVILEGE_NOT_HELD, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
    System::{
        Pipes::{
            GetNamedPipeServerProcessId, GetNamedPipeServerSessionId, SetNamedPipeHandleState,
            WaitNamedPipeW, PIPE_READMODE_MESSAGE,
        },
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS_PROCESS, SERVICE_WIN32_OWN_PROCESS,
        },
    },
};

use crate::{
    flush_device, open_device, pipe, request, verify_device, wide, Filesystem, VolumeGuid,
    VolumeIdentity, ACK, RECEIVED,
};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Opens either the actual volume or the approved service for this exact GUID.
/// The caller continues to pin and recheck its own namespace and volume root.
/// No helper is started, elevated, or configured from the client process.
pub struct VolumeFlush(Backend);

enum Backend {
    Direct(File),
    Broker {
        guid: VolumeGuid,
        identity: VolumeIdentity,
    },
}

impl VolumeFlush {
    pub fn open(
        guid: VolumeGuid,
        filesystem: &str,
        expected_serial: u32,
        expected_native: u64,
    ) -> io::Result<Self> {
        let identity = VolumeIdentity {
            filesystem: Filesystem::from_name(filesystem)?,
            serial: expected_serial,
            native: expected_native,
        };
        match open_device(&guid) {
            Ok(device) => {
                verify_device(&device, identity)?;
                Ok(Self(Backend::Direct(device)))
            }
            Err(error) if privilege_denied(&error) => {
                Service::open(&guid)?.running_pid()?;
                Ok(Self(Backend::Broker { guid, identity }))
            }
            Err(error) => Err(error),
        }
    }

    pub fn flush(&self) -> io::Result<()> {
        match &self.0 {
            Backend::Direct(device) => flush_device(device),
            Backend::Broker { guid, identity } => broker_flush(guid, *identity),
        }
    }
}

fn privilege_denied(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD)
    )
}

struct Service(SC_HANDLE);

impl Service {
    fn from_handle(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn open(guid: &VolumeGuid) -> io::Result<Self> {
        let manager = Self::from_handle(unsafe {
            OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT)
        })?;
        let name = wide(&guid.service_name());
        Self::from_handle(unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) })
    }

    fn running_pid(&self) -> io::Result<u32> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        let queried = unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                ptr::from_mut(&mut status).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if queried == 0 {
            return Err(io::Error::last_os_error());
        }
        if status.dwCurrentState != SERVICE_RUNNING
            || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS
            || status.dwProcessId == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the approved dedicated volume flush service is not running",
            ));
        }
        Ok(status.dwProcessId)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn remaining(deadline: Instant) -> io::Result<u32> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(time.as_millis().max(1) as u32)
}

fn connect(guid: &VolumeGuid, deadline: Instant) -> io::Result<OwnedHandle> {
    let name = wide(&guid.pipe_name());
    loop {
        remaining(deadline)?;
        // Identification lets the service verify the caller SID, but cannot
        // delegate the client's credentials. GENERIC_WRITE would request the
        // pipe-instance creation bit; only specific data rights are needed.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_READ_DATA
                    | FILE_WRITE_DATA
                    | FILE_READ_ATTRIBUTES
                    | FILE_WRITE_ATTRIBUTES
                    | SYNCHRONIZE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            return Ok(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(error);
        }
        let timeout = remaining(deadline)?;
        if unsafe { WaitNamedPipeW(name.as_ptr(), timeout) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
}

fn confirm_server(pipe: &OwnedHandle, service: &Service, expected_pid: u32) -> io::Result<()> {
    let mut server = 0;
    let mut session = u32::MAX;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut session) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if session != 0 || server != expected_pid || service.running_pid()? != expected_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "volume flush pipe does not belong to the approved running service",
        ));
    }
    Ok(())
}

fn broker_flush(guid: &VolumeGuid, identity: VolumeIdentity) -> io::Result<()> {
    let deadline = Instant::now() + EXCHANGE_TIMEOUT;
    let service = Service::open(guid)?;
    let expected_pid = service.running_pid()?;
    let handle = connect(guid, deadline)?;
    confirm_server(&handle, &service, expected_pid)?;
    let raw = handle.as_raw_handle();
    set_message_reads(raw)?;
    pipe::write(raw, &request(identity), remaining(deadline)?, None)?;
    read_ack(raw, remaining(deadline)?)?;
    confirm_server(&handle, &service, expected_pid)?;
    pipe::write(raw, &RECEIVED, remaining(deadline)?, None)?;
    Ok(())
}

fn set_message_reads(raw: windows_sys::Win32::Foundation::HANDLE) -> io::Result<()> {
    if unsafe { SetNamedPipeHandleState(raw, &PIPE_READMODE_MESSAGE, ptr::null(), ptr::null()) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_ack(raw: windows_sys::Win32::Foundation::HANDLE, timeout_ms: u32) -> io::Result<()> {
    let mut response = [0; ACK.len() + 1];
    let n = pipe::read(raw, &mut response, timeout_ms, None)?;
    if response.get(..n) != Some(ACK.as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the volume flush service did not acknowledge this request",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_privilege_failures_permit_broker_fallback() {
        assert!(privilege_denied(&io::Error::from_raw_os_error(5)));
        assert!(privilege_denied(&io::Error::from_raw_os_error(1314)));
        assert!(!privilege_denied(&io::Error::from_raw_os_error(2)));
        assert!(!privilege_denied(&io::Error::from_raw_os_error(32)));
        assert!(!privilege_denied(&io::Error::from_raw_os_error(1117)));
    }

    #[cfg(feature = "service")]
    #[test]
    fn overlapped_pipe_requires_an_exact_ack_and_survives_a_read_timeout() -> io::Result<()> {
        use windows_sys::Win32::{
            Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
            System::{
                Pipes::{
                    CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_TYPE_MESSAGE,
                },
                Threading::CreateEventW,
            },
        };

        for (case, response) in [ACK.as_slice(), b"QSA1!".as_slice()]
            .into_iter()
            .enumerate()
        {
            // No SCM or elevated volume operations. This tests the actual kernel
            // message framing, access rights, and overlapped cancellation.
            let guid = VolumeGuid::parse(&format!(
                "{:08x}-b432-4401-8123-{case:012x}",
                std::process::id()
            ))?;
            let name = wide(&guid.pipe_name());
            let server = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    64,
                    64,
                    2000,
                    ptr::null(),
                )
            };
            if server.is_null() || server == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let server = unsafe { OwnedHandle::from_raw_handle(server) };
            let stop = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if stop.is_null() {
                return Err(io::Error::last_os_error());
            }
            let stop = unsafe { OwnedHandle::from_raw_handle(stop) };
            let client = connect(&guid, Instant::now() + Duration::from_secs(2))?;
            // ConnectNamedPipe also has to accept a client which connected first.
            pipe::connect(server.as_raw_handle(), stop.as_raw_handle())?;
            set_message_reads(client.as_raw_handle())?;
            assert_eq!(
                read_ack(client.as_raw_handle(), 15).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            pipe::write(server.as_raw_handle(), response, 2000, None)?;
            assert_eq!(read_ack(client.as_raw_handle(), 2000).is_ok(), case == 0);
        }
        Ok(())
    }

    #[test]
    fn missing_service_cannot_authorize_a_flush() {
        let guid = VolumeGuid::parse("00000000-0000-0000-0000-000000000000").unwrap();
        // No raw volume access and no service installation in this test.
        assert!(broker_flush(
            &guid,
            VolumeIdentity {
                filesystem: Filesystem::Ntfs,
                serial: 0,
                native: 0
            }
        )
        .is_err());
    }
}
