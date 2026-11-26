// SPDX-License-Identifier: GPL-3.0-only
//! Synchronous owners of bounded overlapped named-pipe exchanges.
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{ReadFile, WriteFile},
    System::{
        Threading::{CreateEventW, WaitForMultipleObjects},
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
};

#[cfg(feature = "service")]
pub(crate) fn connect(pipe: HANDLE, stop: HANDLE) -> io::Result<()> {
    use windows_sys::Win32::System::{Pipes::ConnectNamedPipe, Threading::INFINITE};

    // A client can connect before the server posts the overlapped Connect.
    perform(pipe, INFINITE, Some(stop), true, |overlapped| unsafe {
        ConnectNamedPipe(pipe, overlapped)
    })?;
    Ok(())
}

pub(crate) fn read(
    pipe: HANDLE,
    bytes: &mut [u8],
    timeout_ms: u32,
    stop: Option<HANDLE>,
) -> io::Result<usize> {
    let len = u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    perform(pipe, timeout_ms, stop, false, |overlapped| unsafe {
        ReadFile(pipe, bytes.as_mut_ptr(), len, ptr::null_mut(), overlapped)
    })
    .map(|count| count as usize)
}

pub(crate) fn write(
    pipe: HANDLE,
    bytes: &[u8],
    timeout_ms: u32,
    stop: Option<HANDLE>,
) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let written = perform(pipe, timeout_ms, stop, false, |overlapped| unsafe {
        WriteFile(pipe, bytes.as_ptr(), len, ptr::null_mut(), overlapped)
    })?;
    if written != len {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn perform(
    pipe: HANDLE,
    timeout_ms: u32,
    stop: Option<HANDLE>,
    accept_connected: bool,
    issue: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<u32> {
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    // Neither OVERLAPPED nor the caller's buffer may be moved or released
    // while the kernel owns the request. No timeout path drops either early.
    let mut overlapped = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..Default::default()
    };
    let mut count = 0;
    let overlapped = ptr::from_mut(&mut overlapped);
    if issue(overlapped) != 0 {
        if accept_connected || unsafe { GetOverlappedResult(pipe, overlapped, &mut count, 0) } != 0
        {
            return Ok(count);
        }
        return Err(io::Error::last_os_error());
    }
    let error = io::Error::last_os_error();
    if accept_connected && error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
        return Ok(0);
    }
    if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
        return Err(error);
    }
    let handles = [event.as_raw_handle(), stop.unwrap_or(ptr::null_mut())];
    let wait = unsafe {
        WaitForMultipleObjects(
            if stop.is_some() { 2 } else { 1 },
            handles.as_ptr(),
            0,
            timeout_ms,
        )
    };
    if wait == WAIT_OBJECT_0 {
        if unsafe { GetOverlappedResult(pipe, overlapped, &mut count, 0) } != 0 {
            return Ok(count);
        }
        return Err(io::Error::last_os_error());
    }
    let error = if stop.is_some() && wait == WAIT_OBJECT_0 + 1 {
        io::ErrorKind::Interrupted.into()
    } else if wait == WAIT_TIMEOUT {
        io::ErrorKind::TimedOut.into()
    } else if wait == WAIT_FAILED {
        io::Error::last_os_error()
    } else {
        io::Error::other("unexpected wait result on volume flush pipe")
    };
    // CancelIoEx may race completion. Wait for the kernel to relinquish the
    // request even if cancel reports it was already complete.
    unsafe {
        CancelIoEx(pipe, overlapped);
        GetOverlappedResult(pipe, overlapped, &mut count, 1);
    }
    Err(error)
}
