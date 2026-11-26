// SPDX-License-Identifier: GPL-3.0-only
//! Windows volume flush transport. Never transfers an elevated handle to a client.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod client;
#[cfg(windows)]
mod pipe;
#[cfg(all(windows, feature = "service"))]
pub mod service;

#[cfg(windows)]
pub use client::VolumeFlush;

use std::io;

/// A canonical local volume GUID, not a client-supplied filesystem path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeGuid([u8; 36]);

impl VolumeGuid {
    pub fn parse(id: &str) -> io::Result<Self> {
        let mut id: [u8; 36] = id.as_bytes().try_into().map_err(|_| invalid_volume())?;
        if id.iter().enumerate().any(|(i, byte)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *byte != b'-'
            } else {
                !byte.is_ascii_hexdigit()
            }
        }) {
            return Err(invalid_volume());
        }
        id.make_ascii_lowercase();
        Ok(Self(id))
    }

    pub fn parse_device_name(name: &str) -> io::Result<Self> {
        let id = name
            .strip_prefix(r"\\?\Volume{")
            .and_then(|rest| rest.strip_suffix('}'))
            .ok_or_else(invalid_volume)?;
        Self::parse(id)
    }

    fn id(&self) -> &str {
        // parse admits only ASCII hex and punctuation.
        std::str::from_utf8(&self.0).expect("ASCII volume GUID")
    }

    pub fn device_name(&self) -> String {
        format!(r"\\?\Volume{{{}}}", self.id())
    }

    pub fn root_name(&self) -> String {
        format!("{}\\", self.device_name())
    }

    pub fn service_name(&self) -> String {
        format!("QuickSaveVolumeFlush-{}", self.id())
    }

    pub fn pipe_name(&self) -> String {
        format!(r"\\.\pipe\QuickSave.VolumeFlush.v1.{}", self.id())
    }
}

fn invalid_volume() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected a canonical local volume GUID",
    )
}

#[cfg(windows)]
pub(crate) const ACK: [u8; 4] = *b"QSA1";
#[cfg(windows)]
pub(crate) const RECEIVED: [u8; 1] = [1];

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filesystem {
    Ntfs = 1,
    Refs = 2,
}

#[cfg(windows)]
impl Filesystem {
    fn from_name(name: &str) -> io::Result<Self> {
        match name {
            "NTFS" => Ok(Self::Ntfs),
            "ReFS" => Ok(Self::Refs),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "volume flush requires NTFS or ReFS",
            )),
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VolumeIdentity {
    filesystem: Filesystem,
    serial: u32,
    native: u64,
}

#[cfg(windows)]
const REQUEST_SIZE: usize = 17;

#[cfg(windows)]
fn request(identity: VolumeIdentity) -> [u8; REQUEST_SIZE] {
    let mut message = [0; REQUEST_SIZE];
    message[..4].copy_from_slice(b"QSF1");
    message[4] = identity.filesystem as u8;
    message[5..9].copy_from_slice(&identity.serial.to_le_bytes());
    message[9..].copy_from_slice(&identity.native.to_le_bytes());
    message
}

#[cfg(all(windows, feature = "service"))]
fn decode_request(message: &[u8]) -> Option<VolumeIdentity> {
    let &[b'Q', b'S', b'F', b'1', filesystem, ref fields @ ..] = message else {
        return None;
    };
    if message.len() != REQUEST_SIZE {
        return None;
    }
    Some(VolumeIdentity {
        filesystem: match filesystem {
            1 => Filesystem::Ntfs,
            2 => Filesystem::Refs,
            _ => return None,
        },
        serial: u32::from_le_bytes(fields[..4].try_into().ok()?),
        native: u64::from_le_bytes(fields[4..].try_into().ok()?),
    })
}

#[cfg(windows)]
pub(crate) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

#[cfg(windows)]
pub(crate) fn open_device(guid: &VolumeGuid) -> io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
    };
    let name = wide(&guid.device_name());
    // The only elevated open is a parsed local volume GUID with no path suffix.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_WRITE_THROUGH,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: CreateFileW returned a new successful handle.
        Ok(unsafe { std::fs::File::from_raw_handle(handle) })
    }
}

#[cfg(windows)]
fn verify_device(file: &std::fs::File, expected: VolumeIdentity) -> io::Result<()> {
    use std::{
        mem::{offset_of, size_of},
        os::windows::io::AsRawHandle,
        ptr,
    };
    use windows_sys::Win32::System::{
        Ioctl::{
            FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_REFS_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER,
            REFS_VOLUME_DATA_BUFFER,
        },
        IO::DeviceIoControl,
    };

    fn read<T: Default>(file: &std::fs::File, control: u32, minimum: usize) -> io::Result<T> {
        let mut data = T::default();
        let mut returned = 0;
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                control,
                ptr::null(),
                0,
                ptr::from_mut(&mut data).cast(),
                size_of::<T>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if (returned as usize) < minimum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated native volume identity",
            ));
        }
        Ok(data)
    }

    // Query the filesystem on the raw handle that receives the flush. A
    // pathname lookup or a matching low 32-bit serial alone is not enough.
    let actual = match expected.filesystem {
        Filesystem::Ntfs => {
            read::<NTFS_VOLUME_DATA_BUFFER>(
                file,
                FSCTL_GET_NTFS_VOLUME_DATA,
                offset_of!(NTFS_VOLUME_DATA_BUFFER, VolumeSerialNumber) + size_of::<i64>(),
            )?
            .VolumeSerialNumber
        }
        Filesystem::Refs => {
            read::<REFS_VOLUME_DATA_BUFFER>(
                file,
                FSCTL_GET_REFS_VOLUME_DATA,
                offset_of!(REFS_VOLUME_DATA_BUFFER, VolumeSerialNumber) + size_of::<i64>(),
            )?
            .VolumeSerialNumber
        }
    } as u64;
    if actual != expected.native {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native flush handle has a different volume identity",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn flush_device(file: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;

    if unsafe { FlushFileBuffers(file.as_raw_handle()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_names_round_trip_without_a_drive_or_path_selector() {
        let guid = VolumeGuid::parse("12345678-ABCD-4020-B000-123456789abc").unwrap();
        assert_eq!(
            guid.device_name(),
            r"\\?\Volume{12345678-abcd-4020-b000-123456789abc}"
        );
        assert_eq!(
            VolumeGuid::parse_device_name(&guid.device_name()).unwrap(),
            guid
        );
        assert_eq!(
            guid.service_name(),
            "QuickSaveVolumeFlush-12345678-abcd-4020-b000-123456789abc"
        );
        assert!(VolumeGuid::parse_device_name(&guid.root_name()).is_err());
        for path in [
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"C:\",
            r"\\server\pipe\name",
        ] {
            assert!(VolumeGuid::parse_device_name(path).is_err());
        }
        assert!(VolumeGuid::parse("12345678-abcd-4020-b000-123456789ab\0").is_err());
    }
}
