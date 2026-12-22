// SPDX-License-Identifier: GPL-3.0-only
// Adapted from quicksave-managed-api/native/quicksave-client/src/vault/windows.rs.
const SERVICE: &str = "com.quicksave.managed.recovery.v1";

use std::{ptr, slice};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, ERROR_NOT_FOUND, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0,
    },
    Security::Credentials::{
        CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_MAX_CREDENTIAL_BLOB_SIZE,
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    },
    System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
};
use zeroize::{Zeroize, Zeroizing};

type MasterKey = zeroize::Zeroizing<[u8; 32]>;
use anyhow::Error;

fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

fn target(slot: &str) -> Vec<u16> {
    wide(&format!("{SERVICE}:{slot}"))
}

struct Credential(*mut CREDENTIALW);

impl Drop for Credential {
    fn drop(&mut self) {
        // SAFETY: A successful CredReadW owns a writable allocation released with CredFree.
        // The API owns and bounds the credential blob within that allocation. No Rust reference
        // to the blob escapes load(), and this guard is its only owner.
        unsafe {
            let credential = &*self.0;
            if !credential.CredentialBlob.is_null()
                && credential.CredentialBlobSize <= CRED_MAX_CREDENTIAL_BLOB_SIZE
            {
                slice::from_raw_parts_mut(
                    credential.CredentialBlob,
                    credential.CredentialBlobSize as usize,
                )
                .zeroize();
            }
            CredFree(self.0.cast());
        }
    }
}

pub(super) fn load(slot: &str) -> Result<Option<MasterKey>, Error> {
    let name = target(slot);
    let mut found = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and stays live during the call; `found` is an out pointer.
    if unsafe { CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) } == 0 {
        // SAFETY: Inspect the calling thread's last error immediately after the failed call.
        return if unsafe { GetLastError() } == ERROR_NOT_FOUND {
            Ok(None)
        } else {
            Err(anyhow::anyhow!("Managed device vault unavailable"))
        };
    }
    if found.is_null() {
        return Err(anyhow::anyhow!("Managed device vault unavailable"));
    }
    let guard = Credential(found);
    // SAFETY: On success the CREDENTIALW and its non-null blob are valid until the guard drops.
    let key = unsafe {
        let credential = &*guard.0;
        if credential.CredentialBlobSize != 32
            || credential.CredentialBlob.is_null()
            || credential.Type != CRED_TYPE_GENERIC
            || credential.Persist != CRED_PERSIST_LOCAL_MACHINE
        {
            return Err(anyhow::anyhow!("Managed device vault unavailable"));
        }
        MasterKey::new(*credential.CredentialBlob.cast::<[u8; 32]>())
    };
    Ok(Some(key))
}

// Credential Manager has no create-only CredWriteW. Serialize read/create in this namespace
// across client processes and Windows sessions; never use a process-only mutex for this.
struct WriterLock(HANDLE);

impl WriterLock {
    fn acquire(slot: &str) -> Result<Self, Error> {
        let name = wide(&format!("Global\\{SERVICE}:write:{slot}"));
        // SAFETY: NUL-terminated name; default security descriptor, non-inheritable handle.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(anyhow::anyhow!("Managed device vault unavailable"));
        }
        // SAFETY: The handle is live. An abandoned mutex grants ownership; re-read the slot.
        match unsafe { WaitForSingleObject(handle, 5_000) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(handle)),
            _ => {
                // SAFETY: The handle is still ours, but we did not acquire the mutex.
                unsafe { CloseHandle(handle) };
                Err(anyhow::anyhow!("Managed device vault unavailable"))
            }
        }
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // SAFETY: This private guard is dropped on the acquiring thread, before any await.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

pub(super) fn create_if_missing(slot: &str, master: &[u8; 32]) -> Result<(), Error> {
    let _guard = WriterLock::acquire(slot)?;
    if load(slot)?.is_some() {
        return Ok(());
    }
    let mut name = target(slot);
    let mut user = wide(SERVICE);
    let mut bytes = Zeroizing::new(*master);
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        UserName: user.as_mut_ptr(),
        CredentialBlobSize: 32,
        CredentialBlob: bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..CREDENTIALW::default()
    };
    // SAFETY: All pointers in credential refer to live, appropriately sized buffers throughout
    // the synchronous call. LOCAL_MACHINE means this Windows user's store on this machine only.
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(anyhow::anyhow!("Managed device vault unavailable"));
    }
    Ok(())
}
