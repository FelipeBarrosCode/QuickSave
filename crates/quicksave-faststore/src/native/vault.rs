// SPDX-License-Identifier: GPL-3.0-only
//! No Land quicksave_account.rs and secure_store.rs, narrowed to two QuickSave
//! entries. No shared document, cache, legacy import or alternate service.
use super::reconnect_error;
use crate::{protocol::valid_refresh_token, Binding};
use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const SERVICE: &str = "quicksave.faststore.staging";
const INSTALLATION_ID: &str = "installation-id";
const REFRESH_TOKEN: &str = "refresh-token";

// Keep the token and its expected identity in one item. A stale profile must
// not consume another account's refresh token, even on the first call after boot.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Stored {
    #[zeroize(skip)]
    binding: Binding,
    refresh_token: String,
}

trait Backend {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>>;
    fn write(&self, account: &str, value: &str) -> Result<()>;
    fn delete(&self, account: &str, required: bool) -> Result<()>;
}

struct OsBackend;

fn storage_error() -> anyhow::Error {
    anyhow!("Could not access the FastStore credentials.")
}

fn entry(account: &str) -> Result<keyring::Entry> {
    let service = crate::mac_staging_profile().map_or(SERVICE, |p| p.faststore_service.as_str());
    keyring::Entry::new(service, account).map_err(|_| storage_error())
}

impl Backend for OsBackend {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>> {
        match entry(account)?.get_password() {
            Ok(value) => {
                let value = Zeroizing::new(value);
                ensure!(value.len() <= 2048, "Invalid FastStore vault entry.");
                Ok(Some(value))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(storage_error()),
        }
    }

    fn write(&self, account: &str, value: &str) -> Result<()> {
        entry(account)?
            .set_password(value)
            .map_err(|_| storage_error())
    }

    fn delete(&self, account: &str, required: bool) -> Result<()> {
        match entry(account)?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) if !required => Ok(()),
            Err(_) => Err(storage_error()),
        }
    }
}

struct Vault<B>(B);

impl<B: Backend> Vault<B> {
    fn put(&self, account: &str, value: &str) -> Result<()> {
        self.0.write(account, value)?;
        let verified = self.0.read(account)?;
        ensure!(
            verified.as_deref().map(String::as_str) == Some(value),
            "FastStore vault failed read-back verification."
        );
        Ok(())
    }

    fn installation_id(&self) -> Result<Zeroizing<String>> {
        if let Some(id) = self.0.read(INSTALLATION_ID)? {
            ensure!(
                Uuid::parse_str(&id).is_ok(),
                "Invalid QuickSave installation ID for FastStore."
            );
            return Ok(id);
        }
        let id = Zeroizing::new(Uuid::new_v4().to_string());
        self.put(INSTALLATION_ID, &id)?;
        Ok(id)
    }

    fn clear(&self, required: bool) -> Result<()> {
        self.0.delete(REFRESH_TOKEN, required)?;
        ensure!(
            self.0.read(REFRESH_TOKEN)?.is_none(),
            "Could not verify FastStore sign-out."
        );
        Ok(())
    }

    fn take(&self, binding: &Binding) -> Result<Zeroizing<String>> {
        let body = self.0.read(REFRESH_TOKEN)?.ok_or_else(reconnect_error)?;
        let mut stored: Stored = serde_json::from_str(&body).map_err(|_| reconnect_error())?;
        ensure!(
            &stored.binding == binding && valid_refresh_token(&stored.refresh_token),
            "FastStore sign-in does not match this repository. Reconnect FastStore."
        );
        self.clear(true)?;
        Ok(Zeroizing::new(std::mem::take(&mut stored.refresh_token)))
    }

    fn save(&self, binding: &Binding, refresh_token: String) -> Result<()> {
        let stored = Stored {
            binding: binding.clone(),
            refresh_token,
        };
        let body = Zeroizing::new(serde_json::to_string(&stored).map_err(|_| storage_error())?);
        if let Err(error) = self.put(REFRESH_TOKEN, &body) {
            // A backend can fail after writing. Never restore a spent token.
            let _ = self.clear(false);
            return Err(error);
        }
        Ok(())
    }
}

pub(super) fn installation_id() -> Result<Zeroizing<String>> {
    Vault(OsBackend).installation_id()
}
pub(super) fn clear_refresh_token() -> Result<()> {
    Vault(OsBackend).clear(false)
}
pub(super) fn take_refresh_token(binding: &Binding) -> Result<Zeroizing<String>> {
    Vault(OsBackend).take(binding)
}
pub(super) fn save_refresh_token(binding: &Binding, refresh_token: String) -> Result<()> {
    Vault(OsBackend).save(binding, refresh_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct Memory {
        value: RefCell<Option<String>>,
        ignore_delete: Cell<bool>,
        corrupt_write: Cell<bool>,
    }

    impl Backend for Memory {
        fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>> {
            assert_eq!(account, REFRESH_TOKEN);
            Ok(self.value.borrow().clone().map(Zeroizing::new))
        }
        fn write(&self, account: &str, value: &str) -> Result<()> {
            assert_eq!(account, REFRESH_TOKEN);
            self.value.replace(Some(if self.corrupt_write.get() {
                "corrupt".into()
            } else {
                value.into()
            }));
            Ok(())
        }
        fn delete(&self, account: &str, required: bool) -> Result<()> {
            assert_eq!(account, REFRESH_TOKEN);
            if !self.ignore_delete.get() {
                let removed = self.value.take();
                ensure!(!required || removed.is_some(), "Missing entry");
            }
            Ok(())
        }
    }

    #[test]
    fn only_verified_single_use_rotation_for_the_bound_repository() {
        let vault = Vault(Memory::default());
        let binding = crate::protocol::tests::binding();
        let token = "a".repeat(32);
        vault.0.corrupt_write.set(true);
        assert!(vault.save(&binding, token.clone()).is_err());
        assert!(vault.0.value.borrow().is_none());
        vault.0.corrupt_write.set(false);
        vault.save(&binding, token.clone()).unwrap();
        let mut wrong = binding.clone();
        wrong.device_id.push('2');
        assert!(vault.take(&wrong).is_err());
        wrong = binding.clone();
        wrong.endpoint = wrong.endpoint.replacen(&"a".repeat(32), &"b".repeat(32), 1);
        assert!(vault.take(&wrong).is_err());
        vault.0.ignore_delete.set(true);
        assert!(vault.take(&binding).is_err());
        vault.0.ignore_delete.set(false);
        assert!(vault.take(&binding).unwrap().as_str() == token);
        assert!(vault.take(&binding).is_err());
    }
}
