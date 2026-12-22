// SPDX-License-Identifier: GPL-3.0-only
//! Managed client enrollment/recovery adapted for QuickSave's serialized session and native probe.
use super::{complete_operation, device_slot, envelope::*, http, Session, SessionState};
use crate::{Binding, Grant, GrantFailure, Operation};
use anyhow::{ensure, Result};
use std::{
    sync::{Arc, Weak},
    time::Instant,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

struct DeviceVault<'a>(&'a Binding);
impl KeyVault for DeviceVault<'_> {
    fn load(&self, repo: &Repository) -> Result<Option<MasterKey>, Error> {
        if self.0.bucket_id != repo.bucket_id() || self.0.generation != repo.generation() {
            return Err(Error::InvalidScope);
        }
        quicksave_platform::managed_key(&device_slot(self.0))
            .map(|key| key.map(|bytes| MasterKey::from_vault_bytes(&bytes)))
            .map_err(|_| Error::VaultUnavailable)
    }
    fn store(&mut self, repo: &Repository, key: &MasterKey) -> Result<(), Error> {
        if self.load(repo)?.is_none() {
            key.with_local_bytes(|bytes| {
                quicksave_platform::create_managed_key(&device_slot(self.0), bytes)
            })
            .map_err(|_| Error::VaultUnavailable)?;
        }
        let current = self.load(repo)?.ok_or(Error::VaultUnavailable)?;
        if !same(&current, key) {
            return Err(Error::VaultUnavailable);
        }
        Ok(())
    }
}
fn same(a: &MasterKey, b: &MasterKey) -> bool {
    a.with_local_bytes(|x| b.with_local_bytes(|y| bool::from(x.ct_eq(y))))
}
fn session<'a>(state: &'a SessionState, binding: &Binding) -> Result<&'a Session> {
    let SessionState::Connected(s) = state else {
        return Err(GrantFailure::SignIn.into());
    };
    ensure!(
        s.binding == *binding && Instant::now() < s.usable_until,
        GrantFailure::SignIn
    );
    Ok(s)
}

enum Candidate {
    New(DraftWrite),
    Recovered(MasterKey, RecoverySecret),
}
/// Single-use, bound to this sign-in. No serialization, logging or write credentials.
pub struct KeySetup {
    binding: Binding,
    lifetime: Weak<()>,
    candidate: Candidate,
}

/// Called after native approval of the exact binding. None means explicit fresh
/// provisioning attestation; recovery never switches to creation on a missing GET.
pub fn begin_key_setup(
    binding: Binding,
    recovery: Option<Zeroizing<String>>,
) -> Result<(KeySetup, Grant)> {
    binding.validate()?;
    let repo = Repository::new(&binding.bucket_id, binding.generation)?;
    let code = recovery
        .as_ref()
        .map(|s| RecoverySecret::from_code(s))
        .transpose()?;
    drop(recovery);
    complete_operation(move |state, rt| {
        let s = session(state, &binding)?;
        let vault = DeviceVault(&binding);
        let prior = vault.load(&repo)?;
        let (candidate, mut grant) = rt.block_on(async {
            let client = http::native_client()?;
            let token = &s.access_token;
            let candidate = if let Some(code) = code {
                let remote = http::fetch_envelope(&client, token, &binding)
                    .await?
                    .ok_or(Error::InvalidEnvelope)?;
                let key = recover(&repo, &remote, &code)?;
                ensure!(
                    prior.is_none_or(|p| same(&p, &key)),
                    Error::VaultUnavailable
                );
                Candidate::Recovered(key, code)
            } else {
                ensure!(prior.is_none(), Error::VaultUnavailable);
                http::check_new(&client, token, &binding).await?;
                Candidate::New(enrollment(repo)?)
            };
            let grant = http::credentials(
                &client,
                token,
                &binding,
                &[Operation::Get, Operation::Head, Operation::List],
                false,
            )
            .await?;
            Ok::<_, anyhow::Error>((candidate, grant))
        })?;
        let lifetime = Arc::downgrade(&session(state, &binding)?.lifetime);
        grant.session = lifetime.clone();
        Ok((
            KeySetup {
                binding,
                lifetime,
                candidate,
            },
            grant,
        ))
    })
}

impl KeySetup {
    fn with_probe_key<T>(&self, f: impl FnOnce(&[u8; 32]) -> T) -> T {
        match &self.candidate {
            Candidate::New(d) => d.probe_key(),
            Candidate::Recovered(k, _) => k,
        }
        .with_local_bytes(f)
    }
    pub fn confirm(
        self,
        confirm: impl FnOnce(&str) -> Result<Zeroizing<String>>,
    ) -> Result<ConfirmedSetup> {
        let pending = if let Candidate::New(draft) = &self.candidate {
            let text = draft.with_local_code(confirm)?;
            let code = RecoverySecret::from_code(&text)?;
            Some((draft.confirm(&code)?, code))
        } else {
            None
        };
        Ok(ConfirmedSetup {
            setup: self,
            pending,
        })
    }
}

pub struct ConfirmedSetup {
    setup: KeySetup,
    pending: Option<(PendingWrite, RecoverySecret)>,
}

impl ConfirmedSetup {
    pub fn with_probe_key<T>(&self, f: impl FnOnce(&[u8; 32]) -> T) -> T {
        self.setup.with_probe_key(f)
    }

    /// Only the native engine's probe paired with this candidate may be supplied.
    pub fn finish(self, report: &serde_json::Value) -> Result<()> {
        let Self {
            setup:
                KeySetup {
                    binding,
                    lifetime,
                    candidate,
                },
            pending,
        } = self;
        check_report(
            report,
            &binding.profile_id(),
            matches!(candidate, Candidate::New(_)),
        )?;
        complete_operation(move |state, rt| {
            let s = session(state, &binding)?;
            ensure!(
                lifetime.ptr_eq(&Arc::downgrade(&s.lifetime)),
                GrantFailure::SignIn
            );
            let mut vault = DeviceVault(&binding);
            let repo = Repository::new(&binding.bucket_id, binding.generation)?;
            let client = rt.block_on(async { http::native_client() })?;
            match (candidate, pending) {
                (Candidate::New(_), Some((write, code))) => {
                    ensure!(vault.load(&repo)?.is_none(), Error::VaultUnavailable);
                    let committed =
                        rt.block_on(http::enroll(&client, &s.access_token, &binding, &write))?;
                    session(state, &binding)?;
                    write.accept(&committed, &code, &mut vault)?;
                }
                (Candidate::Recovered(key, code), None) => {
                    let current = rt
                        .block_on(http::fetch_envelope(&client, &s.access_token, &binding))?
                        .ok_or(Error::InvalidEnvelope)?;
                    session(state, &binding)?;
                    ensure!(
                        same(&key, &recover(&repo, &current, &code)?),
                        Error::CommitMismatch
                    );
                    vault.store(&repo, &key)?;
                }
                _ => anyhow::bail!("Invalid managed key action"),
            }
            Ok(())
        })
    }
}
fn check_report(r: &serde_json::Value, id: &str, new: bool) -> Result<()> {
    let empty = r["repositoryEmpty"] == true
        && r["canRead"] == false
        && r["keyVerified"] == false
        && r["evidence"] == "provider_root_list_and_empty_repository_namespace_inventory";
    let authenticated = r["repositoryEmpty"] == false
        && r["canRead"] == true
        && r["keyVerified"] == true
        && matches!(
            r["evidence"].as_str(),
            Some("authenticated_live_catalog" | "authenticated_committed_bundle_recovery")
        );
    ensure!(
        r["providerId"] == id
            && r["canList"] == true
            && r["repositoryAccessible"] == true
            && r.get("error").is_some_and(serde_json::Value::is_null)
            && (empty || (!new && authenticated)),
        "Managed repository evidence rejected"
    );
    Ok(())
}

#[test]
fn only_exact_empty_inventory_or_authenticated_recovery_is_accepted() {
    use serde_json::json;
    let mut report = json!({"providerId":"target", "canList":true,"canRead":false,
        "repositoryAccessible":true,"repositoryEmpty":true,"keyVerified":false,
        "evidence":"provider_root_list_and_empty_repository_namespace_inventory","error":null});
    assert!(check_report(&report, "target", true).is_ok());
    assert!(check_report(&report, "other", false).is_err());
    for (field, value) in [
        ("canList", json!(false)),
        ("error", json!("failed")),
        ("evidence", json!("list")),
        ("repositoryEmpty", json!(false)),
    ] {
        let mut invalid = report.clone();
        invalid[field] = value;
        assert!(check_report(&invalid, "target", true).is_err());
        assert!(check_report(&invalid, "target", false).is_err());
    }
    report["repositoryEmpty"] = json!(false);
    report["canRead"] = json!(true);
    report["keyVerified"] = json!(true);
    for evidence in [
        "authenticated_live_catalog",
        "authenticated_committed_bundle_recovery",
    ] {
        report["evidence"] = json!(evidence);
        assert!(check_report(&report, "target", true).is_err());
        assert!(check_report(&report, "target", false).is_ok());
    }
}
