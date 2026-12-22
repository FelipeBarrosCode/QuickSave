// SPDX-License-Identifier: GPL-3.0-only
//! No Land quicksave_account.rs: one in-process session and destructive refresh.
use crate::{protocol::Tokens, Binding, Grant, GrantFailure, Operation};
use anyhow::{anyhow, ensure, Result};
use std::{
    cell::Cell,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
mod enrollment;
mod http;
#[cfg(target_os = "macos")]
mod read_lease;
#[cfg(target_os = "macos")]
pub use enrollment::{begin_key_setup, KeySetup};
#[cfg(target_os = "macos")]
pub use read_lease::ReadLease;
mod envelope;
mod vault;

const ACCESS_EXPIRY_MARGIN: Duration = Duration::from_secs(30);
static SESSION: Mutex<SessionState> = Mutex::new(SessionState::RestoreFromVault);
thread_local! { static IN_OPERATION: Cell<bool> = const { Cell::new(false) }; }

enum SessionState {
    RestoreFromVault,
    Disconnected,
    Connected(Session),
}

struct Session {
    lifetime: std::sync::Arc<()>,
    binding: Binding,
    access_token: Zeroizing<String>,
    usable_until: Instant,
}

fn reconnect_error() -> anyhow::Error {
    anyhow!("QuickSave could not restore your FastStore sign-in. Sign in with FastStore again.")
}

// Never enter or drop a nested runtime on the caller's thread. The worker owns
// the lock through the browser handoff, all HTTP operations and vault read-back.
fn complete_operation<T: Send + 'static>(
    operation: impl FnOnce(&mut SessionState, &Runtime) -> Result<T> + Send + 'static,
) -> Result<T> {
    ensure!(
        !IN_OPERATION.get(),
        "FastStore cannot reenter an account operation."
    );
    thread::Builder::new()
        .name("quicksave-faststore".into())
        .spawn(move || {
            IN_OPERATION.set(true);
            let mut state = SESSION
                .lock()
                .map_err(|_| anyhow!("FastStore session unavailable. Restart QuickSave."))?;
            let runtime = Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| anyhow!("Could not initialize FastStore."))?;
            operation(&mut state, &runtime)
        })
        .map_err(|_| anyhow!("Could not start FastStore operation."))?
        .join()
        .map_err(|_| anyhow!("FastStore account operation stopped unexpectedly."))?
}

fn save_session(mut tokens: Tokens, started: Instant, binding: Binding) -> Result<Session> {
    let usable_until =
        started + Duration::from_secs(tokens.expires_in).saturating_sub(ACCESS_EXPIRY_MARGIN);
    ensure!(
        Instant::now() < usable_until,
        "FastStore sign-in expired. Reconnect FastStore."
    );
    vault::save_refresh_token(&binding, std::mem::take(&mut tokens.refresh_token))?;
    Ok(Session {
        lifetime: std::sync::Arc::new(()),
        binding,
        access_token: Zeroizing::new(std::mem::take(&mut tokens.access_token)),
        usable_until,
    })
}

/// UI hint only. Never wait on an account worker while projecting workspace state.
#[cfg(target_os="macos")]
pub fn execution_available(profile:&str)->bool {
    crate::mac_staging_profile().is_some() && SESSION.try_lock().is_ok_and(|state|matches!(&*state, SessionState::Connected(s) if s.binding.conditional_execution(profile)))
}

/// Build capability only; does not probe a vault, network or browser.
pub const fn available() -> bool {
    true
}

/// `open` must launch the system browser and return promptly, without logging
/// the URL or waiting for the callback. Do not reenter an account operation.
pub fn connect(
    expected_profile: Option<String>,
    open: impl FnOnce(&str) -> Result<()> + Send + 'static,
) -> Result<Binding> {
    complete_operation(move |state, runtime| {
        let installation_id = vault::installation_id()?;
        let (tokens, started, binding) = runtime.block_on(async {
            let client = http::native_client()?;
            http::sign_in(&client, &installation_id, open).await
        })?;
        ensure!(
            expected_profile.is_none_or(|id| id == binding.profile_id()),
            "Disconnect FastStore before changing accounts"
        );
        // Leave an existing sign-in alone until the replacement is fully bound.
        *state = SessionState::Disconnected;
        vault::clear_refresh_token()?;
        *state = SessionState::Connected(save_session(tokens, started, binding.clone())?);
        Ok(binding)
    })
}

#[cfg(any(target_os = "macos", windows))]
fn device_slot(binding: &Binding) -> String {
    let slot = binding.master_slot();
    match crate::mac_staging_profile() {
        None => slot,
        Some(profile) => {
            use sha2::{Digest, Sha256};
            hex::encode(
                Sha256::new()
                    .chain_update(profile.faststore_service.as_bytes())
                    .chain_update(slot)
                    .finalize(),
            )
        }
    }
}

fn unlock(binding: &Binding) -> Result<Zeroizing<[u8; 32]>> {
    #[cfg(any(target_os = "macos", windows))]
    return quicksave_platform::enrolled_faststore_key(&device_slot(binding));
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = binding;
        anyhow::bail!("Managed FastStore key vault unavailable on this platform")
    }
}
/// Mint a new read or backup grant. Never replay a refresh or credential POST.
pub fn grant(
    binding: &Binding,
    operations: &[Operation],
    expected: Option<&[u8; 32]>,
) -> Result<(Grant, Zeroizing<[u8; 32]>)> {
    issue_grant(binding, operations, expected, None, false)
}

fn issue_grant(
    binding: &Binding,
    operations: &[Operation],
    expected: Option<&[u8; 32]>,
    prior: Option<std::sync::Arc<Grant>>,
    restore_transfer: bool,
) -> Result<(Grant, Zeroizing<[u8; 32]>)> {
    let request = crate::protocol::GrantRequest::new(binding, operations)?;
    ensure!(
        !request.requires_approval() || expected.is_some(),
        "Managed backups require an approved key"
    );
    let expected = expected.copied().map(Zeroizing::new);
    let operations = operations.to_vec();
    let binding = binding.clone();
    complete_operation(move |state, runtime| {
        // Check lineage under the same lock as rotation. A queued reader must
        // never inherit a replacement sign-in, even to the same repository.
        if let Some(prior) = &prior {
            let SessionState::Connected(session) = &*state else {
                return Err(GrantFailure::SignIn.into());
            };
            ensure!(
                prior
                    .session
                    .ptr_eq(&std::sync::Arc::downgrade(&session.lifetime)),
                GrantFailure::SignIn
            );
            prior.with_credentials(&binding, Operation::Get, |_| ())?;
        }
        let restore = match &*state {
            SessionState::Disconnected => return Err(GrantFailure::SignIn.into()),
            SessionState::Connected(session) => {
                ensure!(session.binding == binding, GrantFailure::SignIn);
                Instant::now() >= session.usable_until
            }
            SessionState::RestoreFromVault => true,
        };
        let client = runtime.block_on(async { http::native_client() })?;
        if restore {
            let refresh = vault::take_refresh_token(&binding).map_err(|_| GrantFailure::SignIn)?;
            // From here, a lost response, failed verification or failed write
            // means reconnect, not another attempt with the consumed token.
            *state = SessionState::Disconnected;
            let (tokens, started) = runtime
                .block_on(http::rotate(&client, &binding, refresh))
                .map_err(|_| GrantFailure::SignIn)?;
            *state = SessionState::Connected(
                save_session(tokens, started, binding.clone()).map_err(|_| GrantFailure::SignIn)?,
            );
        }
        let SessionState::Connected(session) = state else {
            return Err(GrantFailure::SignIn.into());
        };
        authorize_batch(session, expected.as_deref(), unlock, |token| {
            runtime.block_on(http::credentials(&client, token, &binding, &operations, restore_transfer))
        })
    })
    .map_err(|error| {
        anyhow!(error
            .downcast_ref::<GrantFailure>()
            .copied()
            .unwrap_or(GrantFailure::TemporaryAccess))
    })
}

fn authorize_batch(
    session: &mut Session,
    expected: Option<&[u8; 32]>,
    mut load: impl FnMut(&Binding) -> Result<Zeroizing<[u8; 32]>>,
    issue: impl FnOnce(&str) -> Result<Grant>,
) -> Result<(Grant, Zeroizing<[u8; 32]>)> {
    let result = (|| {
        ensure!(Instant::now() < session.usable_until, GrantFailure::SignIn);
        let key = load(&session.binding).map_err(|_| GrantFailure::EnrolledKey)?;
        if let Some(expected) = expected {
            ensure!(bool::from(key.ct_eq(expected)), GrantFailure::EnrolledKey);
        }
        let mut grant = issue(&session.access_token)?;
        let current = load(&session.binding).map_err(|_| GrantFailure::EnrolledKey)?;
        ensure!(bool::from(key.ct_eq(&*current)), GrantFailure::EnrolledKey);
        ensure!(Instant::now() < session.usable_until, GrantFailure::SignIn);
        grant
            .freshness
            .remaining(std::time::SystemTime::now(), Instant::now())?;
        grant.session = std::sync::Arc::downgrade(&session.lifetime);
        Ok((grant, key))
    })();
    if result.is_err() {
        // A failed scope or key recheck must not leave earlier batches authorized.
        session.lifetime = std::sync::Arc::new(());
    }
    result
}

/// Forget the local grant. Does not revoke the remote device or delete the installation ID.
pub fn disconnect() -> Result<()> {
    complete_operation(|state, _| {
        *state = SessionState::Disconnected;
        vault::clear_refresh_token()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backup_requires_approval_before_any_vault_or_transport() {
        assert!(grant(&crate::protocol::tests::binding(), &[Operation::Put], None).is_err());
    }
    #[test]
    fn enrolled_key_rechecked_before_lending_and_prior_grants_revoked() -> Result<()> {
        use crate::protocol::tests::{binding, body, validate};
        let mut session = Session {
            lifetime: std::sync::Arc::new(()),
            binding: binding(),
            access_token: Zeroizing::new("synthetic".into()),
            usable_until: Instant::now() + Duration::from_secs(300),
        };
        let ops = &[Operation::Put];
        let issue = |_: &str| validate(body(ops, 180), ops);
        let expected = &[7; 32];
        let (prior, _) = authorize_batch(
            &mut session,
            Some(expected),
            |_| Ok(Zeroizing::new(*expected)),
            issue,
        )?;
        prior.with_credentials(&binding(), Operation::Put, |_| ())?;
        let mut keys = [*expected, [8; 32]].into_iter();
        let error = authorize_batch(
            &mut session,
            Some(expected),
            |_| Ok(Zeroizing::new(keys.next().unwrap())),
            issue,
        )
        .err()
        .unwrap();
        assert_eq!(error.downcast_ref(), Some(&GrantFailure::EnrolledKey));
        assert!(prior
            .with_credentials(&binding(), Operation::Put, |_| panic!())
            .is_err());
        for key in [None, Some([8; 32])] {
            let error = authorize_batch(
                &mut session,
                Some(expected),
                |_| key.map(Zeroizing::new).ok_or_else(|| anyhow!("private")),
                |_| panic!("must not issue credentials"),
            )
            .err()
            .unwrap();
            assert_eq!(error.downcast_ref(), Some(&GrantFailure::EnrolledKey));
            assert!(!format!("{error:#}").contains("private"));
        }
        Ok(())
    }

    fn worker_probe() {
        complete_operation(|_, runtime| {
            runtime.block_on(async { tokio::task::yield_now().await });
            assert!(complete_operation(|_, _| Ok(())).is_err());
            Ok(())
        })
        .unwrap();
    }
    #[test]
    fn sync_caller() {
        worker_probe();
    }
    #[tokio::test]
    async fn async_caller() {
        worker_probe();
    }
}
