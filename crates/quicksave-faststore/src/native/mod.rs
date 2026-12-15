// SPDX-License-Identifier: GPL-3.0-only
//! No Land quicksave_account.rs: one in-process session and destructive refresh.
use crate::{protocol::Tokens, Binding, Grant};
use anyhow::{anyhow, ensure, Result};
use std::{
    cell::Cell,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;

mod http;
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
        binding,
        access_token: Zeroizing::new(std::mem::take(&mut tokens.access_token)),
        usable_until,
    })
}

/// Build capability only; does not probe a vault, network or browser.
pub const fn available() -> bool {
    true
}

/// `open` must launch the system browser and return promptly, without logging
/// the URL or waiting for the callback. Do not reenter an account operation.
pub fn connect(open: impl FnOnce(&str) -> Result<()> + Send + 'static) -> Result<Binding> {
    complete_operation(move |state, runtime| {
        let installation_id = vault::installation_id()?;
        let (tokens, started, binding) = runtime.block_on(async {
            let client = http::native_client()?;
            http::sign_in(&client, &installation_id, open).await
        })?;
        // Leave an existing sign-in alone until the replacement is fully bound.
        *state = SessionState::Disconnected;
        vault::clear_refresh_token()?;
        *state = SessionState::Connected(save_session(tokens, started, binding.clone())?);
        Ok(binding)
    })
}

/// Mint a new read or transfer grant. Never replay a refresh or credential POST.
pub fn grant(binding: &Binding, read_only: bool) -> Result<Grant> {
    binding.validate()?;
    let binding = binding.clone();
    complete_operation(move |state, runtime| {
        let restore = match &*state {
            SessionState::Disconnected => return Err(reconnect_error()),
            SessionState::Connected(session) => {
                ensure!(
                    session.binding == binding,
                    "FastStore repository binding changed."
                );
                Instant::now() >= session.usable_until
            }
            SessionState::RestoreFromVault => true,
        };
        let client = runtime.block_on(async { http::native_client() })?;
        if restore {
            let refresh = vault::take_refresh_token(&binding)?;
            // From here, a lost response, failed verification or failed write
            // means reconnect, not another attempt with the consumed token.
            *state = SessionState::Disconnected;
            let (tokens, started) = runtime.block_on(http::rotate(&client, &binding, refresh))?;
            *state = SessionState::Connected(save_session(tokens, started, binding.clone())?);
        }
        let SessionState::Connected(session) = state else {
            return Err(reconnect_error());
        };
        ensure!(
            Instant::now() < session.usable_until,
            "FastStore sign-in expired."
        );
        let response =
            runtime.block_on(http::credentials(&client, &session.access_token, read_only))?;
        response.validate(&binding, read_only, chrono::Utc::now().timestamp())
    })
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
