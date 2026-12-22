// SPDX-License-Identifier: GPL-3.0-only
//! Source: No Land d333875a4d4eeaefcd00c067e411ec5e21e44a11,
//! state-agent/crates/noland-storage/src/rclone/session_renewal.rs.
//! Native: operation registration replaces RPC and directory scans; the existing
//! held-directory handoff atomically installs a grant at process admission.
//! Renew only credentials of an existing guarded R2 session. Logical sessions
//! may have several live executions, each with its own private config lifetime.
use super::*;
use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const INTERVAL: Duration = Duration::from_secs(60);
const MARGIN: i64 = 30;
const MAX_LIFETIME: i64 = 900;

fn rejected() -> StateError {
    StateError::Conflict("temporary R2 storage credentials unavailable or stale".into())
}

fn fixed_config(config: &str) -> Result<String> {
    let mut credentials = BTreeSet::new();
    let mut fixed = String::new();
    for line in config.lines() {
        if let Some((name, value)) = line.split_once('=') {
            let name = name.trim();
            if matches!(
                name,
                "access_key_id" | "secret_access_key" | "session_token"
            ) {
                if value.trim().is_empty()
                    || value.chars().any(char::is_control)
                    || !credentials.insert(name.to_owned())
                {
                    return Err(StateError::Invalid("invalid renewed R2 credentials".into()));
                }
                continue;
            }
        }
        fixed.push_str(line);
        fixed.push('\n');
    }
    if credentials.len() != 3 {
        return Err(StateError::Invalid(
            "renewal requires temporary R2 credentials".into(),
        ));
    }
    Ok(fixed)
}

/// Compare only temporary R2 scopes. Operation binding and expiry are checked
/// separately; neither is part of a destination approval.
pub fn native_r2_same_scope(
    first: &EphemeralRcloneSession,
    second: &EphemeralRcloneSession,
) -> Result<bool> {
    if !matches!(first.provider.as_str(), "cloudflare_r2" | "faststore")
        || second.provider != first.provider
        || first.backend_type != "s3"
        || second.backend_type != first.backend_type
        || first.root != second.root
        || first.remote_name != second.remote_name
        || first.upload_concurrency != second.upload_concurrency
    {
        return Ok(false);
    }
    crate::native_credentials::validate_r2_config(first)?;
    crate::native_credentials::validate_r2_config(second)?;
    Ok(fixed_config(&first.config_ini)? == fixed_config(&second.config_ini)?)
}

fn validate_renewal(current: &EphemeralRcloneSession, next: &EphemeralRcloneSession) -> Result<()> {
    validate_session_component(&next.operation_id)?;
    let now = chrono::Utc::now().timestamp();
    if next.expires_at_unix <= now + MARGIN || next.expires_at_unix > now + MAX_LIFETIME {
        return Err(StateError::Invalid(
            "renewed storage credentials are not fresh".into(),
        ));
    }
    if current.operation_id != next.operation_id
        || current.expires_at_unix <= 0
        || next.expires_at_unix <= current.expires_at_unix
        || !native_r2_same_scope(current, next)?
    {
        return Err(StateError::Conflict(
            "storage renewal changed session identity or configuration".into(),
        ));
    }
    Ok(())
}

struct Grant {
    session: EphemeralRcloneSession,
    checked: Instant,
    active: bool,
}

impl Grant {
    fn due(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        self.checked.elapsed() >= INTERVAL
            || self.session.expires_at_unix <= now + MARGIN
            || self.session.expires_at_unix > now + MAX_LIFETIME
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.session.config_ini.zeroize();
    }
}

pub(crate) struct Binding {
    original: blake3::Hash,
    expiry: i64,
    concurrency: Option<usize>,
    grant: Mutex<Grant>,
    refresh: Arc<tokio::sync::Mutex<()>>,
    callback: Arc<dyn Fn() -> Result<EphemeralRcloneSession> + Send + Sync>,
}

impl Binding {
    fn due(&self) -> Result<bool> {
        let grant = self.grant.lock().map_err(|_| rejected())?;
        if !grant.active {
            return Err(rejected());
        }
        Ok(grant.due())
    }

    pub(crate) async fn refresh(self: &Arc<Self>) -> Result<()> {
        if !self.due()? {
            return Ok(());
        }
        // One callback per operation, even if a waiting transfer is cancelled.
        // Neither the registry nor any guard/file lock spans a provider call.
        let permit = self.refresh.clone().lock_owned().await;
        if !self.due()? {
            return Ok(());
        }
        let binding = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if !binding.due()? {
                return Ok(());
            }
            let mut next = (binding.callback)().map_err(|_| rejected())?;
            let mut grant = binding.grant.lock().map_err(|_| rejected())?;
            if !grant.active || validate_renewal(&grant.session, &next).is_err() {
                next.config_ini.zeroize();
                return Err(rejected());
            }
            *grant = Grant {
                session: next,
                checked: Instant::now(),
                active: true,
            };
            Ok(())
        })
        .await
        .map_err(|_| rejected())?
    }

    // Serialize final launch with invalidation, not with child execution.
    pub(crate) fn with_current<T>(&self, use_config: impl FnOnce(&str) -> Result<T>) -> Result<T> {
        let grant = self.grant.lock().map_err(|_| rejected())?;
        if !grant.active || grant.due() {
            return Err(rejected());
        }
        use_config(&grant.session.config_ini)
    }
}

fn registry() -> &'static Mutex<HashMap<String, Arc<Binding>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<Binding>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

pub(crate) fn for_session(session: &EphemeralRcloneSession) -> Result<Option<Arc<Binding>>> {
    let kind = ProviderKind::parse(&session.provider);
    if !matches!(kind, Some(ProviderKind::CloudflareR2 | ProviderKind::FastStore)) {
        return Ok(None);
    }
    let binding = registry()
        .lock()
        .map_err(|_| rejected())?
        .get(&session.operation_id)
        .cloned();
    match binding {
        Some(binding)
            if binding.expiry == session.expires_at_unix
                && binding.concurrency == session.upload_concurrency
                && binding.original == crate::native_transfer_policy::fingerprint(session) =>
        {
            Ok(Some(binding))
        }
        None if kind == Some(ProviderKind::CloudflareR2) && session.expires_at_unix == 0 => Ok(None),
        _ => Err(rejected()),
    }
}

/// Keep alive for the entire operation, including retries and nested guards.
#[must_use]
pub struct NativeR2RenewalRegistration {
    operation: String,
    binding: Arc<Binding>,
}

impl NativeR2RenewalRegistration {
    /// Stop future launches. This does not revoke an already running process.
    pub fn invalidate(&self) -> Result<()> {
        self.binding.grant.lock().map_err(|_| rejected())?.active = false;
        let mut registry = registry().lock().map_err(|_| rejected())?;
        if registry
            .get(&self.operation)
            .is_some_and(|entry| Arc::ptr_eq(entry, &self.binding))
        {
            registry.remove(&self.operation);
        }
        Ok(())
    }
}

impl Drop for NativeR2RenewalRegistration {
    fn drop(&mut self) {
        let _ = self.invalidate();
    }
}

/// Bind an approved, expiring Cloudflare R2 session before creating its guards.
/// The synchronous callback runs on a blocking worker and must bound its own IO.
pub fn register_native_r2_renewal(
    session: &EphemeralRcloneSession,
    callback: Arc<dyn Fn() -> Result<EphemeralRcloneSession> + Send + Sync>,
) -> Result<NativeR2RenewalRegistration> {
    register_native_r2_renewal_at(session, callback, chrono::Utc::now().timestamp())
}

fn register_native_r2_renewal_at(
    session: &EphemeralRcloneSession,
    callback: Arc<dyn Fn() -> Result<EphemeralRcloneSession> + Send + Sync>,
    now: i64,
) -> Result<NativeR2RenewalRegistration> {
    validate_session_document(session)?;
    let kind = ProviderKind::parse(&session.provider).ok_or_else(rejected)?;
    if !matches!(session.provider.as_str(), "cloudflare_r2" | "faststore")
        || session.backend_type != "s3"
        || session.expires_at_unix <= now
        || session.expires_at_unix > now + MAX_LIFETIME
        || session.root.is_empty()
        || session.upload_concurrency.is_some_and(|n| {
            n == 0 || n > ProviderCapabilities::for_provider(kind).max_upload_concurrency
        })
    {
        return Err(rejected());
    }
    crate::native_credentials::validate_r2_config(session)?;
    fixed_config(&session.config_ini)?;
    let binding = Arc::new(Binding {
        original: crate::native_transfer_policy::fingerprint(session),
        expiry: session.expires_at_unix,
        concurrency: session.upload_concurrency,
        grant: Mutex::new(Grant {
            session: session.clone(),
            checked: Instant::now(),
            active: true,
        }),
        refresh: Arc::default(),
        callback,
    });
    let mut registry = registry().lock().map_err(|_| rejected())?;
    if registry.len() >= 256 || registry.contains_key(&session.operation_id) {
        return Err(rejected());
    }
    registry.insert(session.operation_id.clone(), binding.clone());
    Ok(NativeR2RenewalRegistration {
        operation: session.operation_id.clone(),
        binding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> EphemeralRcloneSession {
        EphemeralRcloneSession {
            operation_id: uuid::Uuid::new_v4().to_string(),
            provider: "cloudflare_r2".into(),
            backend_type: "s3".into(),
            remote_name: "managed".into(),
            root: "bucket/repository".into(),
            config_ini: "[managed]\ntype = s3\nprovider = Cloudflare\nendpoint = https://fixture.invalid\naccess_key_id = access\nsecret_access_key = secret\nsession_token = old\n".into(),
            expires_at_unix: chrono::Utc::now().timestamp() + 90,
            upload_concurrency: None,
        }
    }

    #[test]
    fn faststore_requires_registration_and_preserves_provider_on_rotation() {
        let mut initial = session();
        initial.provider = "faststore".into();
        let mut next = renewed(&initial);
        validate_renewal(&initial, &next).unwrap();
        next.provider = "cloudflare_r2".into();
        assert!(validate_renewal(&initial, &next).is_err());
        initial.expires_at_unix = 0;
        assert!(for_session(&initial).is_err());
    }

    fn renewed(original: &EphemeralRcloneSession) -> EphemeralRcloneSession {
        let mut next = original.clone();
        next.expires_at_unix += 120;
        next.config_ini = next
            .config_ini
            .replace("= old", "= new")
            .replace("= access", "= new-access")
            .replace("= secret", "= new-secret");
        next
    }

    fn due(registration: &NativeR2RenewalRegistration) {
        registration.binding.grant.lock().unwrap().checked -= INTERVAL;
    }

    fn execution(
        root: &Path,
        session: &EphemeralRcloneSession,
    ) -> (PathBuf, RcloneStorage, EphemeralSessionGuard) {
        let (config, guard) = write_guarded_ephemeral_session(&root.join("run"), session).unwrap();
        let storage = RcloneStorage::try_from_session(session, &config)
            .unwrap()
            .with_upload_session()
            .with_reused_pack_reads(&config);
        (config, storage, guard)
    }

    fn adapter_session(token: Option<&str>) -> EphemeralRcloneSession {
        use noland_rclone_adapter::{
            session_from_input, AdapterCredential, AdapterInput, TokenMode,
        };

        session_from_input(
            &AdapterInput {
                provider: ProviderKind::CloudflareR2,
                remote_name: "managed".into(),
                credentials: AdapterCredential::S3 {
                    access_key_id: "access".into(),
                    secret_access_key: "secret".into(),
                    session_token: token.map(str::to_owned),
                },
                fields: std::collections::BTreeMap::from([("account_id".into(), "fixture".into())]),
                bucket: Some("bucket".into()),
                prefix: Some("repository".into()),
            },
            uuid::Uuid::new_v4().to_string(),
            TokenMode::Operation,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn adapter_static_r2_needs_no_renewal_even_with_a_session_token() {
        let root = tempfile::tempdir().unwrap();
        for token in [None, Some("old")] {
            let original = adapter_session(token);
            assert_eq!(
                original.config_ini.contains("session_token"),
                token.is_some()
            );
            assert_eq!(original.expires_at_unix, 0);
            assert!(for_session(&original).unwrap().is_none());
            assert!(register_native_r2_renewal(&original, Arc::new(|| Err(rejected()))).is_err());
            let (config, storage, guard) = execution(root.path(), &original);
            let attempt = storage.begin_native_attempt().await.unwrap();
            assert_eq!(
                std::fs::read_to_string(config).unwrap(),
                original.config_ini
            );
            RcloneStorage::finish_native_attempt(attempt).unwrap();
            guard.finish().unwrap();
        }
    }

    #[tokio::test]
    async fn new_execution_renews_an_expired_original_of_a_registered_operation() {
        let root = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now().timestamp();
        let mut original = adapter_session(Some("old"));
        original.expires_at_unix = now - 1;
        let next = renewed(&original);
        let issue = Mutex::new(Some(next.clone()));
        // Model an operation approved while valid, then idle beyond the initial expiry.
        let registration = register_native_r2_renewal_at(
            &original,
            Arc::new(move || issue.lock().unwrap().take().ok_or_else(rejected)),
            now - 90,
        )
        .unwrap();
        for _ in 0..2 {
            let (config, storage, guard) = execution(root.path(), &original);
            let attempt = storage.begin_native_attempt().await.unwrap();
            assert_eq!(std::fs::read_to_string(config).unwrap(), next.config_ini);
            RcloneStorage::finish_native_attempt(attempt).unwrap();
            guard.finish().unwrap();
        }
        due(&registration);
        let (_, storage, guard) = execution(root.path(), &original);
        assert!(storage.begin_native_attempt().await.is_err());
        guard.finish().unwrap();
    }

    #[tokio::test]
    async fn renewal_updates_live_executions_without_recreating_released_sessions() {
        for provider in ["cloudflare_r2", "faststore"] {
            check_live_renewal(provider).await;
        }
    }

    async fn check_live_renewal(provider: &str) {
        let root = tempfile::tempdir().unwrap();
        let mut original = session();
        original.provider = provider.into();
        let next = renewed(&original);
        let calls = Arc::new(AtomicU64::new(0));
        let seen = calls.clone();
        let issued = next.clone();
        let registration = register_native_r2_renewal(
            &original,
            Arc::new(move || {
                seen.fetch_add(1, Ordering::Relaxed);
                Ok(issued.clone())
            }),
        )
        .unwrap();
        let (first, a, first_guard) = execution(root.path(), &original);
        let (second, b, second_guard) = execution(root.path(), &original);
        #[cfg(unix)]
        assert!(a.pack_reader.is_none() && a.persistent.is_some());
        let prior = a.begin_native_attempt().await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        due(&registration);
        let (one, two) = tokio::join!(a.begin_native_attempt(), b.begin_native_attempt_mode(true));
        RcloneStorage::finish_native_attempt(one.unwrap()).unwrap();
        RcloneStorage::finish_native_attempt(two.unwrap()).unwrap();
        RcloneStorage::finish_native_attempt(prior).unwrap();
        assert_eq!(std::fs::read_to_string(&first).unwrap(), next.config_ini);
        assert_eq!(std::fs::read_to_string(&second).unwrap(), next.config_ini);
        first_guard.finish().unwrap();
        second_guard.finish().unwrap();
        let (late, retry, guard) = execution(root.path(), &original);
        RcloneStorage::finish_native_attempt(retry.begin_native_attempt().await.unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(late).unwrap(), next.config_ini);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        guard.finish().unwrap();
        assert!(a.begin_native_attempt().await.is_err());
        assert!(!first.exists() && !second.exists());
    }

    #[test]
    fn scope_only_ignores_three_credentials_operation_and_expiry() {
        let original = session();
        let mut next = renewed(&original);
        next.operation_id.clear();
        next.expires_at_unix = 0;
        assert!(crate::native_r2_same_scope(&original, &next).unwrap());
        assert!(!crate::native_sessions_have_same_scope(&original, &next).unwrap());
        for change in [
            |s: &mut EphemeralRcloneSession| s.root.push_str("/other"),
            |s: &mut EphemeralRcloneSession| s.remote_name.push('x'),
            |s: &mut EphemeralRcloneSession| s.provider = "generic_s3".into(),
            |s: &mut EphemeralRcloneSession| s.backend_type = "local".into(),
            |s: &mut EphemeralRcloneSession| s.upload_concurrency = Some(1),
            |s: &mut EphemeralRcloneSession| s.config_ini.push_str("region = other\n"),
            |s: &mut EphemeralRcloneSession| {
                s.config_ini = s.config_ini.replace("fixture.invalid", "other.invalid")
            },
        ] {
            let mut changed = next.clone();
            change(&mut changed);
            assert!(!native_r2_same_scope(&original, &changed).unwrap());
        }
        for invalid in [
            "session_token = new\n",
            "session_token = \n",
            "[other]\n",
            "type = s3\n",
        ] {
            let mut changed = next.clone();
            changed.config_ini.push_str(invalid);
            assert!(native_r2_same_scope(&original, &changed).is_err());
        }
        next.config_ini = next.config_ini.replace("session_token = new", "");
        assert!(native_r2_same_scope(&original, &next).is_err());
    }

    #[tokio::test]
    async fn exact_registration_no_unguarded_or_stale_rebinding_and_static_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let original = session();
        let callback = || Err(StateError::Storage("not due".into()));
        assert!(write_guarded_ephemeral_session(&root.path().join("run"), &original).is_err());
        let mut plain = original.clone();
        plain.expires_at_unix = 0;
        assert!(register_native_r2_renewal(&plain, Arc::new(callback)).is_err());
        let (_, storage, guard) = execution(root.path(), &plain);
        RcloneStorage::finish_native_attempt(storage.begin_native_attempt().await.unwrap())
            .unwrap();
        guard.finish().unwrap();
        plain.expires_at_unix = chrono::Utc::now().timestamp() - 1;
        assert!(register_native_r2_renewal(&plain, Arc::new(callback)).is_err());
        let first = register_native_r2_renewal(&original, Arc::new(callback)).unwrap();
        assert!(register_native_r2_renewal(&original, Arc::new(callback)).is_err());
        let (config, mut old, guard) = execution(root.path(), &original);
        assert!(RcloneStorage::try_from_session(&original, &root.path().join("unbound")).is_err());
        for change in [
            |s: &mut EphemeralRcloneSession| s.operation_id.push('x'),
            |s: &mut EphemeralRcloneSession| s.config_ini.push_str("region = auto\n"),
            |s: &mut EphemeralRcloneSession| s.expires_at_unix += 1,
            |s: &mut EphemeralRcloneSession| s.upload_concurrency = Some(2),
        ] {
            let mut changed = original.clone();
            change(&mut changed);
            assert!(RcloneStorage::try_from_session(&changed, &config).is_err());
        }
        old.extra_args
            .push("--s3-endpoint=https://other.invalid".into());
        assert!(old.begin_native_attempt().await.is_err());
        old.extra_args.pop();
        first.invalidate().unwrap();
        let second = register_native_r2_renewal(&original, Arc::new(callback)).unwrap();
        drop(first);
        assert!(old.begin_native_attempt().await.is_err());
        assert!(RcloneStorage::try_from_session(&original, &config).is_err());
        let (_, current, other_guard) = execution(root.path(), &original);
        RcloneStorage::finish_native_attempt(current.begin_native_attempt().await.unwrap())
            .unwrap();
        drop(second);
        assert!(current.begin_native_attempt().await.is_err());
        guard.finish().unwrap();
        other_guard.finish().unwrap();
    }

    #[tokio::test]
    async fn callback_rejection_is_private_and_never_uses_old_credentials() {
        let root = tempfile::tempdir().unwrap();
        for change in [
            |s: &mut EphemeralRcloneSession| s.operation_id.push('x'),
            |s: &mut EphemeralRcloneSession| {
                s.config_ini = s.config_ini.replace("fixture.invalid", "other.invalid")
            },
            |s: &mut EphemeralRcloneSession| s.root.push('x'),
            |s: &mut EphemeralRcloneSession| s.expires_at_unix -= 120,
            |s: &mut EphemeralRcloneSession| s.expires_at_unix = i64::MAX,
            |s: &mut EphemeralRcloneSession| {
                s.expires_at_unix = chrono::Utc::now().timestamp() + 10
            },
            |s: &mut EphemeralRcloneSession| s.config_ini.push_str("session_token = duplicate\n"),
            |s: &mut EphemeralRcloneSession| s.config_ini.clear(),
        ] {
            let original = session();
            let mut next = renewed(&original);
            change(&mut next);
            let registration = register_native_r2_renewal(
                &original,
                Arc::new(move || {
                    if next.config_ini.is_empty() {
                        return Err(StateError::Storage("PRIVATE-ERROR".into()));
                    }
                    Ok(next.clone())
                }),
            )
            .unwrap();
            let (config, storage, guard) = execution(root.path(), &original);
            due(&registration);
            let error = storage.begin_native_attempt().await.err().unwrap();
            assert!(!error.to_string().contains("PRIVATE-ERROR"));
            assert_eq!(
                std::fs::read_to_string(config).unwrap(),
                original.config_ini
            );
            guard.finish().unwrap();
        }
    }

    #[tokio::test]
    async fn tampered_credentials_cannot_be_repaired_by_renewal() {
        let root = tempfile::tempdir().unwrap();
        let original = session();
        let next = renewed(&original);
        let registration =
            register_native_r2_renewal(&original, Arc::new(move || Ok(next.clone()))).unwrap();
        let (config, storage, guard) = execution(root.path(), &original);
        let tampered = original.config_ini.replace("= old", "= altered");
        std::fs::write(&config, &tampered).unwrap();
        due(&registration);
        assert!(storage.begin_native_attempt().await.is_err());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), tampered);
        drop(guard);
        assert!(!config.exists());
    }

    #[tokio::test]
    async fn invalidation_while_refreshing_cannot_install_a_grant() {
        let root = tempfile::tempdir().unwrap();
        let mut original = session();
        original.expires_at_unix = chrono::Utc::now().timestamp() + 20;
        let next = renewed(&original);
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let ready = Mutex::new(Some(ready));
        let (resume, paused) = std::sync::mpsc::channel();
        let paused = Mutex::new(paused);
        let registration = register_native_r2_renewal(
            &original,
            Arc::new(move || {
                ready.lock().unwrap().take().unwrap().send(()).unwrap();
                paused
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Ok(next.clone())
            }),
        )
        .unwrap();
        let (config, storage, guard) = execution(root.path(), &original);
        let task = tokio::spawn(async move { storage.begin_native_attempt().await });
        waiting.await.unwrap();
        registration.invalidate().unwrap();
        resume.send(()).unwrap();
        assert!(task.await.unwrap().is_err());
        assert_eq!(
            std::fs::read_to_string(config).unwrap(),
            original.config_ini
        );
        guard.finish().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn synthetic_retry_reads_renewed_config_and_expiry_blocks_next_spawn() {
        let root = tempfile::tempdir().unwrap();
        let original = session();
        let next = renewed(&original);
        let issue = Mutex::new(Some(next));
        let registration = register_native_r2_renewal(
            &original,
            Arc::new(move || issue.lock().unwrap().take().ok_or_else(rejected)),
        )
        .unwrap();
        let (config, storage, guard) = execution(root.path(), &original);
        let mut storage = storage.with_transfer_tuning(TransferTuning {
            max_attempts: 2,
            initial_backoff_ms: 1,
            max_backoff_ms: 1,
            rate_limit_cooldown_ms: 1,
            ..Default::default()
        });
        let script = root.path().join("synthetic");
        let marker = root.path().join("once");
        std::fs::write(
            &script,
            format!(
                r#"set -eu
IFS= read -r key
[ "$1" = --config ]
if [ ! -f {marker:?} ]; then
  /usr/bin/grep -qx 'session_token = old' "$2"
  : > {marker:?}
  while [ ! -f {resume:?} ]; do /bin/sleep 0.01; done
  echo '429 rate limit' >&2
  exit 5
fi
/usr/bin/grep -qx 'session_token = new' "$2"
printf 'renewed'
"#,
                resume = root.path().join("resume")
            ),
        )
        .unwrap();
        storage.control_executable = Some(script);
        storage.control_timeout = Duration::from_secs(5);
        let key = RemoteKey::new("catalog/test");
        let read = storage.read_small(&key, 16);
        let expire = async {
            while !marker.exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            registration
                .binding
                .grant
                .lock()
                .unwrap()
                .session
                .expires_at_unix = chrono::Utc::now().timestamp() - 1;
            std::fs::write(root.path().join("resume"), b"").unwrap();
        };
        let (result, _) = tokio::join!(read, tokio::time::timeout(Duration::from_secs(4), expire));
        assert_eq!(result.unwrap(), b"renewed");
        assert_eq!(storage.metadata_read_metrics().attempts, 2);
        let pending = storage.begin_native_attempt().await.unwrap();
        registration
            .binding
            .grant
            .lock()
            .unwrap()
            .session
            .expires_at_unix = chrono::Utc::now().timestamp() - 1;
        assert!(spawn_checked(
            &mut Command::new("/usr/bin/true"),
            storage.credential_handoff.as_deref()
        )
        .is_err());
        RcloneStorage::finish_native_attempt(pending).unwrap();
        assert!(storage.begin_native_attempt().await.is_err());
        std::fs::write(&config, &original.config_ini).unwrap();
        assert!(storage.checkpoint_native_credentials().is_err());
        drop(guard);
        assert!(!config.exists());
    }

    #[test]
    fn renewal_rejects_destination_changes_and_duplicate_credentials() {
        let current = session();
        let mut next = current.clone();
        next.expires_at_unix += 120;
        next.config_ini = next.config_ini.replace("fixture.invalid", "other.invalid");
        assert!(validate_renewal(&current, &next).is_err());
        next.config_ini = current.config_ini.clone();
        next.root = "other-bucket/repository".into();
        assert!(validate_renewal(&current, &next).is_err());
        next.root = current.root.clone();
        next.config_ini.push_str("session_token = another\n");
        assert!(validate_renewal(&current, &next).is_err());
        next.config_ini = current
            .config_ini
            .replace("= old", "= hidden\rendpoint = changed");
        assert!(validate_renewal(&current, &next).is_err());
    }
}
