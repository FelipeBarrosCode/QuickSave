// SPDX-License-Identifier: GPL-3.0-only
//! Explicit provider lifecycle operations; credentials never enter history DTOs.

use crate::{
    boundary as dto, interfaces::PublishGuard, provider_health_scope, verified_health,
    OperationGuard, RetryPlan, WorkspaceService,
};
use anyhow::{anyhow, ensure, Result};
use serde_json::{json, Value};
use std::{
    ops::Deref,
    sync::{atomic::Ordering, Arc},
};
use zeroize::Zeroize;

use quicksave_noland::{ProviderProbeFailure, ProviderRootCreationFailure};
use quicksave_state::ProviderSetup;
use uuid::Uuid;

/// A connection trace only accepts fixed categories and a generated operation
/// ID. Never format a provider response, configuration, path, URL, or credential.
pub(super) struct ProviderTrace {
    id: Uuid,
    action: &'static str,
}

impl ProviderTrace {
    pub(super) fn new(operation: &str, action: &'static str) -> Self {
        Self {
            id: Uuid::parse_str(operation).unwrap_or_else(|_| Uuid::nil()),
            action,
        }
    }

    pub(super) fn event(&self, stage: &'static str, outcome: &'static str, reason: &'static str) {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "[QuickSave provider] {} operation={} action={} stage={} outcome={} reason={}",
            chrono::Utc::now().to_rfc3339(),
            self.id,
            self.action,
            stage,
            outcome,
            reason
        );
    }

    pub(super) fn failure(&self, error: &anyhow::Error) {
        if let Some(failure) = error.downcast_ref::<ProviderProbeFailure>() {
            self.event(failure.stage(), "failed", failure.reason());
        } else if let Some(failure) = error.downcast_ref::<ProviderRootCreationFailure>() {
            self.event("provider_setup", "failed", failure.reason());
        } else {
            let reason = match dto::engine_error(error) {
                dto::MISSING_RCLONE => "rclone_missing",
                #[cfg(windows)]
                dto::WINDOWS_RCLONE_PACKAGE_UNAVAILABLE => "rclone_package_unavailable",
                _ => "native_probe_failed",
            };
            self.event("provider_probe", "failed", reason);
        }
    }
}

pub(super) fn preflight_failure_reason(error: &anyhow::Error) -> &'static str {
    if let Some(failure) = error.downcast_ref::<ProviderProbeFailure>() {
        return failure.reason();
    }
    match dto::engine_error(error) {
        #[cfg(windows)]
        dto::WINDOWS_RCLONE_PACKAGE_UNAVAILABLE => "rclone_package_unavailable",
        dto::MISSING_RCLONE => "rclone_missing",
        _ => "native_storage_prerequisite_failed",
    }
}

pub(super) fn grant_failure(error: &anyhow::Error) -> Option<ProviderProbeFailure> {
    use quicksave_faststore::GrantFailure;
    match error.downcast_ref::<GrantFailure>()? {
        GrantFailure::SignIn => Some(ProviderProbeFailure::FastStoreSignIn),
        GrantFailure::EnrolledKey => Some(ProviderProbeFailure::FastStoreEnrolledKey),
        GrantFailure::TemporaryAccess => Some(ProviderProbeFailure::FastStoreTemporaryAccess),
    }
}

pub(super) fn unverified_report(report: &Value) -> ProviderProbeFailure {
    report["evidence"].as_str().map_or(
        ProviderProbeFailure::ReportedUnverified,
        ProviderProbeFailure::from_negative_evidence,
    )
}

pub(super) struct PrivateInput(pub(super) Value);
impl Deref for PrivateInput {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl Drop for PrivateInput {
    fn drop(&mut self) {
        fn scrub(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(values) => values.iter_mut().for_each(scrub),
                Value::Object(values) => values.values_mut().for_each(scrub),
                _ => {}
            }
        }
        scrub(&mut self.0);
    }
}

pub(super) fn bind_provider_setup(
    summary: &mut Value,
    authority: &mut Value,
    setup: &ProviderSetup,
) {
    let setup = json!(setup);
    summary["providerSetup"] = setup.clone();
    authority["providerSetup"] = setup;
}

pub(super) fn verify_provider_check_approval(
    profile: &Value,
    id: &str,
    expected: &str,
    approved_setup: Option<&ProviderSetup>,
) -> Result<()> {
    let setup = ProviderSetup::from_saved_profile(profile)?;
    let mut consent = json!({"action":"verify_provider", "params":{"providerId":id},
        "provider":profile});
    if let Some(setup) = &setup {
        consent["providerSetup"] = json!(setup);
    }
    ensure!(
        profile["id"] == id
            && setup.as_ref() == approved_setup
            && dto::fingerprint(&consent)? == expected,
        ProviderRootCreationFailure::AuthorityChanged
    );
    Ok(())
}

pub(super) fn faststore_authority(snapshot: &Value, action: &str, params: &Value) -> Result<Value> {
    let id = dto::id(params, "providerId")?;
    let target = dto::provider_record(snapshot, id)?;
    ensure!(
        super::faststore_available()
            && super::faststore_profile(snapshot)?["id"] == id
            && target["kind"] == "faststore"
            && target["origin"] == "quicksave"
            && matches!(
                target["status"].as_str(),
                Some("error" | "connecting" | "connected")
            ),
        "Select an active FastStore connection"
    );
    let mut authority =
        json!({"action":action,"params":dto::without_native_fingerprint(params),"provider":target});
    if action == "use_faststore_key" {
        ensure!(
            target["repositoryKeyRef"] == format!("repository.managed.{id}")
                && target["readOnly"] == true,
            "FastStore already has a separate key"
        );
        let source_id = dto::id(params, "sourceProviderId")?;
        let source = dto::provider_record(snapshot, source_id)?;
        ensure!(
            source_id != id
                && source["origin"] == "token"
                && source["status"] != "disconnected"
                && source["repositoryKeyRef"] == format!("repository.import.{source_id}"),
            "Select a configured token-imported profile"
        );
        authority["source"] = source.clone();
    } else {
        ensure!(
            target["status"] == "connected"
                && target["readOnly"] == true
                && target["repositoryKeyRef"] == format!("repository.import.{id}"),
            "Select a read-only recovered FastStore connection"
        );
    }
    Ok(authority)
}

impl WorkspaceService {
    /// Native UI only. Approval, code display and independent re-entry never pass through JSON.
    #[cfg(all(target_os = "macos", feature = "faststore-staging", debug_assertions))]
    pub async fn setup_managed_key(
        &self,
        id: String,
        enroll: bool,
        approve: impl FnOnce(String) -> Result<()> + Send + 'static,
        prompt: impl FnOnce(Option<zeroize::Zeroizing<String>>) -> Result<zeroize::Zeroizing<String>>
            + Send
            + 'static,
    ) -> Result<Value> {
        ensure!(
            super::faststore_available()
                && self.store.allows_live_provider_connections()
                && super::faststore_profile(&self.snapshot()?)?["id"] == id,
            "Inactive FastStore account"
        );
        let gate = self.provider_health_gate(&id)?;
        let _flight = gate.lock().await;
        let profile = self.store.provider_profile(&id)?;
        ensure!(
            profile["kind"] == "faststore"
                && profile["readOnly"] == true
                && profile["repositoryKeyRef"] == format!("repository.managed.{id}")
                && profile["status"] != "disconnected",
            "Expected read-only managed profile"
        );
        let revision = profile["authorityRevision"]
            .as_u64()
            .ok_or_else(|| anyhow!("Missing revision"))?;

        let resolve = || {
            let store = self.store.clone();
            let profile = profile.clone();
            async move {
                tokio::task::spawn_blocking(move || store.managed_key_binding(&profile)).await?
            }
        };
        let binding = resolve().await?;
        let scope = format!(
            "Account: {}\nBucket: {} ({})\nGeneration: {}",
            binding.account_id, binding.bucket, binding.bucket_id, binding.generation
        );
        let (prompt, recovery) = tokio::task::spawn_blocking(move || {
            approve(scope)?;
            if enroll {
                Ok::<_, anyhow::Error>((Some(prompt), None))
            } else {
                Ok((None, Some(prompt(None)?)))
            }
        })
        .await??;
        ensure!(resolve().await? == binding, "FastStore changed");
        let target = binding.clone();
        let (setup, grant) = tokio::task::spawn_blocking(move || {
            let (draft, grant) = quicksave_faststore::begin_key_setup(target, recovery)?;
            let setup = draft.confirm(|code| {
                let prompt = prompt.ok_or_else(|| anyhow!("Missing native confirmation"))?;
                prompt(Some(zeroize::Zeroizing::new(code.to_owned())))
            })?;
            Ok::<_, anyhow::Error>((setup, grant))
        })
        .await??;
        ensure!(resolve().await? == binding, "FastStore changed");
        let access = setup.with_probe_key(|key| {
            quicksave_state::ManagedAccess::enrollment_probe(
                &binding,
                grant,
                key,
                revision,
                &Uuid::new_v4().to_string(),
            )
        })?;
        let report = self
            .engine_call("health_check", Some(access), json!({}))
            .await?;
        dto::bounded(&report, 16 * 1024)?;
        let approved = binding.clone();
        let store = self.store.clone();
        let expected = profile.clone();
        let change = self.retry_authorities.changing(None, Some(&id))?;
        tokio::task::spawn_blocking(move || {
            let _change = change;
            let _account = super::native::FASTSTORE_CHANGE
                .try_lock()
                .map_err(|_| anyhow!("FastStore busy"))?;
            ensure!(
                store.managed_key_binding(&expected)? == approved,
                "FastStore changed"
            );
            setup.finish(&report)
        })
        .await??;
        ensure!(resolve().await? == binding, "FastStore changed");
        let op = Uuid::new_v4().to_string();
        self.verify_provider_scope(
            &id,
            &profile,
            &op,
            &ProviderTrace::new(&op, "verify_provider"),
        )
        .await?;
        drop(_flight);
        self.dashboard().await
    }

    pub(super) async fn bind_faststore_key(
        &self,
        params: Value,
        fingerprint: Option<&str>,
    ) -> Result<()> {
        let id = dto::id(&params, "providerId")?.to_owned();
        let gate = self.provider_health_gate(&id)?;
        let _flight = gate.lock().await;
        let authority = faststore_authority(&self.snapshot()?, "use_faststore_key", &params)?;
        ensure!(
            fingerprint == Some(dto::fingerprint(&authority)?.as_str()),
            "Fresh native key approval required"
        );
        let mut expected = authority["provider"].clone();
        let revision = expected["authorityRevision"]
            .as_u64()
            .and_then(|r| r.checked_add(1))
            .ok_or_else(|| anyhow!("Invalid FastStore revision"))?;
        expected["authorityRevision"] = json!(revision);
        expected["repositoryKeyRef"] = json!(format!("repository.import.{id}"));
        expected["status"] = json!("connected");
        expected["readOnly"] = json!(true);
        expected["error"] = Value::Null;
        let store = self.store.clone();
        let probe = tokio::task::spawn_blocking(move || {
            store.prepare_faststore_key(
                &authority["provider"],
                &authority["source"],
                &Uuid::new_v4().to_string(),
            )
        })
        .await
        .map_err(|_| anyhow!("FastStore key worker failed"))?
        .map_err(|error| {
            grant_failure(&error)
                .map(anyhow::Error::new)
                .unwrap_or_else(|| anyhow!("Could not open the selected FastStore key"))
        })?;
        ensure!(
            probe.access.provider_id == id
                && probe.access.read_only
                && probe.access.session["native_faststore_read_only"] == true,
            "Invalid FastStore read-only session"
        );
        let report = self
            .engine_call("health_check", Some(probe.access), json!({}))
            .await?;
        if report["providerId"] != id
            || report["repositoryEmpty"] != false
            || report["canList"] != true
            || report["canRead"] != true
            || report["repositoryAccessible"] != true
            || report["keyVerified"] != true
            || !report["error"].is_null()
            || !matches!(
                report["evidence"].as_str(),
                Some("authenticated_live_catalog" | "authenticated_committed_bundle_recovery")
            )
        {
            return Err(anyhow!(unverified_report(&report)));
        }
        #[cfg(unix)]
        let change = self.retry_authorities.changing(None, Some(&id))?;
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            let _change = change;
            (probe.commit)(&report)
        })
        .await
        .map_err(|_| anyhow!("FastStore key worker failed"))?
        .map_err(|_| anyhow!("Could not securely save the verified FastStore key"))?;
        ensure!(
            dto::provider_record(&self.snapshot()?, &id)? == &expected,
            "FastStore changed; verify the connection again"
        );
        self.remember_provider_health(&id, provider_health_scope(&expected)?, None)
    }
    pub(super) async fn prepare_provider_setup(
        &self,
        provider_id: &str,
        profile: Value,
        setup: &ProviderSetup,
        operation: &str,
        trace: &ProviderTrace,
    ) -> Result<()> {
        // Several independently connected profiles can name the same remote
        // destination. Serialize probing and setup across aliases here.
        let _creation = self.provider_setup_gate.lock().await;
        let result = async {
            ensure!(
                profile["id"] == provider_id
                    && ProviderSetup::from_saved_profile(&profile)?.as_ref() == Some(setup),
                ProviderRootCreationFailure::AuthorityChanged
            );
            let expected = dto::fingerprint(&profile)?;
            let scope = provider_health_scope(&profile)?;
            let store = self.store.clone();
            let id = provider_id.to_owned();
            let guard: PublishGuard = Arc::new(move || {
                let profile = store.provider_profile(&id)?;
                ensure!(
                    dto::fingerprint(&profile)? == expected,
                    ProviderRootCreationFailure::AuthorityChanged
                );
                Ok(())
            });
            guard().map_err(|_| ProviderRootCreationFailure::AuthorityChanged)?;
            let store = self.store.clone();
            let id = provider_id.to_owned();
            let op = operation.to_owned();
            let expected_profile = profile.clone();
            let access = tokio::task::spawn_blocking(move || {
                store.provider_setup_access(&id, &op, &expected_profile)
            })
            .await
            .map_err(|_| ProviderProbeFailure::VaultAccess)?
            .map_err(|_| ProviderProbeFailure::VaultAccess)?;
            ensure!(
                access.provider_id == provider_id && setup.matches_access(&access),
                ProviderRootCreationFailure::AuthorityChanged
            );
            guard().map_err(|_| ProviderRootCreationFailure::AuthorityChanged)?;
            trace.event("provider_setup", "started", "none");
            // An unnamed folder root (including the absolute SFTP root) may
            // be checked, but consent cannot turn it into a setup directory.
            let folder_root = setup.bucket.is_none()
                && (setup.prefix.is_empty() || (setup.kind == "sftp" && setup.prefix == "/"));
            let report = if folder_root {
                self.engine_call("health_check", Some(access), json!({}))
                    .await
            } else {
                self.engine
                    .prepare_provider_destination(access, guard.clone())
                    .await
            }
            .map_err(|error| {
                if let Some(failure) = error.downcast_ref::<ProviderProbeFailure>() {
                    anyhow!(*failure)
                } else if let Some(failure) = error.downcast_ref::<ProviderRootCreationFailure>() {
                    anyhow!(*failure)
                } else {
                    anyhow!(dto::engine_error(&error))
                }
            })?;
            dto::bounded(&report, 16 * 1024)?;
            ensure!(
                report["providerId"] == provider_id
                    && verified_health(&report)
                    && report["error"].is_null(),
                unverified_report(&report)
            );
            guard().map_err(|_| ProviderRootCreationFailure::AuthorityChanged)?;
            self.persist_provider_health(provider_id, &profile, report)
                .await?;
            let provider = self.store.provider_profile(provider_id)?;
            ensure!(
                provider["status"] == "connected" && provider_health_scope(&provider)? == scope,
                ProviderProbeFailure::PersistHealth
            );
            self.remember_provider_health(provider_id, scope, None)
                .map_err(|_| ProviderProbeFailure::PersistHealth)?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            trace.failure(&error);
            return Err(error);
        }
        trace.event("provider_setup", "ok", "verified");
        Ok(())
    }

    pub(super) async fn run_reauthorization(
        self: Arc<Self>,
        id: &str,
        plan: RetryPlan,
        mut guard: OperationGuard,
    ) {
        let input = PrivateInput(plan.params);
        let result = async {
            ensure!(!self.cancelled(id),"Provider reauthorization was cancelled");
            ensure!(plan.scope == self.source_scope(&input)?,
                "The approved provider configuration changed");
            let provider_id = dto::id(&input,"providerId")?.to_owned();
            let snapshot = self.snapshot()?;
            let provider = dto::provider_record(&snapshot,&provider_id)?;
            ensure!(provider["status"] != "disconnected",
                "Disconnected providers need an explicitly new connection");
            let kind = dto::id(provider,"kind")?.to_owned();
            let oauth = matches!(kind.as_str(),
                "google_drive" | "microsoft_onedrive" | "microsoft_one_drive" | "dropbox" | "box");
            self.patch_operation(id,json!({"state":"running","phase":"storing_native_credentials","canCancel":false}));
            let (expected,credentials) = if oauth {
                ensure!(input.get("credentials").is_none(),
                    "OAuth reauthorization uses the original registered client, not caller-supplied tokens");
                ensure!(self.oauth.supports(&kind),"Native OAuth reauthorization is unavailable");
                let report = self.engine_call("preflight",None,json!({})).await?;
                ensure!(report["available"] == true && report["oauthRefreshPersistence"] == true,
                    dto::OAUTH_STORAGE_UNAVAILABLE);
                let store = self.store.clone();
                let provider_id = provider_id.clone();
                let mut profile = tokio::task::spawn_blocking(move ||
                    store.oauth_reauthorization_profile(&provider_id)).await
                    .map_err(|_| anyhow!("Native OAuth profile worker failed"))??;
                ensure!(profile.provider_id == input["providerId"] && profile.kind == kind,
                    "Native OAuth profile no longer matches this provider");
                self.patch_operation(id,json!({"phase":"authorizing_oauth"}));
                let private = json!({"kind":kind,"name":provider["name"],
                    "clientId":std::mem::take(&mut profile.client_id),
                    "clientSecret":profile.client_secret.take()});
                let result = PrivateInput(self.oauth.authorize(private).await?);
                if matches!(kind.as_str(), "microsoft_onedrive" | "microsoft_one_drive") {
                    ensure!(
                        ["drive_id", "drive_type"].into_iter().all(|field| {
                            let discovered = result["fields"][field].as_str();
                            discovered.is_some() && discovered == provider["publicScope"][field].as_str()
                        }),
                        "The signed-in OneDrive drive does not match this saved connection. No credentials were replaced."
                    );
                }
                (profile.credential_generation,PrivateInput(result["credentials"].clone()))
            } else {
                let store = self.store.clone();
                let provider_id = provider_id.clone();
                let generation = tokio::task::spawn_blocking(move ||
                    store.provider_credential_generation(&provider_id)).await
                    .map_err(|_| anyhow!("Native credential revision worker failed"))??;
                (generation,PrivateInput(input.get("credentials")
                    .ok_or_else(|| anyhow!("Static provider reauthorization requires credentials"))?.clone()))
            };
            ensure!(plan.scope == self.source_scope(&input)?,
                "The provider changed during native reauthorization");
            let store = self.store.clone();
            let selected = provider_id.clone();
            #[cfg(unix)]
            let change = self.retry_authorities.changing(None, Some(&provider_id))?;
            tokio::task::spawn_blocking(move || {
                #[cfg(unix)]
                let _change = change;
                store.complete_provider_reauthorization(&selected,expected,&credentials)
            }).await
                .map_err(|_| anyhow!("Native credential persistence worker failed"))??;
            // Explicit sign-in changes authority and revokes old autosave grants.
            // A token alone is not proof of the original provider account.
            self.provider_health.lock().map_err(|_| anyhow!("Provider health lock failed"))?.remove(&provider_id);
            self.patch_operation(id,json!({"phase":"verifying_provider_access"}));
            self.ensure_provider_health(&provider_id).await?;
            Ok::<(),anyhow::Error>(())
        }.await;
        if let Err(error) = result {
            self.finish_with_message(id, "failed", true, Some(dto::engine_error(&error)));
        } else {
            self.finish(id, "completed", false);
        }
        guard.finalized = !self.lifetime.finalization_blocked.load(Ordering::Acquire);
    }
}
