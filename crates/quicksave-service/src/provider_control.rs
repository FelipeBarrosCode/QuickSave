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
            let reason = match failure {
                ProviderRootCreationFailure::InvalidScope => "invalid_drive_profile",
                ProviderRootCreationFailure::AuthorityChanged => "authority_changed",

                ProviderRootCreationFailure::Mkdir => "folder_creation_unconfirmed",
                ProviderRootCreationFailure::UnsupportedPlatform => "unsupported_platform",
            };
            self.event("drive_folder", "failed", reason);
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

pub(super) fn unverified_report(report: &Value) -> ProviderProbeFailure {
    match report["evidence"].as_str() {
        Some("missing_catalog_head_with_existing_repository_objects") => {
            ProviderProbeFailure::MissingCatalogHead
        }
        Some("catalog_authentication_or_read_failed") => ProviderProbeFailure::CatalogVerification,
        _ => ProviderProbeFailure::ReportedUnverified,
    }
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

pub(super) fn validate_drive_folder_profile(profile: &Value) -> Result<()> {
    ensure!(
        profile["kind"] == "google_drive"
            && profile["origin"] == "quicksave"
            && profile["readOnly"] == false
            && matches!(profile["status"].as_str(), Some("error" | "connecting"))
            && profile["prefix"].as_str().is_some_and(|prefix| !prefix
                .trim_matches(|c: char| c == '/' || c.is_whitespace())
                .is_empty()),
        ProviderRootCreationFailure::InvalidScope
    );
    Ok(())
}

pub(super) fn verify_drive_folder_approval(
    profile: &Value,
    id: &str,
    expected: &str,
) -> Result<()> {
    validate_drive_folder_profile(profile)?;
    let consent = dto::fingerprint(
        &json!({"action":"verify_provider", "params":{"providerId":id},
        "provider":profile,"driveFolder":profile["prefix"]}),
    )?;
    ensure!(
        consent == expected,
        ProviderRootCreationFailure::AuthorityChanged
    );
    Ok(())
}

impl WorkspaceService {
    pub(super) async fn verify_or_create_drive_folder(
        &self,
        provider_id: &str,
        profile: Value,
        operation: &str,
        trace: &ProviderTrace,
    ) -> Result<()> {
        // Separate saved profiles can refer to the same Drive path. Serialize
        // the absence check and mkdir across those aliases in this workspace.
        let _creation = self
            .drive_folder_creation
            .try_lock()
            .map_err(|_| anyhow!("Another Drive folder creation is already active"))?;
        let result = async {
            validate_drive_folder_profile(&profile)?;
            let expected = dto::fingerprint(&profile)?;
            let scope = provider_health_scope(&profile)?;
            let store = self.store.clone();
            let id = provider_id.to_owned();
            let guard: PublishGuard = Arc::new(move || {
                let current = store.snapshot()?;
                let profile = dto::provider_record(&current, &id)?;
                ensure!(
                    dto::fingerprint(profile)? == expected,
                    ProviderRootCreationFailure::AuthorityChanged
                );
                Ok(())
            });
            guard().map_err(|_| ProviderRootCreationFailure::AuthorityChanged)?;
            let access = self
                .access(provider_id, operation, true)
                .await
                .map_err(|_| ProviderProbeFailure::VaultAccess)?;
            trace.event("drive_folder", "started", "none");
            let report = self
                .engine
                .create_drive_folder(access, guard.clone())
                .await
                .map_err(|error| {
                    if let Some(failure) = error.downcast_ref::<ProviderProbeFailure>() {
                        anyhow!(*failure)
                    } else if let Some(failure) =
                        error.downcast_ref::<ProviderRootCreationFailure>()
                    {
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
            let store = self.store.clone();
            let id = provider_id.to_owned();
            tokio::task::spawn_blocking(move || {
                store.record_drive_folder_health(&id, &profile, &report)
            })
            .await
            .map_err(|_| ProviderProbeFailure::PersistHealth)?
            .map_err(|_| ProviderProbeFailure::PersistHealth)?;
            let current = self.snapshot()?;
            let provider = dto::provider_record(&current, provider_id)?;
            ensure!(
                provider["status"] == "connected" && provider_health_scope(provider)? == scope,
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
        trace.event("drive_folder", "ok", "verified");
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
            tokio::task::spawn_blocking(move ||
                store.complete_provider_reauthorization(&selected,expected,&credentials)).await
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
