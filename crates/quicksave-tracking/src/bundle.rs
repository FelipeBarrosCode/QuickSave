// SPDX-License-Identifier: GPL-3.0-only
//! Real immutable local bundle indexes. Discovery plans are never bundle DTOs.

use crate::{
    diagnostics::{self, RootContext, RootFailures},
    model::{
        self, validate_absolute, validate_id, validate_name, validate_relative, ApprovedRoot,
        RootIdentity, Snapshot, SnapshotAnalysis, SnapshotSummary, TrackedSoftware, TrackingPolicy,
        MAX_BASELINE_BYTES, MAX_FILES, MAX_ROOTS, MAX_SOFTWARE,
    },
    preserve_grant_batch_denial, scan, sidecar, verify_exact_grant_batch, Runtime, Scheduler,
    Tracker, TrackingStore,
};
use anyhow::{bail, ensure, Context, Result};
use quicksave_platform::SafeRoot;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
};

/// Candidate-level progress, not per-file progress or app-consistent capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMaterializationProgress {
    /// Settled candidates, including rejected and duplicate candidates.
    pub completed_applications: usize,
    /// Successfully materialized bundles in this batch, including partial bundles.
    pub indexed_applications: usize,
    pub total_applications: usize,
    /// Validated display name (at most 512 UTF-8 bytes, no controls), only while active.
    pub current_app: Option<String>,
    pub phase: &'static str,
}

fn report_materialization_progress(
    progress: &dyn Fn(BundleMaterializationProgress),
    completed: usize,
    indexed: usize,
    total: usize,
    candidate: Option<&Value>,
) {
    progress(BundleMaterializationProgress {
        completed_applications: completed,
        indexed_applications: indexed,
        total_applications: total,
        current_app: candidate
            .and_then(|value| value["displayName"].as_str())
            .filter(|name| validate_name(name).is_ok())
            .map(str::to_owned),
        phase: "materializing_real_file_indices",
    });
}

#[cfg(test)]
mod progress_tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn progress_display_names_are_bounded_and_control_free() {
        let events = RefCell::new(Vec::new());
        let callback = |event| events.borrow_mut().push(event);
        for name in [
            json!(null),
            json!(""),
            json!("bad\nname"),
            json!("a".repeat(513)),
            json!("é".repeat(257)),
        ] {
            report_materialization_progress(
                &callback,
                0,
                0,
                1,
                Some(&json!({"displayName": name})),
            );
            assert_eq!(events.borrow().last().unwrap().current_app, None);
        }
        let name = "é".repeat(256);
        report_materialization_progress(&callback, 0, 0, 1, Some(&json!({"displayName": name})));
        assert_eq!(
            events.borrow().last().unwrap().current_app.as_deref(),
            Some(name.as_str())
        );
    }

    #[test]
    fn progress_counts_distinguish_completed_from_indexed() {
        let events = RefCell::new(Vec::new());
        let callback = |event| events.borrow_mut().push(event);
        let candidate = json!({"displayName": "Fixture"});
        report_materialization_progress(&callback, 0, 0, 2, Some(&candidate));
        report_materialization_progress(&callback, 1, 1, 2, None);
        report_materialization_progress(&callback, 1, 1, 2, Some(&candidate));
        report_materialization_progress(&callback, 2, 1, 2, None);
        let events = events.into_inner();
        assert_eq!(
            events
                .iter()
                .map(|e| (e.completed_applications, e.indexed_applications))
                .collect::<Vec<_>>(),
            [(0, 0), (1, 1), (1, 1), (2, 1)]
        );
        assert!(events
            .iter()
            .all(|e| e.total_applications == 2 && e.phase == "materializing_real_file_indices"));
        assert_eq!(events[3].current_app, None);
    }
}

const MAX_BASES: usize = 64;
const MAX_DIAGNOSTICS: usize = 256;
const MAX_DIAGNOSTIC_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CONCURRENT_PREPARATIONS: usize = 2;

#[derive(Default)]
struct PreparationState {
    active: usize,
    volumes: BTreeSet<u64>,
}

/// Bounds transient immutable snapshots across concurrent native batches and
/// avoids competing recursive walks on the same volume. This is admission only:
/// it grants no source authority and is held until the candidate is finalized.
#[derive(Default)]
pub(crate) struct PreparationAdmission {
    state: Mutex<PreparationState>,
    changed: Condvar,
}

impl PreparationAdmission {
    fn acquire(&self, volumes: &BTreeSet<u64>) -> Result<PreparationGuard<'_>> {
        ensure!(
            !volumes.is_empty(),
            "materialization preparation has no native volume"
        );
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("materialization preparation lock poisoned"))?;
        while state.active >= MAX_CONCURRENT_PREPARATIONS
            || volumes.iter().any(|volume| state.volumes.contains(volume))
        {
            state = self
                .changed
                .wait(state)
                .map_err(|_| anyhow::anyhow!("materialization preparation lock poisoned"))?;
        }
        state.active += 1;
        state.volumes.extend(volumes.iter().copied());
        Ok(PreparationGuard {
            admission: self,
            volumes: volumes.clone(),
        })
    }
}

struct PreparationGuard<'a> {
    admission: &'a PreparationAdmission,
    volumes: BTreeSet<u64>,
}

impl Drop for PreparationGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.admission.state.lock() {
            state.active = state.active.saturating_sub(1);
            for volume in &self.volumes {
                state.volumes.remove(volume);
            }
            self.admission.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod preparation_admission_tests {
    use super::*;
    use std::{
        sync::{mpsc, Arc},
        time::Duration,
    };

    fn volumes(volume: u64) -> BTreeSet<u64> {
        BTreeSet::from([volume])
    }

    #[test]
    fn new_membership_reservation_rejects_workspace_uncertainty_race() {
        ensure_materialization_revision(None, None, 7, 7).unwrap();
        let error = ensure_materialization_revision(None, None, 7, 8).unwrap_err();
        assert!(error.to_string().contains("workspace uncertainty changed"));
    }

    #[test]
    fn admission_bounds_candidates_serializes_volumes_and_wakes_waiters() {
        let admission = Arc::new(PreparationAdmission::default());
        let first = admission.acquire(&volumes(1)).unwrap();
        let second = admission.acquire(&volumes(2)).unwrap();

        let (started, started_rx) = mpsc::channel();
        let (acquired, acquired_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let worker_admission = admission.clone();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            let _guard = worker_admission.acquire(&volumes(3)).unwrap();
            acquired.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.recv().unwrap();
        assert!(acquired_rx
            .recv_timeout(Duration::from_millis(100))
            .is_err());
        drop(second);
        acquired_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        release.send(()).unwrap();
        worker.join().unwrap();

        let (started, started_rx) = mpsc::channel();
        let (acquired, acquired_rx) = mpsc::channel();
        let worker_admission = admission.clone();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            let _guard = worker_admission.acquire(&volumes(1)).unwrap();
            acquired.send(()).unwrap();
        });
        started_rx.recv().unwrap();
        assert!(acquired_rx
            .recv_timeout(Duration::from_millis(100))
            .is_err());
        drop(first);
        acquired_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IdentityPolicy {
    allowed_app_ids: BTreeSet<String>,
    allow_new_verified_apps: bool,
    allowed_evidence_kinds: BTreeSet<String>,
    allow_native_installation_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BaseDirectory {
    id: String,
    path: PathBuf,
    identity: RootIdentity,
    allowed_roles: BTreeSet<String>,
    ownership_rules: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrollmentPolicy {
    version: u32,
    policy_id: String,
    role_policy_version: u32,
    source: String,
    enabled: bool,
    base_directories: Vec<BaseDirectory>,
    app_identity_policy: IdentityPolicy,
    excluded_paths: Vec<PathBuf>,
    #[serde(default)]
    provider_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AutoEnrollment {
    pub policy_scope: Value,
    pub policy_grant: Value,
    pub discovery_scope: Value,
    pub discovery_grant: Value,
    pub app_evidence_hash: String,
    pub identity_evidence: Value,
    pub unresolved_roots: Value,
    pub unresolved_reasons: Value,
    pub roots_complete: bool,
    #[serde(default)]
    pub candidate_hash: String,
}

#[derive(Debug)]
pub(crate) struct EnrollmentGrantDenied;

impl std::fmt::Display for EnrollmentGrantDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("automatic enrollment policy/discovery authority is invalid or revoked")
    }
}

impl std::error::Error for EnrollmentGrantDenied {}

impl AutoEnrollment {
    pub(crate) fn has_failed_roots(&self) -> bool {
        self.failed_roots().next().is_some()
    }

    pub(crate) fn has_installation_projection(&self) -> bool {
        self.failed_roots()
            .any(|root| root["code"] == "windows_installation_projected")
    }

    fn failed_roots(&self) -> impl Iterator<Item = &Value> {
        self.unresolved_roots
            .as_array()
            .into_iter()
            .flatten()
            .filter(|root| {
                root["preventsFullScopeCapture"] == true
                    || root["code"] == "native_root_index_unavailable"
                    || root["code"] == "container_boundary_indexed_via_verified_children"
            })
    }

    fn unavailable_roots(&self) -> impl Iterator<Item = &Value> {
        self.failed_roots()
            .filter(|root| !intentional_omission(root))
    }

    pub(crate) fn root_failure_message(&self) -> Option<String> {
        // A signed policy omission still prevents complete-application capture,
        // but is not a native permission/integrity error.
        let first = self.unavailable_roots().next()?;
        Some(diagnostics::bounded_message(format_args!(
            "{} native application root scope(s) unresolved; explicitly partial coverage. {}",
            self.unavailable_roots().count(),
            first["message"]
                .as_str()
                .unwrap_or("Native root indexing failed.")
        )))
    }

    pub(crate) fn binding(&self) -> Value {
        json!({
            "policyHash": digest(&self.policy_scope).unwrap_or_default(),
            "discoveryHash": digest(&self.discovery_scope).unwrap_or_default(),
            "appEvidenceHash": self.app_evidence_hash,
            "candidateHash": self.candidate_hash,
            "coverageHash": digest(&json!({
                "rootsComplete": self.roots_complete,
                "unresolvedRoots": self.unresolved_roots,
                "unresolvedReasons": self.unresolved_reasons,
            })).unwrap_or_default(),
        })
    }

    pub(crate) fn grant_checks(&self) -> Result<[(&str, &Value, &Value); 2]> {
        model::bounded_json(&self.policy_scope, 512 * 1024)?;
        Ok([
            (
                "app_tracking_policy",
                &self.policy_scope,
                &self.policy_grant,
            ),
            (
                "bundle_discovery",
                &self.discovery_scope,
                &self.discovery_grant,
            ),
        ])
    }

    fn verify(&self, store: &dyn TrackingStore) -> Result<EnrollmentPolicy> {
        let checks = self.grant_checks()?;
        let verified = verify_exact_grant_batch(store, checks)
            .map(|results| results == [true, true])
            .or_else(|error| {
                preserve_grant_batch_denial(error, || Self::verify_grants_in_order(store, checks))
            })?;
        self.verify_policy_binding(verified)
    }

    fn verify_grants_in_order(
        store: &dyn TrackingStore,
        checks: [(&str, &Value, &Value); 2],
    ) -> Result<bool> {
        for (kind, scope, grant) in checks {
            if !store.verify_grant(kind, scope, grant)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn verify_policy_binding(&self, verified: bool) -> Result<EnrollmentPolicy> {
        ensure!(verified, EnrollmentGrantDenied);
        ensure!(
            self.discovery_scope["version"] == 1
                && self.discovery_scope["source"] == "verified_native_discovery"
                && self.discovery_scope["policyHash"] == digest(&self.policy_scope)?,
            "discovery attestation does not bind this native policy"
        );
        let parsed = EnrollmentPolicy::deserialize(&self.policy_scope)?;
        ensure!(
            parsed.version == 1
                && parsed.role_policy_version == 1
                && parsed.enabled
                && parsed.source == "verified_native_discovery",
            "automatic tracking policy is disabled/unsupported"
        );
        Ok(parsed)
    }

    pub(crate) fn revalidate_native(
        &self,
        store: &dyn TrackingStore,
        policy: &TrackingPolicy,
    ) -> Result<()> {
        self.verify(store)?.pin(policy)?;
        Ok(())
    }

    /// Native-only check for the same enrollment already authenticated under
    /// the Tracker apps guard. Standalone callers must use revalidate_native.
    pub(crate) fn check_authenticated_native_bases(&self, policy: &TrackingPolicy) -> Result<()> {
        EnrollmentPolicy::deserialize(&self.policy_scope)?.pin(policy)?;
        Ok(())
    }

    fn verify_record(&self, record: &TrackedSoftware, store: &dyn TrackingStore) -> Result<()> {
        self.verify(store)?;
        self.verify_record_evidence(record)
    }

    pub(crate) fn verify_record_in_order(
        &self,
        record: &TrackedSoftware,
        store: &dyn TrackingStore,
    ) -> Result<()> {
        let verified = Self::verify_grants_in_order(store, self.grant_checks()?)?;
        self.verify_policy_binding(verified)?;
        self.verify_record_evidence(record)
    }

    pub(crate) fn verify_record_bindings(
        &self,
        record: &TrackedSoftware,
        verified: [bool; 2],
    ) -> Result<()> {
        self.verify_policy_binding(verified == [true, true])?;
        self.verify_record_evidence(record)
    }

    fn verify_record_evidence(&self, record: &TrackedSoftware) -> Result<()> {
        ensure!(
            self.app_evidence_hash
                == digest(&json!({
                    "appId": record.app_id,
                    "identityEvidence": self.identity_evidence,
                    "roots": record.roots.iter().map(scan::root_request).collect::<Vec<_>>(),
                }))?,
            "automatic source-root/evidence proofs were altered"
        );
        Ok(())
    }
}

fn intentional_omission(root: &Value) -> bool {
    matches!(
        root["code"].as_str(),
        Some(
            "unselected_role"
                | "data_only_container_boundary_omitted"
                | "container_boundary_indexed_via_verified_children"
                | "windows_installation_projected"
        )
    )
}

impl EnrollmentPolicy {
    fn pin(&self, policy: &TrackingPolicy) -> Result<Vec<(BaseDirectory, scan::PinnedRoot)>> {
        ensure!(
            self.version == 1
                && self.role_policy_version == 1
                && self.enabled
                && self.source == "verified_native_discovery",
            "unsupported or disabled automatic tracking policy"
        );
        validate_id(&self.policy_id)?;
        ensure!(
            !self.base_directories.is_empty() && self.base_directories.len() <= MAX_BASES,
            "invalid automatic enrollment base count"
        );
        ensure!(
            self.excluded_paths.len() <= 128,
            "too many native policy exclusions"
        );
        for path in &self.excluded_paths {
            validate_absolute(path)?;
        }
        let identities = &self.app_identity_policy;
        ensure!(
            identities.allowed_app_ids.len() <= MAX_SOFTWARE,
            "too many allowed app identities"
        );
        for id in &identities.allowed_app_ids {
            validate_id(id)?;
        }
        validate_rules(&identities.allowed_evidence_kinds)?;
        let mut ids = BTreeSet::new();
        let mut native_ids = BTreeSet::new();
        let mut pinned = Vec::new();
        for base in &self.base_directories {
            validate_id(&base.id)?;
            validate_absolute(&base.path)?;
            ensure!(
                !wide_home_base(&base.path),
                "a filesystem/home root is not an automatic enrollment base"
            );
            ensure!(
                ids.insert(base.id.clone())
                    && native_ids.insert((base.identity.device, base.identity.file_id)),
                "duplicate automatic enrollment base identity"
            );
            ensure!(
                !base.allowed_roles.is_empty() && base.allowed_roles.len() <= 10,
                "automatic enrollment has no bounded role policy"
            );
            for role in &base.allowed_roles {
                ensure!(is_role(role), "unsupported automatic enrollment role");
            }
            validate_rules(&base.ownership_rules)?;
            // Bases are authority anchors, not whole-tree read permission.
            // Opening/checking them never enumerates unapproved siblings.
            let root = ApprovedRoot {
                id: base.id.clone(),
                path: base.path.clone(),
                role: "manual".into(),
                identity: base.identity.clone(),
                allowed_files: None,
                source: None,
            };
            for component in base.path.components() {
                if let std::path::Component::Normal(name) = component {
                    ensure!(
                        !model::is_secret_component(
                            name.to_str().context("non-UTF8 base component")?
                        ),
                        "an enrollment base is excluded"
                    );
                }
            }
            for excluded in std::iter::once(&policy.data_dir)
                .chain(policy.excluded_paths.iter())
                .chain(self.excluded_paths.iter())
            {
                ensure!(
                    !base.path.starts_with(excluded),
                    "automatic enrollment base is inside protected state"
                );
            }
            pinned.push((base.clone(), scan::PinnedRoot::open(&root)?));
        }
        if let Some(provider) = &self.provider_id {
            validate_id(provider)?;
        }
        Ok(pinned)
    }
}

pub(crate) fn wide_home_base(path: &Path) -> bool {
    // Count normal components, not "/" or Windows drive/UNC prefixes. In
    // particular /Applications is a valid pinned BASE, never a whole-root grant.
    let names: Vec<_> = path
        .components()
        .filter_map(|component| {
            if let std::path::Component::Normal(name) = component {
                name.to_str()
            } else {
                None
            }
        })
        .collect();
    names.is_empty()
        || (names
            .first()
            .is_some_and(|name| matches!(*name, "Users" | "home"))
            && names.len() <= 2)
        || matches!(
            path.to_str(),
            Some("/root" | "/var/root" | "/private/var/root")
        )
        || std::env::var_os("HOME").is_some_and(|home| path == Path::new(&home))
}

fn validate_rules(rules: &BTreeSet<String>) -> Result<()> {
    ensure!(
        !rules.is_empty() && rules.len() <= 64,
        "invalid identity/ownership rule count"
    );
    for rule in rules {
        validate_id(rule)?;
        ensure!(
            known_evidence(rule),
            "unknown evidence rule cannot authorize automatic roots"
        );
    }
    Ok(())
}

// Routing only: callers must still prove containment through pinned handles.
// Component comparison prevents sibling-prefix matches and never treats the
// base itself (including a differently cased spelling) as an owned child.
fn strict_lexical_descendant(path: &Path, base: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut parts = path.components();
        for component in base.components() {
            let Some(part) = parts.next() else {
                return false;
            };
            let (Some(part), Some(component)) =
                (part.as_os_str().to_str(), component.as_os_str().to_str())
            else {
                return false;
            };
            if part.to_lowercase() != component.to_lowercase() {
                return false;
            }
        }
        parts.next().is_some()
    }
    #[cfg(not(windows))]
    {
        path != base && path.starts_with(base)
    }
}

fn known_evidence(kind: &str) -> bool {
    matches!(
        kind,
        "native_installation_handle"
            | "native_mapping_root_handle"
            | "native_approved_learned_association"
            | "native_executable_handle"
            | "cf_bundle_identifier"
            | "cf_bundle_executable_native_handle"
            | "validated_signed_bundle_identifier"
            | "exact_cf_bundle_identifier_path"
            | "cf_bundle_identifier_and_executable_handle"
            | "container_metadata_identifier"
            | "validated_signed_application_group"
            | "xdg_desktop_file_id"
            | "exact_flatpak_desktop_identifier"
            | "exact_namespaced_desktop_id_path"
            | "xdg_desktop_or_flatpak_identifier"
            | "exact_numeric_steam_app_id"
            | "exact_steam_appmanifest_id_and_installdir"
            | "inventory_approved_exact_steam_app_id_userdata_path"
            | "windows_registry_or_package_identity"
            | "exact_windows_package_family"
            | "reviewed_exact_windows_product_mapping"
            | "reviewed_exact_product_mapping"
            | "reviewed_linux_package_link"
    )
}

fn is_role(role: &str) -> bool {
    matches!(
        role,
        "installation"
            | "runtime"
            | "save"
            | "config"
            | "container"
            | "group_container"
            | "data"
            | "installer"
    )
}

fn role(classification: &str) -> Result<&str> {
    match classification {
        "install" => Ok("installation"),
        role if is_role(role) => Ok(role),
        _ => bail!("unresolved/unknown root classification cannot be indexed"),
    }
}

fn native_role(classification: &str) -> &str {
    match classification {
        "container" | "group_container" | "data" => "save",
        "installer" => "installation",
        other => other,
    }
}

/// Coverage decisions operate on authenticated declarations only. They neither
/// inspect the filesystem nor turn an omitted root into native authority.
struct RootDeclaration {
    classification: String,
    roles: BTreeSet<String>,
}

impl RootDeclaration {
    fn parse(root: &Value) -> Result<Self> {
        ensure!(root.is_object(), "invalid candidate root declaration");
        ensure!(
            root["status"] == "verified_candidate",
            "a proposed/unresolved root is not native authority"
        );
        validate_id(
            root["rootId"]
                .as_str()
                .context("candidate root ID is missing")?,
        )?;
        validate_absolute(Path::new(
            root["path"]
                .as_str()
                .context("candidate root path is missing")?,
        ))?;
        let classification = role(
            root["classification"]
                .as_str()
                .context("root classification is missing")?,
        )?;
        let roles = match root.get("roles") {
            None => BTreeSet::from([native_role(classification).to_owned()]),
            Some(value) => {
                let values = value
                    .as_array()
                    .context("invalid source roles declaration")?;
                ensure!(
                    !values.is_empty() && values.len() <= 10,
                    "invalid source role count"
                );
                values
                    .iter()
                    .map(|value| {
                        role(value.as_str().context("invalid source role")?)
                            .map(|role| native_role(role).to_owned())
                    })
                    .collect::<Result<BTreeSet<_>>>()?
            }
        };
        candidate_identity(&root["nativeIdentity"])?;
        evidence_kinds(&root["evidence"])?;
        let ownership = root["ownership"]
            .as_str()
            .context("source root lacks native ownership evidence")?;
        ensure!(
            !matches!(
                ownership,
                "" | "unresolved" | "excluded" | "unknown" | "user_review"
            ),
            "unowned root cannot be automatically enrolled"
        );
        Ok(Self {
            classification: classification.into(),
            roles,
        })
    }

    fn unselected(&self, selected: &BTreeSet<String>) -> bool {
        !selected.contains(native_role(&self.classification)) && self.roles.is_disjoint(selected)
    }
}

enum RootOmission {
    UnselectedRole,
    DataOnlyContainerBoundary,
}

impl RootOmission {
    fn diagnostic(&self, root: &Value) -> Value {
        let (code, message) = match self {
            Self::UnselectedRole => ("unselected_role",
                "This known root role was not selected by native policy; it was not opened or indexed."),
            Self::DataOnlyContainerBoundary => ("data_only_container_boundary_omitted",
                "Data-only policy does not capture a whole macOS container; only independently verified selected child roots may be indexed."),
        };
        json!({
            "rootId":root["rootId"], "path":root["path"],
            "classification":root["classification"], "roles":root["roles"],
            "code":code, "message":message, "omitted":true,
            "preventsFullScopeCapture":true, "complete":false,
            "trackingAuthorized":false, "uploadAuthorized":false,
        })
    }
}

fn has_data_ownership(kinds: &BTreeSet<String>) -> bool {
    kinds.iter().any(|kind| {
        matches!(
            kind.as_str(),
            "exact_cf_bundle_identifier_path"
                | "container_metadata_identifier"
                | "validated_signed_application_group"
                | "exact_flatpak_desktop_identifier"
                | "exact_namespaced_desktop_id_path"
                | "inventory_approved_exact_steam_app_id_userdata_path"
                | "exact_windows_package_family"
                | "reviewed_exact_windows_product_mapping"
                | "reviewed_exact_product_mapping"
                | "native_approved_learned_association"
        )
    })
}

#[cfg(test)]
mod windows_ownership_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_base_routing_uses_whole_components_and_rejects_equal_bases() {
        let base = Path::new(r"C:\Fixture\Programs");
        for child in [
            r"c:\fixture\PROGRAMS\App",
            "c:/FIXTURE/Programs/App",
            r"C:\Fixture\Programs\App\data",
        ] {
            assert!(strict_lexical_descendant(Path::new(child), base), "{child}");
        }
        for outside in [
            r"C:\Fixture\Programs",
            r"c:\fixture\PROGRAMS",
            r"C:\Fixture\ProgramsOther\App",
            r"D:\Fixture\Programs\App",
            r"C:\Fixture",
        ] {
            assert!(
                !strict_lexical_descendant(Path::new(outside), base),
                "{outside}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_case_routing_still_requires_real_handle_containment() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("Programs");
        let child = base.join("Application");
        let outside = temp.path().join("ProgramsOther");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let case_base = PathBuf::from(base.to_str().unwrap().to_uppercase());
        assert!(strict_lexical_descendant(&child, &case_base));
        let pin = |path: &Path| {
            let identity = SafeRoot::open(path).unwrap().identity().unwrap();
            scan::PinnedRoot::open(&ApprovedRoot {
                id: "synthetic-root".into(),
                path: path.to_owned(),
                role: "installation".into(),
                identity: RootIdentity {
                    device: identity.device,
                    file_id: identity.file_id,
                },
                allowed_files: None,
                source: None,
            })
            .unwrap()
        };
        let base_pin = pin(&case_base);
        assert!(pin(&child).is_inside(&base_pin).unwrap());
        assert!(!pin(&outside).is_inside(&base_pin).unwrap());
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_base_routing_remains_case_sensitive() {
        assert!(strict_lexical_descendant(
            Path::new("/fixture/Programs/App"),
            Path::new("/fixture/Programs")
        ));
        assert!(!strict_lexical_descendant(
            Path::new("/fixture/programs/App"),
            Path::new("/fixture/Programs")
        ));
    }

    #[test]
    fn validated_package_mapping_is_narrow_data_evidence_not_registry_identity() {
        let package = BTreeSet::from(["exact_windows_package_family".to_owned()]);
        assert!(validate_rules(&package).is_ok());
        assert!(has_data_ownership(&package));
        for generic in [
            "windows_registry_or_package_identity",
            "native_installation_handle",
            "native_executable_handle",
        ] {
            let evidence = BTreeSet::from([generic.to_owned()]);
            assert!(validate_rules(&evidence).is_ok());
            assert!(!has_data_ownership(&evidence));
        }
        let guessed = BTreeSet::from(["windows_package_display_name".to_owned()]);
        assert!(validate_rules(&guessed).is_err());
        assert!(!has_data_ownership(&guessed));
    }
}

pub(crate) fn digest(value: &Value) -> Result<String> {
    serialized_digest(value, 512 * 1024 * 1024)
}

fn serialized_digest<T: Serialize + ?Sized>(value: &T, max: u64) -> Result<String> {
    struct HashWriter {
        hash: blake3::Hasher,
        written: u64,
        max: u64,
    }
    impl Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written = self
                .written
                .checked_add(bytes.len() as u64)
                .filter(|size| *size <= self.max)
                .ok_or_else(|| std::io::Error::other("native authority exceeds metadata limit"))?;
            self.hash.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = HashWriter {
        hash: blake3::Hasher::new(),
        written: 0,
        max,
    };
    serde_json::to_writer(&mut writer, value)?;
    Ok(writer.hash.finalize().to_hex().to_string())
}

/// Converts only genuine native directory/file identities; no path hash or
/// display-name fallback. Foreign-platform IDs cannot authorize local roots.
fn candidate_identity(value: &Value) -> Result<(RootIdentity, bool)> {
    let directory = match value["kind"].as_str() {
        Some("directory") => true,
        Some("regular_file") => false,
        _ => bail!("candidate kind is not a no-follow native directory/regular file"),
    };
    let identity = match value["platform"].as_str() {
        Some("unix") => {
            ensure!(cfg!(unix), "Unix identities cannot authorize Windows roots");
            RootIdentity {
                device: value["device"]
                    .as_u64()
                    .context("candidate device identity is missing")?,
                file_id: [
                    value["inode"]
                        .as_u64()
                        .context("candidate inode identity is missing")?,
                    0,
                ],
            }
        }
        Some("windows") => {
            ensure!(
                cfg!(windows),
                "Windows identities cannot authorize Unix roots"
            );
            decode_windows_identity(value)?
        }
        _ => bail!("candidate has no supported actual native identity"),
    };
    Ok((identity, directory))
}

/// Exact FILE_ID_128 byte layout used by both Windows native adapters. Pure
/// decoding is portable; using it as native authority is Windows-host-only.
pub(crate) fn decode_windows_identity(value: &Value) -> Result<RootIdentity> {
    let device = value["volume_serial"]
        .as_u64()
        .context("Windows volume identity is missing")?;
    let bytes = value["file_id"]
        .as_array()
        .context("Windows 128-bit file ID is missing")?;
    ensure!(
        bytes.len() == 16,
        "Windows identity must retain all 128 bits"
    );
    let mut id = [0_u8; 16];
    for (index, byte) in bytes.iter().enumerate() {
        id[index] = u8::try_from(byte.as_u64().context("invalid Windows file ID byte")?)?;
    }
    ensure!(
        id != [0; 16],
        "Windows native file ID cannot be fabricated as zero"
    );
    Ok(RootIdentity {
        device,
        file_id: [
            u64::from_le_bytes(id[..8].try_into()?),
            u64::from_le_bytes(id[8..].try_into()?),
        ],
    })
}

fn evidence_kinds(value: &Value) -> Result<BTreeSet<String>> {
    let entries = value
        .as_array()
        .context("native identity evidence is missing")?;
    ensure!(
        !entries.is_empty() && entries.len() <= 64,
        "invalid native evidence count"
    );
    let mut kinds = BTreeSet::new();
    for entry in entries {
        model::bounded_json(entry, 8192)?;
        let kind = entry["kind"]
            .as_str()
            .context("identity evidence kind is missing")?;
        ensure!(
            known_evidence(kind),
            "unknown evidence is diagnostic, not root authority"
        );
        let identifier = entry["identifier"]
            .as_str()
            .context("identity evidence identifier is missing")?;
        validate_id(identifier)?;
        kinds.insert(kind.to_owned());
    }
    Ok(kinds)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Sidecar {
    pub name: String,
    pub hash: String,
    pub grant: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BundleIndexSource {
    pub version: u32,
    pub revision_id: String,
    pub snapshot_identity: String,
    pub indexed_at: String,
    pub content_state: String,
    pub file_count: u64,
    pub logical_bytes: u64,
    pub directory_count: u64,
    pub symlink_count: u64,
    pub roots: Vec<Value>,
    pub coverage: String,
    pub tracking_scope_hash: String,
    #[serde(default)]
    pub capture_receipt_hash: Option<String>,
    pub index: Sidecar,
    pub manifest: Sidecar,
}

impl BundleIndexSource {
    /// Authenticate the cached native references without reading source files
    /// or rereading/rehashing whole persisted index/manifest documents per page.
    pub(crate) fn verify_reference_grants(
        &self,
        tracking: &Value,
        store: &dyn TrackingStore,
    ) -> Result<()> {
        ensure!(
            self.version == 1 && self.tracking_scope_hash == digest(tracking)?,
            "native index reference no longer binds this tracking scope"
        );
        for reference in [&self.index, &self.manifest] {
            validate_relative(&reference.name)?;
            ensure!(
                !reference.name.contains('/')
                    && reference.hash.len() == 64
                    && reference.hash.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "native index/manifest reference is invalid or revoked"
            );
        }
        let index_scope = self.scope(tracking, "index", &self.index.name, &self.index.hash);
        let manifest_scope = self.scope(
            tracking,
            "manifest",
            &self.manifest.name,
            &self.manifest.hash,
        );
        ensure!(
            verify_exact_grant_batch(
                store,
                [
                    ("bundle_index", &index_scope, &self.index.grant),
                    ("bundle_manifest", &manifest_scope, &self.manifest.grant),
                ]
            )? == [true, true],
            "native index/manifest reference is invalid or revoked"
        );
        Ok(())
    }

    pub(crate) fn sanitized(&self) -> Value {
        json!({
            "revisionId": self.revision_id, "snapshotIdentity": self.snapshot_identity,
            "indexedAt": self.indexed_at, "contentState": self.content_state,
            "fileCount": self.file_count, "logicalBytes": self.logical_bytes,
            "directoryCount": self.directory_count, "symlinkCount": self.symlink_count,
            "roots": self.roots, "coverage": self.coverage,
            "coverageScope": "approved_evidenced_roots_only",
            "consistency": "validated_stable_files_not_application_atomic",
            "payloadReadability": "not_established",
            "cloudCommitted": false
        })
    }

    fn scope(&self, tracking: &Value, kind: &str, name: &str, hash: &str) -> Value {
        json!({
            "version": 1, "tracking": tracking, "revisionId": self.revision_id,
            "snapshotIdentity": self.snapshot_identity, "kind": kind,
            "name": name, "hash": hash,
        })
    }

    pub(crate) fn certificate(&self, record: &TrackedSoftware) -> Value {
        json!({
            "revisionId": self.revision_id,
            "scope": self.scope(&record.tracking_scope(), "manifest", &self.manifest.name, &self.manifest.hash),
            "reference": self.manifest,
        })
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RootCounts {
    files: u64,
    bytes: u64,
    directories: u64,
    links: u64,
}

// Borrowed, invocation-local summaries only: never reuse observations across
// captures or authority changes. Storage is bounded by validated root count.
#[cfg(test)]
fn summarize_roots<'a>(
    nodes: impl Iterator<Item = &'a model::Node>,
) -> Result<BTreeMap<&'a str, RootCounts>> {
    let mut summaries = BTreeMap::<&str, RootCounts>::new();
    for node in nodes {
        let counts = summaries.entry(node.root_id.as_str()).or_default();
        if node.directory {
            counts.directories += 1;
        } else if node.link.is_some() {
            counts.links += 1;
        } else {
            counts.files += 1;
            counts.bytes = counts
                .bytes
                .checked_add(node.size)
                .context("root logical byte count overflow")?;
        }
    }
    Ok(summaries)
}

#[cfg(test)]
mod summary_tests {
    use super::*;
    use std::{cell::Cell, time::Instant};

    fn node(root: usize, index: usize) -> model::Node {
        model::Node {
            root_id: format!("root-{root}"),
            path: format!("node-{index}"),
            directory: index % 4 == 0,
            size: 17,
            stamp: None,
            hash: None,
            link: None,
            metadata: None,
        }
    }

    #[test]
    fn immutable_summary_matches_reference_with_one_visit_per_node() {
        let nodes: Vec<_> = (0..48)
            .flat_map(|root| (0..1000).map(move |i| node(root, i)))
            .collect();
        let before_visits = Cell::new(0_u64);
        let start = Instant::now();
        let mut expected = BTreeMap::new();
        for root in 0..48 {
            let id = format!("root-{root}");
            let mut counts = RootCounts::default();
            for node in nodes.iter().filter(|node| {
                before_visits.set(before_visits.get() + 1);
                node.root_id == id
            }) {
                if node.directory {
                    counts.directories += 1;
                } else {
                    counts.files += 1;
                    counts.bytes += node.size;
                }
            }
            expected.insert(id, counts);
        }
        let before_us = start.elapsed().as_micros();
        let after_visits = Cell::new(0_u64);
        let start = Instant::now();
        let actual = summarize_roots(
            nodes
                .iter()
                .inspect(|_| after_visits.set(after_visits.get() + 1)),
        )
        .unwrap();
        let after_us = start.elapsed().as_micros();
        assert_eq!(
            actual
                .iter()
                .map(|(id, c)| ((*id).to_owned(), *c))
                .collect::<BTreeMap<_, _>>(),
            expected
        );
        assert_eq!(before_visits.get(), 2_304_000);
        assert_eq!(after_visits.get(), 48_000);
        assert_eq!(
            actual.get("empty").copied().unwrap_or_default(),
            RootCounts::default()
        );
        eprintln!("summary fixture: before_visits={} after_visits={} before_us={before_us} after_us={after_us}", before_visits.get(), after_visits.get());
    }

    #[test]
    fn summaries_are_invocation_local_and_checked() {
        let workers: Vec<_> = (1..=4)
            .map(|size| {
                std::thread::spawn(move || {
                    let mut nodes = vec![node(0, 1)];
                    nodes[0].size = size;
                    assert_eq!(summarize_roots(nodes.iter()).unwrap()["root-0"].bytes, size);
                    nodes[0].size += 10;
                    assert_eq!(
                        summarize_roots(nodes.iter()).unwrap()["root-0"].bytes,
                        size + 10
                    );
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let mut nodes = vec![node(0, 1), node(0, 2)];
        nodes[0].size = u64::MAX;
        assert!(summarize_roots(nodes.iter()).is_err());
        assert!(summarize_roots(std::iter::empty()).unwrap().is_empty());
    }
}

pub(crate) fn write_index(
    snapshot: &Snapshot,
    record: &TrackedSoftware,
    store: &dyn TrackingStore,
    policy: &TrackingPolicy,
) -> Result<BundleIndexSource> {
    stage_index(snapshot, record, policy)?.finish_with_store(record, store)
}

pub(crate) struct StagedBundleIndex<'a> {
    snapshot: &'a Snapshot,
    analysis: SnapshotAnalysis,
    source: BundleIndexSource,
    // None denotes an existing, already signed exact revision.
    staging: Option<(SafeRoot, quicksave_platform::FileStamp)>,
}

pub(crate) fn stage_index<'a>(
    snapshot: &'a Snapshot,
    record: &TrackedSoftware,
    policy: &TrackingPolicy,
) -> Result<StagedBundleIndex<'a>> {
    let summary = snapshot.summarize(&record.roots)?;
    stage_index_inner(snapshot, summary, None, record, policy)
}

/// Background preparation also needs the digest before quota/fence admission.
/// Its inputs still bind the same immutable capture and record at finalize.
pub(crate) fn stage_index_analyzed<'a>(
    snapshot: &'a Snapshot,
    analysis: &SnapshotAnalysis,
    record: &TrackedSoftware,
    policy: &TrackingPolicy,
) -> Result<StagedBundleIndex<'a>> {
    stage_index_inner(
        snapshot,
        analysis.summary.clone(),
        Some(analysis),
        record,
        policy,
    )
}

fn stage_index_inner<'a>(
    snapshot: &'a Snapshot,
    summary: SnapshotSummary,
    analyzed: Option<&SnapshotAnalysis>,
    record: &TrackedSoftware,
    policy: &TrackingPolicy,
) -> Result<StagedBundleIndex<'a>> {
    let _timing = diagnostics::StageTimer::new(
        "tracking_index_persistence",
        record.roots.len(),
        snapshot.nodes.len(),
    );
    ensure!(
        summary.has_native_metadata,
        "real bundle index lacks required native metadata"
    );
    ensure!(
        record
            .roots
            .iter()
            .filter(|root| root.allowed_files.is_none())
            .all(|root| snapshot.root_metadata.contains_key(&root.id)
                && snapshot.root_stamps.contains_key(&root.id)),
        "real bundle index lacks empty/full native root metadata"
    );
    let scope_hash = digest(&record.tracking_scope())?;
    let receipt_hash = record.capture_receipt.as_ref().map(digest).transpose()?;
    let candidate = record.bundle_index_source.as_ref().filter(|previous| {
        previous.tracking_scope_hash == scope_hash && previous.capture_receipt_hash == receipt_hash
    });
    // Only an eligible prior reference needs a digest before opening a writer.
    // This avoids staging unreferenced files for unchanged snapshots.
    let measured_for_reuse = if let Some(analyzed) = analyzed {
        Some((analyzed.identity.clone(), analyzed.serialized_bytes))
    } else if candidate.is_some() {
        Some(snapshot.identity_and_size()?)
    } else {
        None
    };
    if let (Some(previous), Some((identity, bytes))) = (candidate, &measured_for_reuse) {
        if &previous.snapshot_identity == identity {
            return Ok(StagedBundleIndex {
                snapshot,
                analysis: SnapshotAnalysis {
                    identity: identity.clone(),
                    serialized_bytes: *bytes,
                    summary,
                },
                source: previous.clone(),
                staging: None,
            });
        }
    }
    quicksave_platform::ensure_private_directory(&policy.bundle_dir())?;
    let safe = SafeRoot::open(&policy.bundle_dir())?;
    let name = format!("index-{}.json", uuid::Uuid::new_v4());
    #[cfg(test)]
    INDEX_EMISSION_CALLS.set(INDEX_EMISSION_CALLS.get() + 1);
    let measurement = sidecar::write_json_measured(
        &safe,
        &name,
        snapshot,
        MAX_BASELINE_BYTES,
        "tracking snapshot exceeds metadata guard",
    )?;
    if let Some((identity, bytes)) = measured_for_reuse {
        ensure!(
            identity == measurement.hash && bytes == measurement.bytes,
            "emitted bundle index differs from immutable snapshot analysis"
        );
    }
    let (file, stamp) = safe.read_file(&name)?;
    ensure!(
        stamp.size == measurement.bytes,
        "staged native bundle index size changed"
    );
    drop(file);
    let analysis = SnapshotAnalysis {
        identity: measurement.hash,
        serialized_bytes: measurement.bytes,
        summary,
    };
    let source = new_index_source(record, &analysis, scope_hash, receipt_hash, name)?;
    Ok(StagedBundleIndex {
        snapshot,
        analysis,
        source,
        staging: Some((safe, stamp)),
    })
}

#[cfg(test)]
thread_local! {
    pub(crate) static INDEX_EMISSION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn new_index_source(
    record: &TrackedSoftware,
    analysis: &SnapshotAnalysis,
    scope_hash: String,
    receipt_hash: Option<String>,
    name: String,
) -> Result<BundleIndexSource> {
    let identity = &analysis.identity;
    let summary = &analysis.summary;
    let roots = record.roots.iter().map(|root| {
        let counts = summary
            .root_counts
            .get(&root.id)
            .copied()
            .unwrap_or_default();
        let files = counts.files;
        let bytes = counts.bytes;
        let directories = counts.directories;
        let links = counts.links;
        Ok(json!({
            "rootId": root.id, "role": root.role,
            "roles": root.source.as_ref().and_then(|s| s.get("roles")).cloned().unwrap_or_else(|| json!([root.role])),
            "fileCount": files, "logicalBytes": bytes, "directoryCount": directories,
            "symlinkCount": links, "scope": if root.allowed_files.is_some() { "selected_files" } else { "full_root" },
        }))
    }).collect::<Result<Vec<_>>>()?;
    let coverage = record
        .auto_enrollment
        .as_ref()
        .map_or("partial", |enrollment| {
            if enrollment.roots_complete
                && enrollment
                    .unresolved_roots
                    .as_array()
                    .is_some_and(Vec::is_empty)
                && enrollment
                    .unresolved_reasons
                    .as_array()
                    .is_some_and(Vec::is_empty)
            {
                "complete"
            } else {
                "partial"
            }
        });
    let content_state = if summary.content_verified {
        "content_verified"
    } else {
        "metadata_indexed"
    };
    let revision_id = format!(
        "bundle-revision-{}",
        digest(&json!({
            "version": 1, "tracking": scope_hash, "snapshot": identity, "coverage": coverage,
            "source": record.auto_enrollment.as_ref().map(AutoEnrollment::binding),
            "receipt": receipt_hash,
        }))?
    );
    Ok(BundleIndexSource {
        version: 1,
        revision_id,
        snapshot_identity: identity.clone(),
        indexed_at: String::new(), // Set at checked publication, not optimistic staging.
        content_state: content_state.into(),
        file_count: summary.file_count,
        logical_bytes: summary.logical_bytes,
        directory_count: summary.directory_count,
        symlink_count: summary.symlink_count,
        roots,
        coverage: coverage.into(),
        tracking_scope_hash: scope_hash,
        capture_receipt_hash: receipt_hash,
        index: Sidecar {
            name,
            hash: identity.clone(),
            grant: Value::Null,
        },
        manifest: Sidecar {
            name: String::new(),
            hash: String::new(),
            grant: Value::Null,
        },
    })
}

impl StagedBundleIndex<'_> {
    fn finish_with_store(
        &self,
        record: &TrackedSoftware,
        store: &dyn TrackingStore,
    ) -> Result<BundleIndexSource> {
        self.finish(record, &|kind, scope| {
            let grant = store.issue_grant(kind, scope)?;
            ensure!(
                store.verify_grant(kind, scope, &grant)?,
                "store did not issue an authenticated bundle sidecar"
            );
            Ok(grant)
        })
    }

    pub(crate) fn finish(
        &self,
        record: &TrackedSoftware,
        seal: &crate::ReconcileSidecarSigner<'_>,
    ) -> Result<BundleIndexSource> {
        let snapshot = self.snapshot;
        let mut source = self.source.clone();
        let Some((safe, stamp)) = &self.staging else {
            return Ok(source);
        };
        let tracking = record.tracking_scope();
        ensure!(
            source.tracking_scope_hash == digest(&tracking)?
                && source.capture_receipt_hash
                    == record.capture_receipt.as_ref().map(digest).transpose()?,
            "native bundle scope or receipt changed after index staging"
        );
        safe.verify_file(&source.index.name, stamp)?;
        source.indexed_at = chrono::Utc::now().to_rfc3339();
        source.index.grant = seal(
            "bundle_index",
            &source.scope(&tracking, "index", &source.index.name, &source.index.hash),
        )?;
        let previous = record
            .bundle_index_source
            .as_ref()
            .map(|old| old.certificate(record))
            .or_else(|| record.previous_bundle_manifest.clone());
        let manifest = json!({
            "schemaVersion": 1, "kind": "quicksave_local_bundle_manifest",
            "softwareId": record.id, "appId": record.app_id, "name": record.name,
            "sourceIdentity": record.source_identity,
            "revisionId": source.revision_id, "snapshotIdentity": source.snapshot_identity,
            "trackingScope": tracking, "contentState": source.content_state,
            "indexedAt": source.indexed_at, "index": source.index,
            "roots": record.roots, "rootMetadata": snapshot.root_metadata, "rootStamps": snapshot.root_stamps,
            "rootSummary": source.roots,
            "fileCount": source.file_count, "logicalBytes": source.logical_bytes,
            "directoryCount": source.directory_count, "symlinkCount": source.symlink_count,
            "coverage": source.coverage, "coverageScope": "approved_evidenced_roots_only",
            "identityEvidence": record.auto_enrollment.as_ref().map(|e| &e.identity_evidence),
            "unresolvedRoots": record.auto_enrollment.as_ref().map(|e| &e.unresolved_roots),
            "unresolvedReasons": record.auto_enrollment.as_ref().map(|e| &e.unresolved_reasons),
            "autoEnrollment": record.auto_enrollment.as_ref().map(AutoEnrollment::binding),
            "captureReceipt": record.capture_receipt,
            "previousRevision": previous,
            "applicationAtomic": false, "cloudCommitted": false,
            "payloadReadability": "not_established",
        });
        source.manifest = write_sidecar_bytes(safe, &manifest, "manifest")?;
        source.manifest.grant = seal(
            "bundle_manifest",
            &source.scope(
                &tracking,
                "manifest",
                &source.manifest.name,
                &source.manifest.hash,
            ),
        )?;
        Ok(source)
    }
}

fn write_sidecar_bytes<T: Serialize>(safe: &SafeRoot, value: &T, kind: &str) -> Result<Sidecar> {
    let name = format!("{kind}-{}.json", uuid::Uuid::new_v4());
    let hash = write_local_json(safe, &name, value)?;
    Ok(Sidecar {
        name,
        hash,
        grant: Value::Null,
    })
}

pub(crate) fn write_local_json<T: Serialize>(
    safe: &SafeRoot,
    name: &str,
    value: &T,
) -> Result<String> {
    write_local_json_bounded(safe, name, value, MAX_BASELINE_BYTES)
}

pub(crate) fn write_local_json_bounded<T: Serialize>(
    safe: &SafeRoot,
    name: &str,
    value: &T,
    max: u64,
) -> Result<String> {
    sidecar::write_json(
        safe,
        name,
        value,
        max,
        "bundle metadata exceeds bounded sidecar limit",
    )
}

fn read_sidecar_bytes(safe: &SafeRoot, reference: &Sidecar) -> Result<Vec<u8>> {
    #[cfg(all(test, any(unix, windows)))]
    saved_index_tests::SIDECAR_READS.set(saved_index_tests::SIDECAR_READS.get() + 1);
    let (file, stamp) = safe.read_file(&reference.name)?;
    ensure!(
        stamp.size <= MAX_BASELINE_BYTES,
        "bundle sidecar exceeds bounded size"
    );
    let mut bytes = Vec::new();
    file.take(MAX_BASELINE_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == stamp.size
            && blake3::hash(&bytes).to_hex().as_str() == reference.hash,
        "bundle sidecar content failed authentication"
    );
    safe.verify_file(&reference.name, &stamp)?;
    Ok(bytes)
}

pub(crate) fn load_index(
    record: &TrackedSoftware,
    store: &dyn TrackingStore,
    policy: &TrackingPolicy,
) -> Result<Option<Snapshot>> {
    let Some(source) = &record.bundle_index_source else {
        return Ok(None);
    };
    let root_count = record.roots.len();
    let _timing = diagnostics::StageTimer::new("tracking_saved_bundle_index_load", root_count, 0);
    let tracking = record.tracking_scope();
    ensure!(
        source.version == 1 && source.tracking_scope_hash == digest(&tracking)?,
        "bundle index was rebound to another native scope"
    );
    for reference in [&source.manifest, &source.index] {
        validate_relative(&reference.name)?;
        ensure!(!reference.name.contains('/'), "invalid bundle sidecar name");
        ensure!(
            reference.hash.len() == 64
                && reference.hash.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid bundle sidecar hash"
        );
    }
    // Check at this app's read boundary, not in the earlier tracking window:
    // other apps' hydration and callbacks can run before we get here.
    {
        let _grant_timing =
            diagnostics::StageTimer::new("tracking_saved_bundle_sidecar_grant", 0, 0);
        let manifest_scope = source.scope(
            &tracking,
            "manifest",
            &source.manifest.name,
            &source.manifest.hash,
        );
        let index_scope = source.scope(&tracking, "index", &source.index.name, &source.index.hash);
        ensure!(
            verify_exact_grant_batch(
                store,
                [
                    ("bundle_manifest", &manifest_scope, &source.manifest.grant),
                    ("bundle_index", &index_scope, &source.index.grant),
                ]
            )? == [true, true],
            "bundle sidecar authority is invalid or revoked"
        );
    }
    let safe = SafeRoot::open(&policy.bundle_dir())?;
    let bytes = read_sidecar_bytes(&safe, &source.manifest)?;
    let manifest_timing =
        diagnostics::StageTimer::new("tracking_saved_bundle_manifest_decode", root_count, 0);
    let manifest: Value = serde_json::from_slice(&bytes)?;
    drop(bytes);
    ensure!(
        manifest["revisionId"] == source.revision_id
            && manifest["snapshotIdentity"] == source.snapshot_identity
            && manifest["index"] == serde_json::to_value(&source.index)?
            && manifest["trackingScope"] == tracking,
        "bundle manifest/index binding changed"
    );
    ensure!(
        manifest["fileCount"] == source.file_count
            && manifest["logicalBytes"] == source.logical_bytes
            && manifest["directoryCount"] == source.directory_count
            && manifest["symlinkCount"] == source.symlink_count
            && manifest["rootSummary"] == json!(source.roots)
            && manifest["coverage"] == source.coverage
            && manifest["contentState"] == source.content_state
            && manifest["captureReceipt"] == json!(record.capture_receipt)
            && source.capture_receipt_hash
                == record.capture_receipt.as_ref().map(digest).transpose()?,
        "bundle summary was altered outside its authenticated manifest"
    );
    drop(manifest);
    drop(manifest_timing);
    // A valid index grant is not enough to open the file: the authenticated
    // manifest must also bind that exact reference.
    let bytes = read_sidecar_bytes(&safe, &source.index)?;
    let _decode_timing =
        diagnostics::StageTimer::new("tracking_saved_bundle_index_decode", root_count, 0);
    let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
    drop(bytes);
    snapshot.validate(&record.roots)?;
    ensure!(
        snapshot.identity()? == source.snapshot_identity
            && snapshot.counts()? == (source.file_count, source.logical_bytes)
            && snapshot
                .nodes
                .values()
                .filter(|node| node.directory)
                .count() as u64
                == source.directory_count
            && snapshot
                .nodes
                .values()
                .filter(|node| node.link.is_some())
                .count() as u64
                == source.symlink_count
            && (source.content_state == "content_verified") == snapshot.content_verified(),
        "bundle index does not match actual snapshot/counts"
    );
    Ok(Some(snapshot))
}

#[cfg(all(test, any(unix, windows)))]
mod saved_index_tests {
    use super::*;
    use std::{fs, sync::atomic::AtomicBool};

    thread_local! {
        pub(super) static SIDECAR_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[derive(Default)]
    struct Store {
        batches: Mutex<Vec<String>>,
        revoked: Mutex<Option<(&'static str, &'static str)>>,
        forced_result: Mutex<Option<Result<Vec<bool>>>>,
    }

    impl TrackingStore for Store {
        fn load_records(&self) -> Result<Vec<Value>> {
            unreachable!()
        }
        fn save_record(&self, _: &Value) -> Result<()> {
            unreachable!()
        }
        fn issue_grant(&self, _: &str, _: &Value) -> Result<Value> {
            unreachable!()
        }
        fn verify_grant(&self, _: &str, _: &Value, _: &Value) -> Result<bool> {
            panic!("saved sidecar grants must not use individual verification")
        }
        fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
            assert_eq!(SIDECAR_READS.get(), 0);
            let [("bundle_manifest", manifest, _), ("bundle_index", index, _)] = checks else {
                panic!("expected exactly the manifest and index grants in that order");
            };
            let id = manifest["tracking"]["softwareId"].as_str().unwrap();
            assert_eq!(index["tracking"], manifest["tracking"]);
            self.batches.lock().unwrap().push(id.into());
            if let Some(result) = self.forced_result.lock().unwrap().take() {
                return result;
            }
            let revoked = *self.revoked.lock().unwrap();
            Ok(checks
                .iter()
                .map(|&(label, scope, grant)| {
                    revoked != Some((id, label)) && *grant == json!([label, scope])
                })
                .collect())
        }
        fn revoke_grant(&self, _: &str, _: &Value) -> Result<()> {
            unreachable!()
        }
        fn provider_writable(&self, _: &str) -> Result<bool> {
            unreachable!()
        }
    }

    // Fixture-only exact tuple tokens, not a production authenticator.
    fn save_sidecar(
        policy: &TrackingPolicy,
        source: &BundleIndexSource,
        tracking: &Value,
        kind: &str,
        name: String,
        bytes: &[u8],
    ) -> Sidecar {
        fs::write(policy.bundle_dir().join(&name), bytes).unwrap();
        let hash = blake3::hash(bytes).to_hex().to_string();
        let grant = json!([format!("bundle_{kind}"), {
            "version": 1, "tracking": tracking, "revisionId": source.revision_id,
            "snapshotIdentity": source.snapshot_identity, "kind": kind,
            "name": name, "hash": hash,
        }]);
        Sidecar { name, hash, grant }
    }

    fn fixture(policy: &TrackingPolicy, id: &str) -> (TrackedSoftware, Snapshot) {
        fixture_with_enrollment(policy, id, false)
    }

    fn fixture_with_enrollment(
        policy: &TrackingPolicy,
        id: &str,
        enrolled: bool,
    ) -> (TrackedSoftware, Snapshot) {
        let path = policy.data_dir.parent().unwrap().join(id);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("save"), b"isolated fixture").unwrap();
        let identity = SafeRoot::open(&path).unwrap().identity().unwrap();
        let root = ApprovedRoot {
            id: "fixture-root".into(),
            path,
            role: "save".into(),
            identity: RootIdentity {
                device: identity.device,
                file_id: identity.file_id,
            },
            allowed_files: None,
            source: None,
        };
        let mut record: TrackedSoftware = serde_json::from_value(json!({
            "id": id, "name": id, "roots": [root], "tracked": true, "autosave": false,
            "dirty": true, "status": "checking", "dirtyGeneration": 1,
            "lastConfirmedUploadedGeneration": 0, "trackingGrant": "fixture",
        }))
        .unwrap();
        if enrolled {
            let source = "verified_native_discovery";
            let policy_scope = json!({
                "version": 1, "policyId": id, "rolePolicyVersion": 1, "source": source,
                "enabled": true, "baseDirectories": [], "excludedPaths": [],
                "appIdentityPolicy": {"allowedAppIds": [], "allowNewVerifiedApps": true,
                    "allowedEvidenceKinds": [], "allowNativeInstallationOnly": false},
            });
            let discovery_scope = json!({
                "version": 1, "source": source, "policyHash": digest(&policy_scope).unwrap(),
                "fixtureId": id,
            });
            let identity_evidence = json!([]);
            record.auto_enrollment = Some(AutoEnrollment {
                policy_grant: json!(["app_tracking_policy", policy_scope]),
                discovery_grant: json!(["bundle_discovery", discovery_scope]),
                policy_scope,
                discovery_scope,
                app_evidence_hash: digest(&json!({
                    "appId": record.app_id, "identityEvidence": identity_evidence,
                    "roots": record.roots.iter().map(scan::root_request).collect::<Vec<_>>(),
                }))
                .unwrap(),
                identity_evidence,
                unresolved_roots: json!([]),
                unresolved_reasons: json!([]),
                roots_complete: true,
                candidate_hash: String::new(),
            });
        }
        record.tracking_grant = json!(["tracking", record.tracking_scope()]);
        let snapshot = scan::capture_index(
            &record.roots,
            None,
            true,
            false,
            policy,
            &AtomicBool::new(false),
            &scan::IoCounters::default(),
        )
        .unwrap();
        let tracking = record.tracking_scope();
        let index_name = format!("{id}-index.json");
        let mut source = new_index_source(
            &record,
            &snapshot.analyze(&record.roots).unwrap(),
            digest(&tracking).unwrap(),
            None,
            index_name.clone(),
        )
        .unwrap();
        source.index = save_sidecar(
            policy,
            &source,
            &tracking,
            "index",
            index_name,
            &serde_json::to_vec(&snapshot).unwrap(),
        );
        let manifest = json!({
            "revisionId": source.revision_id, "snapshotIdentity": source.snapshot_identity,
            "index": source.index, "trackingScope": tracking,
            "fileCount": source.file_count, "logicalBytes": source.logical_bytes,
            "directoryCount": source.directory_count, "symlinkCount": source.symlink_count,
            "rootSummary": source.roots, "coverage": source.coverage,
            "contentState": source.content_state, "captureReceipt": record.capture_receipt,
        });
        source.manifest = save_sidecar(
            policy,
            &source,
            &tracking,
            "manifest",
            format!("{id}-manifest.json"),
            &serde_json::to_vec(&manifest).unwrap(),
        );
        record.bundle_index_source = Some(source);
        (record, snapshot)
    }

    fn isolated_policy(temp: &tempfile::TempDir) -> TrackingPolicy {
        let policy = TrackingPolicy::new(fs::canonicalize(temp.path()).unwrap().join("state"));
        quicksave_platform::ensure_private_directory(&policy.data_dir).unwrap();
        quicksave_platform::ensure_private_directory(&policy.bundle_dir()).unwrap();
        policy
    }

    fn load(
        record: &TrackedSoftware,
        store: &Store,
        policy: &TrackingPolicy,
    ) -> Result<Option<Snapshot>> {
        SIDECAR_READS.set(0);
        load_index(record, store, policy)
    }

    #[test]
    fn saved_sidecar_grants_are_one_fresh_exact_batch_per_app() {
        let temp = tempfile::tempdir().unwrap();
        let policy = isolated_policy(&temp);
        let (first, first_snapshot) = fixture(&policy, "first-app");
        let (second, second_snapshot) = fixture(&policy, "second-app");
        let store = Store::default();

        assert_eq!(load(&first, &store, &policy).unwrap(), Some(first_snapshot));
        assert_eq!(SIDECAR_READS.get(), 2);
        for label in ["bundle_manifest", "bundle_index"] {
            *store.revoked.lock().unwrap() = Some(("first-app", label));
            assert!(load(&first, &store, &policy).is_err());
            assert_eq!(SIDECAR_READS.get(), 0);
        }
        for result in [Ok(vec![true]), Err(anyhow::anyhow!("verifier unavailable"))] {
            *store.forced_result.lock().unwrap() = Some(result);
            assert!(load(&first, &store, &policy).is_err());
            assert_eq!(SIDECAR_READS.get(), 0);
        }
        assert_eq!(
            load(&second, &store, &policy).unwrap(),
            Some(second_snapshot)
        );
        let batches = store.batches.lock().unwrap();
        assert_eq!(batches.len(), 6);
        assert_eq!(batches[..5], ["first-app"; 5]);
        assert_eq!(batches[5], "second-app");
    }

    #[test]
    fn saved_index_is_not_opened_until_authenticated_manifest_binds_it() {
        let temp = tempfile::tempdir().unwrap();
        let policy = isolated_policy(&temp);
        let (mut record, snapshot) = fixture(&policy, "fixture-app");
        let store = Store::default();
        let tracking = record.tracking_scope();
        let source = record.bundle_index_source.as_mut().unwrap();
        source.index = save_sidecar(
            &policy,
            source,
            &tracking,
            "index",
            "other-index.json".into(),
            &serde_json::to_vec(&snapshot).unwrap(),
        );
        let manifest_path = policy.bundle_dir().join(&source.manifest.name);

        let error = load(&record, &store, &policy).unwrap_err();
        assert_eq!(error.to_string(), "bundle manifest/index binding changed");
        assert_eq!(SIDECAR_READS.get(), 1);

        fs::write(manifest_path, b"{}").unwrap();
        let error = load(&record, &store, &policy).unwrap_err();
        assert_eq!(
            error.to_string(),
            "bundle sidecar content failed authentication"
        );
        assert_eq!(SIDECAR_READS.get(), 1);
    }

    #[cfg(windows)]
    mod startup {
        use super::*;
        use crate::{diagnostics::StartupHydrationProgress, HydrationRecord, RestoredIndex};

        #[derive(Default)]
        struct StartupStore {
            records: Vec<Value>,
            calls: Mutex<Vec<Vec<String>>>,
            revoked: Mutex<Vec<(&'static str, &'static str)>>,
            failures: bool,
            short_group: bool,
        }

        impl StartupStore {
            fn app<'a>(kind: &str, scope: &'a Value) -> &'a str {
                match kind {
                    "tracking" => scope["softwareId"].as_str(),
                    "app_tracking_policy" => scope["policyId"].as_str(),
                    "bundle_discovery" => scope["fixtureId"].as_str(),
                    "bundle_manifest" | "bundle_index" => scope["tracking"]["softwareId"].as_str(),
                    _ => panic!("unexpected verification kind: {kind}"),
                }
                .unwrap()
            }

            fn check(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
                assert_eq!(*grant, json!([kind, scope]));
                let app = Self::app(kind, scope);
                if self.failures {
                    match (app, kind) {
                        ("projection", "app_tracking_policy") => {
                            return Err(crate::TrackingProjectionChanged.into());
                        }
                        ("legacy", "tracking") | (_, "bundle_discovery") => {
                            return Err(crate::DeferredLegacyAuthority.into());
                        }
                        ("broken", "tracking") => bail!("synthetic verifier failure"),
                        _ => {}
                    }
                }
                Ok(!self.revoked.lock().unwrap().contains(&(app, kind)))
            }
        }

        impl TrackingStore for StartupStore {
            fn load_records(&self) -> Result<Vec<Value>> {
                Ok(self.records.clone())
            }
            fn save_record(&self, _: &Value) -> Result<()> {
                Ok(())
            }
            fn issue_grant(&self, _: &str, _: &Value) -> Result<Value> {
                unreachable!("startup does not issue grants")
            }
            fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(vec![format!("{}:{kind}", Self::app(kind, scope))]);
                self.check(kind, scope, grant)
            }
            fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
                self.calls.lock().unwrap().push(
                    checks
                        .iter()
                        .map(|(kind, scope, _)| format!("{}:{kind}", Self::app(kind, scope)))
                        .collect(),
                );
                if self.short_group
                    && checks
                        .iter()
                        .filter(|(kind, _, _)| *kind == "tracking")
                        .count()
                        > 1
                {
                    return Ok(vec![true]);
                }
                checks
                    .iter()
                    .map(|(kind, scope, grant)| self.check(kind, scope, grant))
                    .collect()
            }
            fn revoke_grant(&self, _: &str, _: &Value) -> Result<()> {
                unreachable!("startup does not revoke grants")
            }
            fn provider_writable(&self, _: &str) -> Result<bool> {
                unreachable!()
            }
        }

        fn row(policy: &TrackingPolicy, id: &str, enrolled: bool) -> Value {
            serde_json::to_value(fixture_with_enrollment(policy, id, enrolled).0).unwrap()
        }

        #[test]
        fn startup_batches_tracking_in_order_after_the_first_callback_and_keeps_sidecars_fresh() {
            let temp = tempfile::tempdir().unwrap();
            let policy = isolated_policy(&temp);
            let store = Arc::new(StartupStore {
                records: vec![
                    row(&policy, "first", false),
                    row(&policy, "enrolled", true),
                    json!({"id": "invalid"}),
                    row(&policy, "tracking-revoked", false),
                    row(&policy, "policy-revoked", true),
                    row(&policy, "sidecar-revoked", false),
                ],
                ..StartupStore::default()
            });
            let mut seen = Vec::new();
            SIDECAR_READS.set(0);
            Tracker::open_hydrated(
                store.clone(),
                Arc::new(|_| panic!("no uploads")),
                policy,
                false,
                true,
                &|_, _| {},
                &mut |_, id, restored| {
                    let reason = match restored {
                        RestoredIndex::Verified(_) => None,
                        RestoredIndex::Unavailable { reason, .. } => Some(reason),
                    };
                    if id == "first" {
                        let calls = store.calls.lock().unwrap();
                        assert_eq!(calls.len(), 2);
                        assert_eq!(calls[0], ["first:tracking"]);
                        assert_eq!(calls[1], ["first:bundle_manifest", "first:bundle_index"]);
                        store.revoked.lock().unwrap().extend([
                            ("tracking-revoked", "tracking"),
                            ("policy-revoked", "app_tracking_policy"),
                        ]);
                    } else if id == "enrolled" {
                        // Revocation after tracking preflight still prevents both file opens.
                        store
                            .revoked
                            .lock()
                            .unwrap()
                            .push(("sidecar-revoked", "bundle_index"));
                    }
                    seen.push((id.to_owned(), reason));
                },
            )
            .unwrap();
            assert_eq!(
                seen.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
                [
                    "first",
                    "enrolled",
                    "invalid",
                    "tracking-revoked",
                    "policy-revoked",
                    "sidecar-revoked"
                ]
            );
            assert_eq!(seen[0].1, None);
            assert_eq!(seen[1].1, None);
            assert!(seen[2].1.unwrap().contains("record is invalid"));
            assert!(seen[3]
                .1
                .unwrap()
                .contains("Tracking approval is invalid or revoked"));
            assert!(seen[4]
                .1
                .unwrap()
                .contains("policy approval is no longer valid"));
            assert!(seen[5]
                .1
                .unwrap()
                .contains("bundle index could not be verified"));
            assert_eq!(SIDECAR_READS.get(), 4);
            let calls = store.calls.lock().unwrap();
            assert_eq!(calls.len(), 5);
            assert_eq!(
                calls[2],
                [
                    "enrolled:tracking",
                    "enrolled:app_tracking_policy",
                    "enrolled:bundle_discovery",
                    "tracking-revoked:tracking",
                    "policy-revoked:tracking",
                    "policy-revoked:app_tracking_policy",
                    "policy-revoked:bundle_discovery",
                    "sidecar-revoked:tracking",
                ]
            );
            assert_eq!(
                calls[3],
                ["enrolled:bundle_manifest", "enrolled:bundle_index"]
            );
            assert_eq!(
                calls[4],
                [
                    "sidecar-revoked:bundle_manifest",
                    "sidecar-revoked:bundle_index"
                ]
            );
        }

        #[test]
        fn startup_discards_failed_or_missized_group_results_and_preserves_app_local_errors() {
            let temp = tempfile::tempdir().unwrap();
            let policy = isolated_policy(&temp);
            let rows = [
                row(&policy, "projection", true),
                row(&policy, "tracking-denied", true),
                row(&policy, "policy-denied", true),
                row(&policy, "legacy", false),
                row(&policy, "broken", false),
                row(&policy, "healthy", false),
            ];
            for short_group in [false, true] {
                let store = Arc::new(StartupStore {
                    revoked: Mutex::new(vec![
                        ("tracking-denied", "tracking"),
                        ("policy-denied", "app_tracking_policy"),
                    ]),
                    failures: true,
                    short_group,
                    ..StartupStore::default()
                });
                let tracker = Tracker::open_impl(
                    store.clone(),
                    Arc::new(|_| panic!("no uploads")),
                    policy.clone(),
                    false,
                )
                .unwrap();
                let mut records: Vec<_> = rows
                    .iter()
                    .cloned()
                    .enumerate()
                    .map(|(i, row)| HydrationRecord::parse(i, row))
                    .collect();
                let total = records.len();
                crate::preflight_saved_windows_records(
                    &mut records,
                    &tracker.shared,
                    &Default::default(),
                    &mut StartupHydrationProgress::new(),
                    total,
                );
                let outcomes: Vec<_> = records
                    .iter()
                    .map(|r| r.tracking.as_ref().unwrap())
                    .collect();
                assert!(outcomes[0]
                    .as_ref()
                    .unwrap_err()
                    .is::<crate::TrackingProjectionChanged>());
                assert!(matches!(outcomes[1], Ok(false)));
                assert!(outcomes[2]
                    .as_ref()
                    .unwrap_err()
                    .is::<EnrollmentGrantDenied>());
                assert!(outcomes[3]
                    .as_ref()
                    .unwrap_err()
                    .is::<crate::DeferredLegacyAuthority>());
                assert_eq!(
                    outcomes[4].as_ref().unwrap_err().to_string(),
                    "synthetic verifier failure"
                );
                assert!(matches!(outcomes[5], Ok(true)));
                let calls = store.calls.lock().unwrap();
                assert_eq!(calls[0].len(), 12);
                assert_eq!(
                    calls[1],
                    [
                        "projection:tracking",
                        "projection:app_tracking_policy",
                        "projection:bundle_discovery"
                    ]
                );
                assert_eq!(
                    calls[2],
                    [
                        "tracking-denied:tracking",
                        "tracking-denied:app_tracking_policy",
                        "tracking-denied:bundle_discovery"
                    ]
                );
                assert_eq!(calls[3], ["tracking-denied:tracking"]);
                assert_eq!(
                    calls[4],
                    [
                        "policy-denied:tracking",
                        "policy-denied:app_tracking_policy",
                        "policy-denied:bundle_discovery"
                    ]
                );
                assert_eq!(calls[5], ["policy-denied:tracking"]);
                assert_eq!(calls[6], ["policy-denied:app_tracking_policy"]);
                assert_eq!(calls[7], ["legacy:tracking"]);
                assert_eq!(calls[8], ["broken:tracking"]);
                assert_eq!(calls[9], ["healthy:tracking"]);
                assert_eq!(calls.len(), 10);
            }
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
type EventFence = (Arc<AtomicU64>, u64);

/// Only these durable materialization paths can construct the mint input.
#[cfg(windows)]
pub(crate) struct PublishedWindowsSourceCensus<'a> {
    app: &'a Runtime,
    event_epoch: u64,
    uncertainty_epoch: u64,
    previous_events: Option<EventFence>,
    staged: Option<&'a StagedBundleIndex<'a>>,
}

#[cfg(windows)]
impl<'a> PublishedWindowsSourceCensus<'a> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        &'a Runtime,
        u64,
        u64,
        Option<EventFence>,
        Option<&'a SnapshotAnalysis>,
    ) {
        let analysis = self.staged.and_then(|stage| {
            let current = self.app.current.as_deref()?;
            let source = self.app.record.bundle_index_source.as_ref()?;
            (stage.staging.is_some()
                && std::ptr::eq(stage.snapshot, current)
                && stage.source.revision_id == source.revision_id
                && stage.source.index.name == source.index.name
                && stage.source.index.hash == source.index.hash)
                .then_some(&stage.analysis)
        });
        (
            self.app,
            self.event_epoch,
            self.uncertainty_epoch,
            self.previous_events,
            analysis,
        )
    }
}

#[cfg(windows)]
type SourceHandoff = (
    Arc<crate::NativeMetadataIndex>,
    crate::FreshWindowsMetadataIndex,
);

enum MaterializationHandoff<'a> {
    Tracking(&'a mut dyn FnMut(&str)),
    #[cfg(windows)]
    WindowsSource(&'a mut dyn FnMut(&str, Option<SourceHandoff>)),
}

impl MaterializationHandoff<'_> {
    fn census(&self) -> scan::MetadataCensus {
        match self {
            Self::Tracking(_) => scan::MetadataCensus::Tracking,
            #[cfg(windows)]
            Self::WindowsSource(_) => scan::MetadataCensus::WindowsSource,
        }
    }
}

struct MaterializedCandidate {
    bundle: Value,
    root_diagnostics: Vec<Value>,
    #[cfg(windows)]
    fresh: Option<SourceHandoff>,
}

struct PreviousMaterialization {
    #[cfg(any(target_os = "linux", windows))]
    events: EventFence,
    record: TrackedSoftware,
    dirty_generation: u64,
    confirmed_generation: u64,
    current: Option<Arc<Snapshot>>,
    revision: Value,
}

fn materialization_revision(app: &Runtime, uncertainty_epoch: u64) -> Result<Value> {
    Ok(json!({
        "record": serde_json::to_value(&app.record)?,
        "authorizationPaused": app.authorization_paused,
        "scheduler": {
            "dirtyGeneration": app.scheduler.dirty_generation,
            "confirmedGeneration": app.scheduler.last_confirmed_uploaded_generation,
            "needsReconcile": app.scheduler.needs_reconcile,
            "contentDirty": app.scheduler.content_dirty,
            "paused": app.scheduler.paused,
            "flight": app.scheduler.flight.as_ref().map(|flight| json!({
                "workId": flight.work_id, "generation": flight.generation,
            })),
        },
        "pending": app.pending.as_ref().map(|pending| json!({
            "workId": pending.work_id, "generation": pending.generation,
        })),
        "eventEpoch": app.event_epoch.load(Ordering::Acquire),
        "uncertaintyEpoch": uncertainty_epoch,
        "forceHash": app.force_hash,
        "watchOk": app.watch_ok,
        "indexIdentity": app.index_identity,
        "observationEventEpoch": app.observation_event_epoch,
        "observationUncertaintyEpoch": app.observation_uncertainty_epoch,
        "policyPending": app.policy_pending,
        "currentSnapshot": app.current.as_ref().map(|snapshot| Arc::as_ptr(snapshot) as usize),
        "baselineSnapshot": app.baseline.as_ref().map(|snapshot| Arc::as_ptr(snapshot) as usize),
    }))
}

fn previous_materialization(
    app: &Runtime,
    uncertainty_epoch: u64,
) -> Result<PreviousMaterialization> {
    Ok(PreviousMaterialization {
        #[cfg(any(target_os = "linux", windows))]
        events: (
            app.event_epoch.clone(),
            app.event_epoch.load(Ordering::Acquire),
        ),
        record: app.record.clone(),
        dirty_generation: app.scheduler.dirty_generation,
        confirmed_generation: app.scheduler.last_confirmed_uploaded_generation,
        current: app.current.clone(),
        revision: materialization_revision(app, uncertainty_epoch)?,
    })
}

fn ensure_materialization_revision(
    current: Option<&Runtime>,
    previous: Option<&PreviousMaterialization>,
    prepared_uncertainty_epoch: u64,
    current_uncertainty_epoch: u64,
) -> Result<()> {
    ensure!(
        current_uncertainty_epoch == prepared_uncertainty_epoch,
        "workspace uncertainty changed while a native index was being prepared"
    );
    match (current, previous) {
        (None, None) => Ok(()),
        (Some(current), Some(previous)) => {
            ensure!(
                materialization_revision(current, current_uncertainty_epoch)? == previous.revision,
                "software changed while its native index was being prepared"
            );
            Ok(())
        }
        _ => bail!("software membership changed while its native index was being prepared"),
    }
}

/// Evaluate against the current app map, without reserving or charging quota.
/// Both the unsigned staging preflight and durable finalize call this under apps.
fn materialization_index_totals(
    shared: &crate::Shared,
    old: Option<&Runtime>,
    app_count: usize,
    previous_paths: usize,
    nodes: usize,
    path_bytes: usize,
) -> Result<(usize, usize)> {
    ensure!(
        old.is_some() || app_count < MAX_SOFTWARE,
        "software tracking limit reached"
    );
    let previous_count = old
        .and_then(|old| old.current.as_ref())
        .map_or(0, |s| s.nodes.len());
    let total = shared
        .index_entries
        .load(Ordering::Acquire)
        .checked_sub(previous_count)
        .and_then(|n| n.checked_add(nodes))
        .context("invalid workspace index accounting")?;
    ensure!(
        total <= MAX_FILES,
        "workspace real index exceeds bounded entry count"
    );
    let total_paths = shared
        .index_path_bytes
        .load(Ordering::Acquire)
        .checked_sub(previous_paths)
        .and_then(|bytes| bytes.checked_add(path_bytes))
        .context("invalid workspace native path accounting")?;
    ensure!(
        total_paths <= model::MAX_PATH_BYTES,
        "workspace native path/link memory exceeds bounded limit"
    );
    Ok((total, total_paths))
}

fn capture_materialization_root(
    root: &ApprovedRoot,
    pin: &scan::PinnedRoot,
    policy: &TrackingPolicy,
    shared: &crate::Shared,
    census: scan::MetadataCensus,
    #[cfg(target_os = "linux")] watch_budget: &crate::scan_watch::WatchBudget,
) -> Result<(Snapshot, crate::scan_watch::ScanFence)> {
    RootContext::approved(root, None, "index_complete_root")
        .run(policy, || {
            scan::capture_index_observed_with_pin(
                std::slice::from_ref(root),
                None,
                true,
                scan::CaptureMode::Metadata(census),
                policy,
                &shared.stop,
                &shared.io,
                Some(pin),
                #[cfg(target_os = "linux")]
                Some(watch_budget),
            )
        })
        .and_then(|(index, fence)| {
            ensure!(
                root.allowed_files.as_ref().is_none_or(|leaves| leaves
                    .iter()
                    .all(|leaf| index.nodes.contains_key(&crate::file_id(&root.id, leaf)))),
                "new verified source file disappeared during initial metadata indexing"
            );
            Ok((index, fence))
        })
}

pub(crate) fn audit_materialization_root(
    root: &ApprovedRoot,
    pin: &scan::PinnedRoot,
    policy: &TrackingPolicy,
) -> Result<()> {
    RootContext::approved(root, None, "audit_normalized_root_policy").run(policy, || {
        scan::check_policy_with_pin(&root.path, policy, root.allowed_files.is_some(), Some(pin))?;
        pin.check()
    })
}

#[cfg(windows)]
fn projectable_installation(root: &ApprovedRoot) -> bool {
    root.allowed_files.is_none()
        && root.role == "installation"
        && root.source.as_ref().is_some_and(|source| {
            source["provider"] == "verified_native_discovery"
                && matches!(
                    source["classification"].as_str(),
                    Some("install" | "installation")
                )
                && source["roles"]
                    .as_array()
                    .is_some_and(|roles| roles.len() == 1 && roles[0] == "installation")
        })
}

#[cfg(windows)]
fn project_installation(
    mut root: ApprovedRoot,
    pin: &scan::PinnedRoot,
    policy: &TrackingPolicy,
    shared: &crate::Shared,
) -> Result<ApprovedRoot> {
    ensure!(
        projectable_installation(&root),
        "only an approved Windows installation tree can be projected"
    );
    root.allowed_files = Some(
        RootContext::approved(&root, None, "project_windows_installation_leaves")
            .run(policy, || {
                scan::project_windows_installation_leaves(&root, pin, &shared.stop)
            })?,
    );
    root.validate()?;
    audit_materialization_root(&root, pin, policy)?;
    Ok(root)
}

#[cfg(windows)]
fn installation_projection_note(root: &ApprovedRoot) -> Value {
    json!({
        "rootId":root.id, "path":root.path, "classification":"installation",
        "code":"windows_installation_projected", "preventsFullScopeCapture":true,
        "complete":false,
        "message":"Only verified direct installation files were indexed. Subdirectories, excluded material and unsupported links were omitted. Select files for a partial backup; this cannot reinstall the app.",
    })
}

#[cfg(windows)]
#[derive(Default)]
struct WindowsProjection {
    retry_root: Option<String>,
    previous: Option<Value>,
    roots: Vec<ApprovedRoot>,
    notes: Vec<Value>,
}

#[cfg(windows)]
impl WindowsProjection {
    fn begin(
        &mut self,
        tracker: &Tracker,
        old: &mut Runtime,
        error: &anyhow::Error,
    ) -> Result<bool> {
        let Some(root_id) = scan::windows_projection_root(error) else {
            return Ok(false);
        };
        if !old.record.tracked
            || !pristine_metadata_enrollment(old)
            || old.record.autosave
            || old.record.autosave_grant.is_some()
            || !old
                .record
                .roots
                .iter()
                .any(|root| root.id == root_id && projectable_installation(root))
            || !tracker.shared.store.verify_grant(
                "tracking",
                &old.record.tracking_scope(),
                &old.record.tracking_grant,
            )?
        {
            return Ok(false);
        }
        tracker.shared.pause_authorization(old)?;
        self.retry_root = Some(root_id.to_owned());
        Ok(true)
    }

    fn retain_saved(&mut self, old: &Runtime, uncertainty: u64) -> Result<()> {
        self.previous = Some(materialization_revision(old, uncertainty)?);
        self.roots.clone_from(&old.record.roots);
        self.notes.extend(
            old.record
                .auto_enrollment
                .iter()
                .flat_map(|enrollment| enrollment.failed_roots())
                .filter(|root| root["code"] == "windows_installation_projected")
                .cloned(),
        );
        Ok(())
    }

    fn restore_selections(
        &self,
        mut roots: Vec<ApprovedRoot>,
        omissions: &mut Vec<Value>,
    ) -> Result<Vec<ApprovedRoot>> {
        for note in &self.notes {
            let id = note["rootId"]
                .as_str()
                .context("invalid saved projection root")?;
            let saved = self
                .roots
                .iter()
                .find(|root| root.id == id)
                .context("saved projection root disappeared")?;
            let fresh = roots
                .iter_mut()
                .find(|root| root.id == id)
                .context("discovery omitted an approved projection")?;
            ensure!(
                projectable_installation(fresh) && saved.allowed_files.is_some(),
                "invalid saved installation projection"
            );
            fresh.allowed_files.clone_from(&saved.allowed_files);
            ensure!(
                fresh.authority() == saved.authority(),
                "discovery changed an approved projection"
            );
            omissions.push(note.clone());
        }
        Ok(roots)
    }

    fn check_planned_authority(
        &self,
        roots: &[ApprovedRoot],
        renewal: Option<MetadataRenewal>,
    ) -> Result<()> {
        if renewal == Some(MetadataRenewal::StaleEnrollment) {
            ensure!(
                roots
                    .iter()
                    .map(ApprovedRoot::authority)
                    .eq(self.roots.iter().map(ApprovedRoot::authority)),
                "fresh discovery must retain the exact approved roots to renew a saved index"
            );
        }
        Ok(())
    }

    fn check_previous(&self, current: Option<&Runtime>, uncertainty: u64) -> Result<()> {
        if let Some(previous) = &self.previous {
            let current = current.context("software disappeared during root approval")?;
            ensure!(
                materialization_revision(current, uncertainty)? == *previous,
                "software changed during root approval"
            );
        }
        Ok(())
    }
}

impl Tracker {
    /// Native-only: both grants must originate after consent/trusted discovery.
    /// Each failed candidate is a diagnostic, never an empty synthetic bundle.
    pub fn materialize_bundles(&self, candidates: &[Value], authority: &Value) -> Result<Value> {
        self.materialize_bundles_with_progress(candidates, authority, &|_| {})
    }

    /// Only the native service's spent explicit refresh ticket may enter here.
    /// Background discovery/status must not clear a persisted authorization gap.
    pub fn refresh_bundles(&self, candidates: &[Value], authority: &Value) -> Result<Value> {
        self.refresh_bundles_with_progress(candidates, authority, &|_| {})
    }

    /// Same authority as `materialize_bundles`, with synchronous candidate-level updates.
    /// Callbacks run outside the apps lock, before work and immediately after it returns.
    /// Invalid batch authority produces no updates. An empty validated batch emits 0/0.
    /// A settled update is not confirmation that the entire batch returned successfully.
    pub fn materialize_bundles_with_progress(
        &self,
        candidates: &[Value],
        authority: &Value,
        progress: &dyn Fn(BundleMaterializationProgress),
    ) -> Result<Value> {
        self.materialize_bundles_with_handoff(candidates, authority, false, progress, &mut |_| {})
    }

    /// Explicit-refresh authority is unchanged; background callers must not use this.
    /// Callback semantics are identical to `materialize_bundles_with_progress`.
    pub fn refresh_bundles_with_progress(
        &self,
        candidates: &[Value],
        authority: &Value,
        progress: &dyn Fn(BundleMaterializationProgress),
    ) -> Result<Value> {
        self.materialize_bundles_with_handoff(candidates, authority, true, progress, &mut |_| {})
    }

    /// Native-only handoff of each already durable index, outside the apps lock
    /// and before the next candidate starts. The callback does not alter consent.
    pub fn materialize_bundles_with_handoff(
        &self,
        candidates: &[Value],
        authority: &Value,
        explicit_recheck: bool,
        progress: &dyn Fn(BundleMaterializationProgress),
        on_index: &mut dyn FnMut(&str),
    ) -> Result<Value> {
        self.materialize_bundles_impl(
            candidates,
            authority,
            explicit_recheck,
            progress,
            MaterializationHandoff::Tracking(on_index),
        )
    }

    /// Opt in to the source-qualified Windows metadata census. When a new
    /// revision is observed, verified and durably published, the callback can
    /// receive its exact frozen owner and ephemeral proof. `None` means use
    /// ordinary source verification, including for reused revisions. Callbacks
    /// run outside the Tracker apps lock. Consent and final admission are unchanged.
    #[cfg(windows)]
    pub fn materialize_bundles_with_windows_source_handoff(
        &self,
        candidates: &[Value],
        authority: &Value,
        explicit_recheck: bool,
        progress: &dyn Fn(BundleMaterializationProgress),
        on_index: &mut dyn FnMut(&str, Option<SourceHandoff>),
    ) -> Result<Value> {
        self.materialize_bundles_impl(
            candidates,
            authority,
            explicit_recheck,
            progress,
            MaterializationHandoff::WindowsSource(on_index),
        )
    }

    fn materialize_bundles_impl(
        &self,
        candidates: &[Value],
        authority: &Value,
        explicit_recheck: bool,
        progress: &dyn Fn(BundleMaterializationProgress),
        mut handoff: MaterializationHandoff<'_>,
    ) -> Result<Value> {
        self.shared.check_running()?;
        // Covers validation, all candidates, progress callbacks and error exits.
        // No apps/routes lock is taken by admission or its Drop implementation.
        let _admission = self.shared.background.defer(&self.shared.wake)?;
        ensure!(
            candidates.len() <= MAX_SOFTWARE,
            "too many native bundle candidates"
        );
        model::bounded_json(authority, 1024 * 1024)?;
        let candidates_hash = serialized_digest(candidates, 64 * 1024 * 1024)?;
        let enrollment = AutoEnrollment {
            policy_scope: authority["policyScope"].clone(),
            policy_grant: authority["policyGrant"].clone(),
            discovery_scope: authority["discoveryScope"].clone(),
            discovery_grant: authority["discoveryGrant"].clone(),
            app_evidence_hash: String::new(),
            identity_evidence: json!([]),
            unresolved_roots: json!([]),
            unresolved_reasons: json!([]),
            roots_complete: false,
            candidate_hash: String::new(),
        };
        enrollment.verify(self.shared.store.as_ref())?;
        ensure!(
            enrollment.discovery_scope["candidatesHash"] == candidates_hash,
            "native discovery attestation does not cover this exact candidate batch"
        );
        let parsed: EnrollmentPolicy = serde_json::from_value(enrollment.policy_scope.clone())?;
        let bases = parsed.pin(&self.shared.policy)?;
        if let Some(provider) = &parsed.provider_id {
            ensure!(
                self.shared.store.provider_known(provider)?,
                "automatic tracking provider is unknown"
            );
        }
        let mut diagnostics = Vec::new();
        let mut diagnostic_bytes = 0_u64;
        let mut omitted = 0_u64;
        let mut indexed = Vec::new();
        let mut partial = 0_u64;
        let mut seen = BTreeSet::new();
        if candidates.is_empty() {
            report_materialization_progress(progress, 0, 0, 0, None);
        }
        for (completed, candidate) in candidates.iter().enumerate() {
            report_materialization_progress(
                progress,
                completed,
                indexed.len(),
                candidates.len(),
                Some(candidate),
            );
            let app = candidate["appId"].as_str().unwrap_or("");
            let result = if !seen.insert(app.to_owned()) {
                Err(anyhow::anyhow!("duplicate native application candidate"))
            } else {
                self.materialize_candidate(
                    candidate,
                    &parsed,
                    &bases,
                    &enrollment,
                    explicit_recheck,
                    handoff.census(),
                )
            };
            report_materialization_progress(
                progress,
                completed + 1,
                indexed.len() + usize::from(result.is_ok()),
                candidates.len(),
                None,
            );
            match result {
                Ok(MaterializedCandidate {
                    bundle,
                    root_diagnostics,
                    #[cfg(windows)]
                    fresh,
                }) => {
                    let id = bundle["id"]
                        .as_str()
                        .context("materialized index missing software ID")?;
                    match &mut handoff {
                        MaterializationHandoff::Tracking(on_index) => on_index(id),
                        #[cfg(windows)]
                        MaterializationHandoff::WindowsSource(on_index) => on_index(id, fresh),
                    }
                    if bundle["bundle"]["coverage"] == "partial" {
                        partial += 1;
                    }
                    indexed.push(bundle);
                    if !root_diagnostics.is_empty() {
                        push_diagnostic(
                            &mut diagnostics,
                            &mut diagnostic_bytes,
                            &mut omitted,
                            json!({
                                "appId":app,"displayName":candidate["displayName"],
                                "code":"bundle_materialization_partial",
                                "materialized":true,"rootDiagnostics":root_diagnostics,
                                "message":if root_diagnostics.iter().any(|note| note["code"] == "windows_installation_projected") {
                                    "Verified installation files were indexed as a partial selection. This is not a complete application backup."
                                } else if root_diagnostics.iter().all(intentional_omission) {
                                    "Selected independently verified roots were indexed; other roles were intentionally omitted. Coverage remains partial."
                                } else {
                                    "Only complete independently verified roots were indexed; unavailable roots remain unresolved."
                                },
                            }),
                        );
                    }
                }
                Err(error) => {
                    if !app.is_empty() && app.len() <= 512 {
                        let id = format!("software-{}", blake3::hash(app.as_bytes()).to_hex());
                        if let Some(old) = self.shared.apps()?.get_mut(&id) {
                            old.scheduler.require_reconcile();
                            old.force_hash = true;
                            old.record.error = Some(bounded_error(&error));
                            self.shared.persist(old)?;
                        }
                    }
                    push_diagnostic(
                        &mut diagnostics,
                        &mut diagnostic_bytes,
                        &mut omitted,
                        json!({
                            "appId": if app.len() <= 512 { app } else { "" },
                            "displayName":candidate["displayName"],
                            "code": if error.is::<diagnostics::NoSelectedRoots>() {
                                "no_selected_source_roots"
                            } else if error.is::<EnrollmentGrantDenied>() {
                                "saved_enrollment_reapproval_required"
                            } else { "bundle_materialization_rejected" },
                            "message": bounded_error(&error),
                            "materialized": false,
                            "rootDiagnostics":diagnostics::failures(&error),
                        }),
                    );
                }
            }
        }
        self.shared.wake();
        Ok(json!({"bundles": indexed, "diagnostics": diagnostics,
            "partialBundles": partial, "omittedDiagnostics": omitted,
            "incomplete": !diagnostics.is_empty() || omitted > 0 || partial > 0}))
    }

    fn materialize_candidate(
        &self,
        candidate: &Value,
        policy: &EnrollmentPolicy,
        bases: &[(BaseDirectory, scan::PinnedRoot)],
        template: &AutoEnrollment,
        explicit_recheck: bool,
        census: scan::MetadataCensus,
    ) -> Result<MaterializedCandidate> {
        model::bounded_json(candidate, 512 * 1024)?;
        let app_id = candidate["appId"]
            .as_str()
            .context("candidate app identity is missing")?;
        validate_id(app_id)?;
        let name = candidate["displayName"]
            .as_str()
            .context("candidate display name is missing")?;
        validate_name(name)?;
        let kinds = evidence_kinds(&candidate["identityEvidence"])?;
        ensure!(
            !kinds.is_disjoint(&policy.app_identity_policy.allowed_evidence_kinds),
            "app identity evidence is outside the approved policy"
        );
        ensure!(
            policy.app_identity_policy.allowed_app_ids.contains(app_id)
                || policy.app_identity_policy.allow_new_verified_apps,
            "new application identity was not approved by the sealed policy"
        );
        let native_only = candidate.get("productId").is_none_or(Value::is_null)
            || app_id.starts_with("unresolved-")
            || app_id.starts_with("quicksave.observed:");
        ensure!(
            !native_only || policy.app_identity_policy.allow_native_installation_only,
            "unsigned/unknown identity requires explicit native-installation-only policy"
        );
        let id = format!("software-{}", blake3::hash(app_id.as_bytes()).to_hex());
        let candidate_hash = digest(candidate)?;
        let source_identity = candidate
            .get("sourceIdentity")
            .filter(|value| !value.is_null());
        #[cfg(target_os = "linux")]
        let linux_candidate = candidate["platform"] == "linux";
        let renewal_for = |old: &Runtime, error: &anyhow::Error| -> Result<Option<MetadataRenewal>> {
            #[cfg(target_os = "linux")]
            if linux_candidate
                && error.is::<EnrollmentGrantDenied>()
                && can_renew_linux_policy(old, template, self.shared.store.as_ref())?
            {
                return Ok(Some(MetadataRenewal::LinuxPolicyExpansion));
            }
            Ok(metadata_renewal(old, error))
        };
        let mut renewal = None;
        #[cfg(target_os = "linux")]
        let mut linux_renewal = None;
        #[cfg(windows)]
        let mut projection = WindowsProjection::default();
        let refreshing = {
            let mut apps = self.shared.apps()?;
            if let Some(old) = apps.get_mut(&id) {
                #[cfg(windows)]
                let mut previous_revision = old
                    .record
                    .bundle_index_source
                    .as_ref()
                    .map(|source| source.revision_id.clone());
                #[cfg(windows)]
                let mut observed = false;
                if explicit_recheck {
                    let replacement = old
                        .record
                        .auto_enrollment
                        .as_ref()
                        .filter(|previous| {
                            previous.policy_scope == template.policy_scope
                                && previous.discovery_scope == template.discovery_scope
                                && previous.candidate_hash == candidate_hash
                                && (previous.policy_grant != template.policy_grant
                                    || previous.discovery_grant != template.discovery_grant)
                        })
                        .cloned();
                    if let Some(mut replacement) = replacement {
                        // A fresh explicit discovery can renew the certificate
                        // for the SAME bound scope, never tracking/root/history
                        // authority. Its nonce is deliberately not in binding().
                        if matches!(
                            self.shared.store.verify_grant(
                                "tracking",
                                &old.record.tracking_scope(),
                                &old.record.tracking_grant
                            ),
                            Ok(true)
                        ) {
                            replacement.policy_grant = template.policy_grant.clone();
                            replacement.discovery_grant = template.discovery_grant.clone();
                            ensure!(
                                replacement.binding()
                                    == old.record.auto_enrollment.as_ref().unwrap().binding(),
                                "fresh discovery cannot change an enrolled scope"
                            );
                            replacement.verify_record(&old.record, self.shared.store.as_ref())?;
                            self.shared.pause_authorization(old)?;
                            old.record.auto_enrollment = Some(replacement);
                        }
                    }
                }
                if explicit_recheck && old.authorization_paused {
                    let result = self.shared.verify_paused_authority(old).and_then(|_| {
                        self.shared.reconcile_capture_mode(
                            old,
                            false,
                            scan::CaptureMode::Metadata(census),
                        )
                    });
                    #[cfg(windows)]
                    {
                        observed = result.is_ok();
                    }
                    if result.is_err() && old.record.authorization_pending {
                        let _ = self.shared.pause_authorization(old);
                    }
                    if let Err(error) = result {
                        renewal = renewal_for(old, &error)?;
                        #[cfg(windows)]
                        if renewal.is_none() && projection.begin(self, old, &error)? {
                            renewal = Some(MetadataRenewal::StaleEnrollment);
                        }
                        if renewal.is_none() {
                            return Err(error);
                        }
                    }
                }
                if renewal.is_none() {
                    if let Err(error) = self.shared.validate_tracking(old) {
                        if !explicit_recheck {
                            return Err(error);
                        }
                        renewal = renewal_for(old, &error)?;
                        if renewal.is_none() {
                            return Err(error);
                        }
                    }
                    #[cfg(target_os = "linux")]
                    if renewal.is_none()
                        && linux_candidate
                        && !old.record.tracked
                        && old.record.auto_enrollment.as_ref().is_some_and(|enrollment| {
                            enrollment.policy_scope != template.policy_scope
                        })
                    {
                        // A raw grant denial can leave validate_tracking() Ok
                        // but mark the row untracked. Never issue over it here.
                        self.shared.pause_authorization(old)?;
                        bail!("original tracking approval is unavailable; approve the roots again");
                    }
                }
                #[cfg(target_os = "linux")]
                if renewal == Some(MetadataRenewal::LinuxPolicyExpansion) {
                    ensure!(
                        old.record.app_id.as_deref() == Some(app_id)
                            && source_identity == old.record.source_identity.as_ref(),
                        "metadata reapproval cannot change source identity"
                    );
                    let expected = self
                        .shared
                        .store
                        .read_record(&id)?
                        .context("paused durable tracking row disappeared")?;
                    ensure!(
                        expected["authorizationPending"] == true
                            && expected["trackingGrant"] == old.record.tracking_grant,
                        "paused durable tracking authority changed during reapproval"
                    );
                    let uncertainty = self.shared.uncertainty_epoch.load(Ordering::Acquire);
                    linux_renewal = Some((materialization_revision(old, uncertainty)?, expected));
                }
                let same_policy_candidate =
                    old.record.auto_enrollment.as_ref().is_some_and(|old| {
                        old.policy_scope == template.policy_scope
                            && old.candidate_hash == candidate_hash
                    });
                if renewal.is_none()
                    && !old.scheduler.paused
                    && same_policy_candidate
                    && old
                        .record
                        .auto_enrollment
                        .as_ref()
                        .is_none_or(|enrollment| enrollment.unavailable_roots().next().is_none())
                    && old.record.tracked
                    && old.current.is_some()
                    && old.record.bundle_index_source.is_some()
                {
                    let unchanged_proof = !old.scheduler.needs_reconcile
                        && !old.force_hash
                        && old.watch_ok
                        && old.event_epoch.load(Ordering::Acquire) == old.observation_event_epoch
                        && self.shared.uncertainty_epoch.load(Ordering::Acquire)
                            == old.observation_uncertainty_epoch;
                    #[cfg(windows)]
                    // Older Tracker revisions admitted these snapshots even
                    // though the source DB refused them. Reobserve on explicit refresh.
                    let unchanged_proof = unchanged_proof && !(explicit_recheck && old.current.as_ref().is_some_and(|snapshot| {
                        snapshot.nodes.values().any(|node| matches!(&node.metadata,
                            Some(model::NativeMetadata::Windows(native))
                                if native.kind == quicksave_platform::EntryKind::File && native.link_count > 1))
                    }));
                    if old.pending.is_none() && !unchanged_proof {
                        #[cfg(windows)]
                        if observed {
                            previous_revision = old
                                .record
                                .bundle_index_source
                                .as_ref()
                                .map(|source| source.revision_id.clone());
                        }
                        let result = self.shared.reconcile_capture_mode(
                            old,
                            false,
                            scan::CaptureMode::Metadata(census),
                        );
                        #[cfg(windows)]
                        match result {
                            Ok(()) => observed = true,
                            Err(error)
                                if explicit_recheck && projection.begin(self, old, &error)? =>
                            {
                                renewal = Some(MetadataRenewal::StaleEnrollment);
                            }
                            Err(error) => return Err(error),
                        }
                        #[cfg(not(windows))]
                        result?;
                    }
                    if renewal.is_none() {
                        crate::sync_record(old);
                        #[cfg(windows)]
                        let fresh = if census == scan::MetadataCensus::WindowsSource
                            && observed
                            && old
                                .record
                                .bundle_index_source
                                .as_ref()
                                .is_some_and(|source| {
                                    Some(source.revision_id.as_str())
                                        != previous_revision.as_deref()
                                }) {
                            self.handoff_windows_source_census(PublishedWindowsSourceCensus {
                                app: old,
                                event_epoch: old.observation_event_epoch,
                                uncertainty_epoch: old.observation_uncertainty_epoch,
                                previous_events: None,
                                staged: None,
                            })
                        } else {
                            None
                        };
                        return Ok(MaterializedCandidate {
                            bundle: old.record.sanitized(),
                            root_diagnostics: old
                                .record
                                .auto_enrollment
                                .iter()
                                .flat_map(|enrollment| enrollment.failed_roots())
                                .filter(|note| note["code"] == "windows_installation_projected")
                                .cloned()
                                .collect(),
                            #[cfg(windows)]
                            fresh,
                        });
                    }
                }
                #[cfg(windows)]
                projection
                    .retain_saved(old, self.shared.uncertainty_epoch.load(Ordering::Acquire))?;
                true
            } else {
                false
            }
        };
        let guarded_renewal = renewal.is_some_and(|kind| kind != MetadataRenewal::DeferredLegacy);
        let roots_input = candidate["sourceRoots"]
            .as_array()
            .context("candidate has no verified source roots")?;
        ensure!(
            !roots_input.is_empty() && roots_input.len() <= MAX_ROOTS,
            "invalid candidate source-root count"
        );
        let mut effective = self.shared.policy.clone();
        effective
            .excluded_paths
            .extend(policy.excluded_paths.iter().cloned());
        ensure!(
            effective.excluded_paths.len() <= 256,
            "too many effective protected paths"
        );
        let policy_hash = digest(&template.policy_scope)?;
        let mut roots = Vec::new();
        let mut pins = Vec::new();
        let mut native_ids = BTreeMap::new();
        let mut normalization_notes = Vec::new();
        let mut root_errors = Vec::new();
        let mut root_omissions = Vec::new();
        let selected_roles = policy
            .base_directories
            .iter()
            .flat_map(|base| {
                base.allowed_roles
                    .iter()
                    .map(|role| native_role(role).to_owned())
            })
            .collect::<BTreeSet<_>>();
        // Platform::MacOs serializes as "mac_os" in the native planner.
        // Retain the earlier internal "macos" spelling for authenticated legacy
        // candidates; both receive the same strictly narrower data-only policy.
        let mac_data_only = matches!(candidate["platform"].as_str(), Some("mac_os" | "macos"))
            && !selected_roles.is_empty()
            && selected_roles
                .iter()
                .all(|role| matches!(role.as_str(), "save" | "config"));
        for root in roots_input {
            let declaration = RootDeclaration::parse(root)
                .with_context(|| RootContext::candidate(root, "validate_root_declaration"))?;
            if declaration.unselected(&selected_roles) {
                let omission = RootOmission::UnselectedRole.diagnostic(root);
                normalization_notes.push(omission.clone());
                root_omissions.push(omission);
                continue;
            }
            let prepared: Result<(ApprovedRoot,scan::PinnedRoot)> =
                RootContext::candidate(root,"prepare_native_root").run(&effective,|| {
            ensure!(
                root["status"] == "verified_candidate",
                "a proposed/unresolved root is not native authority"
            );
            let root_id = root["rootId"]
                .as_str()
                .context("candidate root ID is missing")?;
            validate_id(root_id)?;
            let path = PathBuf::from(
                root["path"]
                    .as_str()
                    .context("candidate root path is missing")?,
            );
            validate_absolute(&path)?;
            let classification = role(
                root["classification"]
                    .as_str()
                    .context("root classification is missing")?,
            )?;
            let roles = root
                .get("roles")
                .and_then(Value::as_array)
                .map(|roles| {
                    roles
                        .iter()
                        .map(|value| {
                            role(value.as_str().context("invalid source role")?)
                                .map(|role| native_role(role).to_owned())
                        })
                        .collect::<Result<BTreeSet<_>>>()
                })
                .transpose()?
                .unwrap_or_else(|| BTreeSet::from([native_role(classification).to_owned()]));
            ensure!(
                !native_only || matches!(classification, "installation" | "runtime"),
                "native-only unknown identity cannot authorize guessed application data roots"
            );
            let root_kinds = evidence_kinds(&root["evidence"])?;
            ensure!(
                matches!(classification, "installation" | "runtime" | "installer")
                    || has_data_ownership(&root_kinds),
                "a native install/root handle alone does not prove ownership of application data"
            );
            let ownership = root["ownership"]
                .as_str()
                .context("source root lacks native ownership evidence")?;
            ensure!(
                !matches!(
                    ownership,
                    "unresolved" | "excluded" | "unknown" | "user_review"
                ),
                "unowned root cannot be automatically enrolled"
            );
            if classification == "group_container" {
                ensure!(
                    root_kinds.contains("validated_signed_application_group"),
                    "shared group root lacks validated signed ownership evidence"
                );
            }
            // Necessary policy checks precede native I/O. A denied/outside
            // candidate is not an availability failure that can be skipped.
            // Positive containment is still proved by pinned native handles.
            ensure!(
                bases.iter().any(|(base,_)|
                    strict_lexical_descendant(&path, &base.path)
                        && base.allowed_roles.contains(native_role(classification))
                        && roles.is_subset(&base.allowed_roles)
                        && !root_kinds.is_disjoint(&base.ownership_rules)),
                "native root is not granted by an approved base/ownership/role policy"
            );
            let (identity, directory) = candidate_identity(&root["nativeIdentity"])?;
            ensure!(
                native_ids
                    .get(&(identity.device, identity.file_id))
                    .is_none_or(|previous| previous == &path),
                "source root aliases another path; native authority is ambiguous"
            );
            native_ids.insert((identity.device, identity.file_id), path.clone());
            let (root_path, allowlist, pin) = if directory {
                (
                    path.clone(),
                    None,
                    RootContext::candidate(root,"approve_directory_identity")
                        .run(&effective,||scan::pin_candidate_root(&path,&effective,scan::CandidateScope::Tree))?,
                )
            } else {
                let parent = path
                    .parent()
                    .context("candidate file lacks a parent")?
                    .to_owned();
                let leaf = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .context("candidate file lacks UTF-8 name")?;
                validate_relative(leaf)?;
                ensure!(
                    !model::is_secret_component(leaf),
                    "candidate file is credential/vault material"
                );
                let pin = RootContext::candidate(root,"approve_file_parent")
                    .run(&effective,||scan::pin_candidate_root(&parent,&effective,scan::CandidateScope::SelectedLeaves))?;
                let stamp = RootContext::candidate(root,"observe_candidate_file_metadata")
                    .run(&effective,||pin.safe.file_metadata(leaf))?;
                ensure!(
                    identity.device == stamp.device && identity.file_id == stamp.file_id,
                    "verified candidate file identity changed"
                );
                RootContext::candidate(root,"verify_candidate_file_metadata").run(&effective,|| {
                    ensure!(pin.safe.file_metadata(leaf)? == stamp,"verified candidate file metadata changed");
                    Ok(())
                })?;
                (parent, Some(BTreeSet::from([leaf.to_owned()])), pin)
            };
            let actual_identity = pin.identity();
            if directory {
                ensure!(
                    actual_identity == identity,
                    "verified candidate directory identity changed"
                );
            }
            let stable_root = digest(&json!([
                app_id,
                classification,
                &actual_identity,
                &root_path,
                &allowlist
            ]))?;
            let mut approved = ApprovedRoot {
                id: format!("bundle-root-{stable_root}"),
                path: root_path,
                role: native_role(classification).into(),
                identity: actual_identity,
                allowed_files: allowlist,
                source: None,
            };
            RootContext::approved(&approved,None,"pin_approved_root")
                .run(&effective,|| {
                    approved.validate()?;
                    pin.check()
                })?;
            let mut granting_base = None;
            for (base, base_pin) in bases {
                if strict_lexical_descendant(&path, &base.path)
                    && base.allowed_roles.contains(native_role(classification))
                    && roles.is_subset(&base.allowed_roles)
                    && !root_kinds.is_disjoint(&base.ownership_rules)
                    && pin.is_inside(base_pin)?
                {
                    granting_base = Some(base);
                    break;
                }
            }
            let base = granting_base
                .context("native root is not granted by an approved base/ownership/role policy")?;
            approved.source = Some(json!({
                "provider": "verified_native_discovery", "candidateRootId": root_id,
                "sourceRoot": path, "sourceNativeIdentity": root["nativeIdentity"],
                "policyId": policy.policy_id, "policyHash": policy_hash,
                "baseId": base.id, "baseIdentity": base.identity,
                "evidenceHash": digest(&root["evidence"])?,
                "roles": roles,
                "classification": root["classification"],
                "classifications": root.get("roles").cloned().unwrap_or_else(|| json!([root["classification"]])),
                "ownership": ownership,
            }));
            approved.validate()?;
            Ok((approved,pin))
            });
            let (approved, pin) = match prepared {
                Ok(prepared) => prepared,
                Err(error) if !refreshing && diagnostics::unavailable(&error) => {
                    root_errors.extend(diagnostics::root_failure(&error));
                    continue;
                }
                Err(error) => return Err(error),
            };
            if mac_data_only
                && matches!(
                    declaration.classification.as_str(),
                    "container" | "group_container"
                )
            {
                // A selected boundary still passes base, protected-path and
                // native identity checks above. It never receives a tree audit,
                // index, or grant, even when no independently owned child exists.
                let omission = RootOmission::DataOnlyContainerBoundary.diagnostic(root);
                normalization_notes.push(omission.clone());
                root_omissions.push(omission);
                continue;
            }
            normalize_root(
                &mut roots,
                &mut pins,
                approved,
                pin,
                &mut normalization_notes,
            )
            .with_context(|| RootContext::candidate(root, "normalize_approved_roots"))?;
        }
        if roots.is_empty() {
            if root_errors.is_empty() {
                return Err(diagnostics::NoSelectedRoots(root_omissions).into());
            }
            root_errors.extend(root_omissions);
            return Err(RootFailures(root_errors).into());
        }
        let approved_pins = roots
            .iter()
            .map(|root| root.id.clone())
            .zip(pins)
            .collect::<BTreeMap<_, _>>();
        // Normalization has issued no capture/index/tracking authority. Only
        // retained roots now receive complete protected-root and mutual alias
        // audits; discarded broad container scaffolds are never content walks.
        #[cfg(windows)]
        let allow_projection = candidate["platform"] == "windows"
            && (!refreshing
                || (explicit_recheck && renewal == Some(MetadataRenewal::StaleEnrollment)));
        #[cfg(windows)]
        let roots = projection.restore_selections(roots, &mut root_omissions)?;
        #[cfg(windows)]
        projection.check_planned_authority(&roots, renewal)?;
        let mut audited_roots = Vec::with_capacity(roots.len());
        for root in roots {
            let pin = approved_pins
                .get(&root.id)
                .context("normalized root has no native pin")?;
            #[cfg(windows)]
            if allow_projection && projection.retry_root.as_deref() == Some(root.id.as_str()) {
                // A prior observation already attributed a supported failure to
                // this exact approved tree. Do not retry the failed full walk.
                let narrowed = project_installation(root, pin, &effective, &self.shared)?;
                root_omissions.push(installation_projection_note(&narrowed));
                audited_roots.push(narrowed);
                continue;
            }
            let audit = audit_materialization_root(&root, pin, &effective);
            match audit {
                #[cfg(windows)]
                Err(error)
                    if allow_projection
                        && projectable_installation(&root)
                        && diagnostics::selected_policy_reparse(&error) =>
                {
                    let narrowed = project_installation(root, pin, &effective, &self.shared)?;
                    root_omissions.push(installation_projection_note(&narrowed));
                    audited_roots.push(narrowed);
                }
                Ok(()) => audited_roots.push(root),
                Err(error) if !refreshing && diagnostics::unavailable(&error) => {
                    root_errors.extend(diagnostics::root_failure(&error));
                }
                Err(error) => return Err(error),
            }
        }
        let roots = audited_roots;
        if roots.is_empty() {
            if root_errors.is_empty() {
                return Err(diagnostics::NoSelectedRoots(root_omissions).into());
            }
            root_errors.extend(root_omissions);
            return Err(RootFailures(root_errors).into());
        }
        audit_normalized_root_aliases(&roots, &approved_pins, &effective)?;
        let mut enrollment = template.clone();
        enrollment.identity_evidence = candidate["identityEvidence"].clone();
        enrollment.unresolved_roots = candidate
            .get("unresolvedRoots")
            .cloned()
            .unwrap_or_else(|| json!([]));
        enrollment.unresolved_reasons = candidate
            .get("unresolvedReasons")
            .cloned()
            .unwrap_or_else(|| json!([]));
        enrollment.roots_complete = candidate["rootsComplete"].as_bool().unwrap_or(false);
        if !root_errors.is_empty() {
            enrollment.roots_complete = false;
        }
        if !normalization_notes.is_empty() {
            enrollment
                .unresolved_roots
                .as_array_mut()
                .context("invalid unresolved root coverage")?
                .extend(normalization_notes);
            enrollment.roots_complete = false;
        }
        enrollment.candidate_hash = candidate_hash;
        ensure!(
            enrollment.unresolved_roots.is_array() && enrollment.unresolved_reasons.is_array(),
            "invalid coverage diagnostics"
        );
        let volumes = roots
            .iter()
            .map(|root| root.identity.device)
            .collect::<BTreeSet<_>>();
        // At most two prepared candidates may coexist, and recursive preparation
        // never competes on one native volume. The guard spans immutable capture
        // through finalize so concurrent batches cannot accumulate unbounded trees.
        let _preparation = self.shared.preparation.acquire(&volumes)?;
        let (previous_state, prepared_uncertainty_epoch) = {
            let lock_wait =
                diagnostics::StageTimer::new("tracking_materialization_lock_wait", roots.len(), 0);
            let apps = self.shared.apps()?;
            drop(lock_wait);
            ensure!(
                apps.contains_key(&id) || apps.len() < MAX_SOFTWARE,
                "software tracking limit reached"
            );
            let old = apps.get(&id);
            ensure!(
                old.is_some() == refreshing,
                "software membership changed during root approval"
            );
            #[cfg(windows)]
            projection
                .check_previous(old, self.shared.uncertainty_epoch.load(Ordering::Acquire))?;
            #[cfg(target_os = "linux")]
            if let Some((revision, _)) = &linux_renewal {
                let old = old.context("software disappeared during root approval")?;
                let uncertainty = self.shared.uncertainty_epoch.load(Ordering::Acquire);
                ensure!(
                    materialization_revision(old, uncertainty)? == *revision,
                    "software changed during root approval"
                );
            }
            if let Some(old) = old {
                ensure!(
                    old.pending.is_none() && old.record.pending_references().next().is_none(),
                    "bundle has active or durable original work; recover/finalize it before changing authority"
                );
                ensure!(
                    old.record.auto_enrollment.is_some(),
                    "automatic discovery cannot replace manual software authority"
                );
                match renewal {
                    #[cfg(target_os = "linux")]
                    Some(MetadataRenewal::LinuxPolicyExpansion) => ensure!(
                        linux_policy_preserves_roots(&old.record.roots, &roots),
                        "Linux policy reapproval must retain exact old roots and add only installation/runtime roots"
                    ),
                    Some(_) => ensure!(pristine_metadata_enrollment(old)
                        && roots.len() == old.record.roots.len()
                        && source_identity == old.record.source_identity.as_ref(),
                        "metadata reapproval cannot replace history or widen/change source identity"),
                    None => {}
                }
                if !guarded_renewal {
                    for old_root in &old.record.roots {
                        ensure!(roots.iter().any(|root| root.id == old_root.id
                            && root.identity == old_root.identity && root.allowed_files == old_root.allowed_files),
                            "discovery omitted a previously approved root; cannot silently shrink full scope");
                    }
                }
            }
            let uncertainty_epoch = self.shared.uncertainty_epoch.load(Ordering::Acquire);
            (
                old.map(|old| previous_materialization(old, uncertainty_epoch))
                    .transpose()?,
                uncertainty_epoch,
            )
        };
        #[cfg(test)]
        {
            let hook = self
                .shared
                .materialization_prepare_hook
                .lock()
                .map_err(|_| anyhow::anyhow!("materialization test hook lock poisoned"))?
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let old_record = previous_state.as_ref().map(|old| &old.record);
        #[cfg(target_os = "linux")]
        let expected_renewal = linux_renewal.map(|(_, expected)| expected);
        #[cfg(windows)]
        let expected_renewal = if guarded_renewal {
            Some(
                self.shared
                    .store
                    .read_record(&id)?
                    .context("paused durable tracking row disappeared")?,
            )
        } else {
            None
        };
        // Retain old immutable files and database links until the new revision
        // commits. A stale or deferred index is not a capture receipt or baseline.
        let previous = old_record.filter(|_| renewal.is_none()).and_then(|old| {
            old.bundle_index_source
                .as_ref()
                .map(|source| source.certificate(old))
        });
        let mut record = TrackedSoftware {
            authorization_pending: false,
            id: id.clone(),
            app_id: Some(app_id.into()),
            source_identity: source_identity.cloned(),
            name: name.into(),
            tracked: false,
            provider_id: if guarded_renewal {
                old_record.and_then(|old| old.provider_id.clone())
            } else {
                old_record
                    .and_then(|old| old.provider_id.clone())
                    .or_else(|| policy.provider_id.clone())
            },
            autosave: false,
            dirty: true,
            status: "needs_backup".into(),
            last_saved_at: None,
            file_count: None,
            logical_bytes: None,
            error: enrollment.root_failure_message(),
            roots,
            dirty_generation: previous_state
                .as_ref()
                .map_or(0, |old| old.dirty_generation)
                .checked_add(1)
                .context("dirty generation exhausted")?,
            unknown_generation: old_record.map_or(0, |old| old.unknown_generation),
            last_confirmed_uploaded_generation: previous_state
                .as_ref()
                .map_or(0, |old| old.confirmed_generation),
            tracking_grant: Value::Null,
            autosave_grant: None,
            baseline: None,
            baseline_full_scope: false,
            bundle_index_source: None,
            previous_bundle_manifest: previous,
            auto_enrollment: Some(enrollment),
            app_running: old_record.and_then(|old| old.app_running),
            capture_receipt: None,
            pending_work: None,
            backup_destinations: old_record
                .map(|old| old.backup_destinations.clone())
                .unwrap_or_default(),
        };
        record.validate()?;
        // Only native metadata is read here. App installations are not hashed to
        // paint a dashboard; the engine's actual capture supplies content later.
        let mut snapshot = Snapshot::default();
        let mut scan_fence = crate::scan_watch::ScanFence::default();
        #[cfg(target_os = "linux")]
        let watch_budget = crate::scan_watch::WatchBudget::default();
        let mut readable_roots = Vec::new();
        let mut total_path_bytes = 0_usize;
        let capture_roots = record.roots.clone();
        let prepare_root = |root: &ApprovedRoot| -> Result<(ApprovedRoot, Snapshot, crate::scan_watch::ScanFence)> {
            let pin = approved_pins
                .get(&root.id)
                .context("capture root has no native pin")?;
            let index = capture_materialization_root(root, pin, &effective, &self.shared, census,
                #[cfg(target_os = "linux")]
                &watch_budget,
            );
            #[cfg(windows)]
            if let Err(error) = &index {
                if allow_projection
                    && projectable_installation(root)
                    && scan::windows_projection_root(error) == Some(root.id.as_str())
                {
                    // Narrowing an already alias-audited tree cannot introduce
                    // an overlap; the new exact leaves still get a policy audit.
                    let narrower =
                        project_installation(root.clone(), pin, &effective, &self.shared)?;
                    let index = capture_materialization_root(
                        &narrower,
                        pin,
                        &effective,
                        &self.shared,
                        census,
                    )?;
                    return Ok((narrower, index.0, index.1));
                }
            }
            let (index, fence) = index?;
            Ok((root.clone(), index, fence))
        };
        let mut root_index = 0usize;
        while root_index < capture_roots.len() {
            // Two disjoint native volumes may prepare concurrently. Same-volume
            // recursion remains serial to avoid unbounded random-I/O contention.
            let parallel = root_index + 1 < capture_roots.len()
                && capture_roots[root_index].identity.device
                    != capture_roots[root_index + 1].identity.device;
            let captures = if parallel {
                std::thread::scope(|scope| {
                    let first = scope.spawn(|| prepare_root(&capture_roots[root_index]));
                    let second = scope.spawn(|| prepare_root(&capture_roots[root_index + 1]));
                    Ok::<_, anyhow::Error>(vec![
                        first.join().map_err(|_| {
                            anyhow::anyhow!("native root preparation worker panicked")
                        })?,
                        second.join().map_err(|_| {
                            anyhow::anyhow!("native root preparation worker panicked")
                        })?,
                    ])
                })?
            } else {
                vec![prepare_root(&capture_roots[root_index])]
            };
            let prepared_count = captures.len();
            for (offset, capture) in captures.into_iter().enumerate() {
                match capture {
                    Ok((root, index, fence)) => {
                        scan_fence.append(fence)?;
                        #[cfg(windows)]
                        if capture_roots[root_index + offset].allowed_files.is_none()
                            && root.allowed_files.is_some()
                        {
                            root_omissions.push(installation_projection_note(&root));
                        }
                        #[cfg(not(windows))]
                        let _ = offset;
                        ensure!(
                            index.nodes.len() <= MAX_FILES.saturating_sub(snapshot.nodes.len()),
                            "normalized bundle index exceeds bounded entry count"
                        );
                        total_path_bytes = total_path_bytes
                            .checked_add(index.path_bytes()?)
                            .context("bundle path size overflow")?;
                        ensure!(
                            total_path_bytes <= model::MAX_PATH_BYTES,
                            "bundle index exceeds bounded path memory"
                        );
                        for (id, node) in index.nodes {
                            ensure!(
                                snapshot.nodes.insert(id, node).is_none(),
                                "normalized bundle indexed a file twice"
                            );
                        }
                        snapshot.root_metadata.extend(index.root_metadata);
                        snapshot.root_stamps.extend(index.root_stamps);
                        readable_roots.push(root);
                    }
                    Err(error) => {
                        if previous_state.is_some() {
                            return Err(error).context(
                                "root refresh failed; prior authority, index and baseline are retained",
                            );
                        }
                        if !diagnostics::unavailable(&error)
                            && !error.is::<quicksave_platform::LinkOutsideLogicalRoot>()
                        {
                            return Err(error);
                        }
                        root_errors.extend(diagnostics::root_failure(&error));
                    }
                }
            }
            root_index += prepared_count;
        }
        if readable_roots.is_empty() || (!root_errors.is_empty() && snapshot.nodes.is_empty()) {
            return Err(RootFailures(root_errors).into());
        }
        #[cfg(target_os = "linux")]
        audit_linux_selected_leaf_aliases(&readable_roots, &snapshot)?;
        record.roots = readable_roots;
        let enrollment = record
            .auto_enrollment
            .as_mut()
            .context("native enrollment is missing")?;
        let projection_notes = root_omissions
            .iter()
            .filter(|root| root["code"] == "windows_installation_projected");
        let unresolved = enrollment
            .unresolved_roots
            .as_array_mut()
            .context("invalid unresolved native roots")?;
        let before = unresolved.len();
        unresolved.extend(root_errors.iter().chain(projection_notes).cloned());
        enrollment.roots_complete &= unresolved.len() == before;
        enrollment.app_evidence_hash = digest(&json!({
            "appId": app_id, "identityEvidence": enrollment.identity_evidence,
            "roots": record.roots.iter().map(scan::root_request).collect::<Vec<_>>(),
        }))?;
        record.error = enrollment.root_failure_message();
        let snapshot = Arc::new(snapshot);
        record.validate()?;
        let previous_paths = previous_state
            .as_ref()
            .and_then(|old| old.current.as_deref())
            .map(Snapshot::path_bytes)
            .transpose()?
            .unwrap_or(0);
        let summary = snapshot.summarize(&record.roots)?;
        let path_bytes = summary.path_bytes;
        // Reject revisions and quotas already invalid before touching storage.
        // Re-check them after staging because this does not reserve publication.
        let checked_totals = |apps: &BTreeMap<String, Runtime>| {
            scan_fence.verify()?;
            let old = apps.get(&id);
            ensure_materialization_revision(
                old,
                previous_state.as_ref(),
                prepared_uncertainty_epoch,
                self.shared.uncertainty_epoch.load(Ordering::Acquire),
            )?;
            materialization_index_totals(
                &self.shared,
                old,
                apps.len(),
                previous_paths,
                snapshot.nodes.len(),
                path_bytes,
            )
        };
        {
            let apps = self.shared.apps()?;
            checked_totals(&apps)?;
        }
        // Publish only unreferenced, unsigned bytes here. Grant issuance and the
        // manifest stay behind revision/epoch, quota, policy and root checks.
        let staged = stage_index_inner(&snapshot, summary, None, &record, &self.shared.policy)?;
        let identity = &staged.analysis.identity;
        for root in &record.roots {
            RootContext::approved(root, None, "verify_materialized_root_identity").run(
                &effective,
                || {
                    approved_pins
                        .get(&root.id)
                        .context("materialized root lost its native authority handle")?
                        .check()
                },
            )?;
        }
        let lock_wait = diagnostics::StageTimer::new(
            "tracking_materialization_lock_wait",
            record.roots.len(),
            snapshot.nodes.len(),
        );
        let mut apps = self.shared.apps()?;
        drop(lock_wait);
        let _lock_hold = diagnostics::StageTimer::new(
            "tracking_materialization_lock_hold",
            record.roots.len(),
            snapshot.nodes.len(),
        );
        let (total, total_paths) = checked_totals(&apps)?;
        let store = self.shared.store.as_ref();
        if !guarded_renewal || cfg!(target_os = "linux") {
            template.verify(store)?;
        }
        let tracking_scope = record.tracking_scope();
        #[cfg(windows)]
        let projected_ids: BTreeSet<_> = root_omissions
            .iter()
            .filter(|note| note["code"] == "windows_installation_projected")
            .filter_map(|note| note["rootId"].as_str())
            .collect();
        let check_publication_roots = |roots: &[ApprovedRoot]| -> Result<()> {
            scan_fence.verify()?;
            for root in roots {
                RootContext::approved(root, None, "verify_persisted_root_identity").run(
                    &effective,
                    || {
                        let pin = approved_pins
                            .get(&root.id)
                            .context("persisted root lost its native authority handle")?;
                        #[cfg(windows)]
                        if projected_ids.contains(root.id.as_str()) {
                            return scan::verify_windows_projected_leaves(
                                &snapshot,
                                root,
                                pin,
                                &effective,
                                &self.shared.stop,
                                &self.shared.io,
                                census,
                            );
                        }
                        pin.check()
                    },
                )?;
            }
            scan_fence.verify()
        };
        #[cfg(any(target_os = "linux", windows))]
        let issued = match &expected_renewal {
            Some(expected) => {
                let previous = previous_state
                    .as_ref()
                    .context("paused tracking revision disappeared")?;
                let is_current = || {
                    self.shared.uncertainty_epoch.load(Ordering::Acquire)
                        == prepared_uncertainty_epoch
                        && previous.events.0.load(Ordering::Acquire) == previous.events.1
                        && scan_fence.verify().is_ok()
                };
                let issued = store.commit_metadata_reenrollment(
                    expected,
                    &serde_json::to_value(&record)?,
                    &is_current,
                    &mut |seal| {
                        let source = staged.finish(&record, seal)?;
                        check_publication_roots(&record.roots)?;
                        Ok(serde_json::to_value(source)?)
                    },
                )?.context("saved index reapproval no longer matches its durable tracking authority")?;
                Some(issued)
            }
            #[cfg(windows)]
            None if old_record.is_none() && staged.staging.is_some() => {
                if !projected_ids.is_empty() {
                    check_publication_roots(&record.roots)?;
                }
                store.issue_new_tracking_bundle_grants(&tracking_scope, &mut |seal| {
                    Ok(serde_json::to_value(staged.finish(&record, seal)?)?)
                })?
            }
            None => None,
        };
        #[cfg(any(target_os = "linux", windows))]
        let bundled = issued
            .map(|issued| {
                Ok::<_, anyhow::Error>((
                    issued.tracking_grant,
                    serde_json::from_value::<BundleIndexSource>(issued.bundle_index_source)?,
                ))
            })
            .transpose()?;
        #[cfg(not(any(target_os = "linux", windows)))]
        let bundled: Option<(Value, BundleIndexSource)> = None;
        let source = if let Some((tracking_grant, source)) = bundled {
            let index = source.scope(
                &tracking_scope,
                "index",
                &source.index.name,
                &source.index.hash,
            );
            let manifest = source.scope(
                &tracking_scope,
                "manifest",
                &source.manifest.name,
                &source.manifest.hash,
            );
            ensure!(
                source.snapshot_identity == staged.source.snapshot_identity
                    && source.revision_id == staged.source.revision_id
                    && source.tracking_scope_hash == staged.source.tracking_scope_hash
                    && source.index.name == staged.source.index.name
                    && source.index.hash == staged.source.index.hash
                    && (guarded_renewal
                        || verify_exact_grant_batch(
                            store,
                            [
                                ("tracking", &tracking_scope, &tracking_grant),
                                ("bundle_index", &index, &source.index.grant),
                                ("bundle_manifest", &manifest, &source.manifest.grant),
                            ]
                        )? == [true, true, true]),
                "atomic native bundle authority could not be authenticated"
            );
            record.tracking_grant = tracking_grant;
            source
        } else {
            ensure!(
                !guarded_renewal,
                "guarded reapproval requires durable admission"
            );
            record.tracking_grant = store.issue_grant("tracking", &tracking_scope)?;
            ensure!(
                store.verify_grant("tracking", &tracking_scope, &record.tracking_grant)?,
                "native tracking grant could not be authenticated"
            );
            staged.finish_with_store(&record, store)?
        };
        #[cfg(windows)]
        let new_source_revision = census == scan::MetadataCensus::WindowsSource
            && old_record
                .and_then(|record| record.bundle_index_source.as_ref())
                .is_none_or(|previous| previous.revision_id != source.revision_id);
        record.file_count = Some(source.file_count);
        record.logical_bytes = Some(source.logical_bytes);
        record.bundle_index_source = Some(source);
        record.previous_bundle_manifest = None;
        record.tracked = true;
        if !guarded_renewal {
            check_publication_roots(&record.roots)?;
            store.save_record(&serde_json::to_value(&record)?)?;
        }
        // The store cannot lock arbitrary native writers. A change during its
        // durable write leaves valid HISTORICAL metadata, not a fresh census.
        // Keep the record/runtime (never roll back a successful commit), but
        // fence freshness and require reconciliation, including after restart.
        let publication_changed = !scan_fence.covered() || scan_fence.verify().is_err();
        if publication_changed {
            record.error = Some("Source changed or observation was unavailable during index publication; metadata is historical and reconciliation is required.".into());
            record.dirty = true;
            record.status = "checking".into();
        }
        // Publish only after every sidecar, grant and final record is durable.
        let value = record.sanitized();
        let generation = record.dirty_generation;
        let confirmed = record.last_confirmed_uploaded_generation;
        let runtime = Runtime {
            authorization_paused: false,
            record,
            scheduler: Scheduler::new(generation, confirmed, self.shared.now())?,
            baseline: None,
            current: Some(snapshot.clone()),
            pending: None,
            event_epoch: Arc::new(AtomicU64::new(u64::from(publication_changed))),
            routed_events: Arc::default(),
            force_hash: true,
            watch_ok: false,
            index_identity: Some(
                blake3::hash(format!("{id}:{identity}").as_bytes())
                    .to_hex()
                    .to_string(),
            ),
            observation_event_epoch: 0,
            observation_uncertainty_epoch: 0,
            policy_pending: false,
        };
        if let Some(previous) = apps.insert(id.clone(), runtime) {
            self.shared.baseline_path_bytes.fetch_sub(
                previous
                    .baseline
                    .as_ref()
                    .map(|s| s.path_bytes())
                    .transpose()?
                    .unwrap_or(0),
                Ordering::AcqRel,
            );
            self.shared.baseline_entries.fetch_sub(
                previous.baseline.as_ref().map_or(0, |s| s.nodes.len()),
                Ordering::AcqRel,
            );
        }
        self.shared.index_entries.store(total, Ordering::Release);
        self.shared
            .index_path_bytes
            .store(total_paths, Ordering::Release);
        self.shared.reconfigure.store(true, Ordering::Release);
        #[cfg(windows)]
        let fresh = if new_source_revision && !publication_changed {
            self.handoff_windows_source_census(PublishedWindowsSourceCensus {
                app: &apps[&id],
                event_epoch: 0,
                uncertainty_epoch: prepared_uncertainty_epoch,
                previous_events: previous_state.map(|previous| previous.events),
                staged: Some(&staged),
            })
        } else {
            None
        };
        root_errors.extend(root_omissions);
        Ok(MaterializedCandidate {
            bundle: value,
            root_diagnostics: root_errors,
            #[cfg(windows)]
            fresh,
        })
    }

    /// Sanitized cached real bundle revisions. No source scans or content I/O.
    pub fn bundles(&self) -> Result<Vec<Value>> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let mut bundles = Vec::new();
        for app in apps.values_mut() {
            if self.shared.validate_tracking(app).is_err() {
                // A quarantined app is not a verified bundle; it must not
                // prevent independent applications from being listed.
                continue;
            }
            crate::sync_record(app);
            if !app.scheduler.paused
                && app.record.tracked
                && app.record.bundle_index_source.is_some()
                && app.current.is_some()
            {
                bundles.push(app.record.sanitized());
            }
        }
        Ok(bundles)
    }

    /// Native-only private record. List/UI roots expose approved display paths
    /// and roles, never native identities, grants, leaf allowlists or sidecars.
    pub fn bundle_record(&self, software_id: &str) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps.get_mut(software_id).context("unknown real bundle")?;
        self.shared.validate_tracking(app)?;
        ensure!(
            !app.scheduler.paused
                && app.record.tracked
                && app.current.is_some()
                && app.record.bundle_index_source.is_some(),
            "software does not have an authenticated materialized index"
        );
        crate::sync_record(app);
        Ok(serde_json::to_value(&app.record)?)
    }

    /// Revision-bound bounded page for all-app dashboards. No source I/O and no
    /// giant file-tree copies. A changed bundle generation invalidates cursors.
    pub fn bundle_listing(&self, cursor: Option<&str>, limit: usize) -> Result<Value> {
        self.shared.check_running()?;
        ensure!(
            limit > 0 && limit <= model::MAX_PAGE,
            "bundle page limit must be 1..=500"
        );
        let mut apps = self.shared.apps()?;
        let mut hash = blake3::Hasher::new();
        for (id, app) in apps.iter_mut() {
            self.shared.validate_tracking(app)?;
            if !app.scheduler.paused && app.record.tracked && app.current.is_some() {
                if let Some(source) = &app.record.bundle_index_source {
                    hash.update(id.as_bytes());
                    hash.update(source.revision_id.as_bytes());
                }
            }
        }
        let identity = hash.finalize().to_hex().to_string();
        let offset = if let Some(cursor) = cursor {
            ensure!(cursor.len() <= 1024, "oversized bundle cursor");
            let (snapshot, offset) = cursor.rsplit_once(':').context("invalid bundle cursor")?;
            ensure!(
                snapshot == identity,
                "bundle revisions changed; restart pagination"
            );
            offset
                .parse::<usize>()
                .context("invalid bundle page offset")?
        } else {
            0
        };
        let mut values = Vec::with_capacity(limit);
        let mut index = 0_usize;
        let mut more = false;
        for app in apps.values_mut() {
            if app.scheduler.paused
                || !app.record.tracked
                || app.current.is_none()
                || app.record.bundle_index_source.is_none()
            {
                continue;
            }
            if index >= offset {
                if values.len() == limit {
                    more = true;
                    break;
                }
                crate::sync_record(app);
                values.push(app.record.sanitized());
            }
            index += 1;
        }
        ensure!(offset <= index, "bundle cursor exceeds indexed revisions");
        Ok(json!({"bundles": values,
            "nextCursor": if more { Some(format!("{identity}:{}", offset + limit)) } else { None }}))
    }

    /// Native ownership callback. A signed observation is a hint, never a clean
    /// bit, a content grant or permission to contact a provider.
    pub fn observe_application(&self, event: &Value) -> Result<Value> {
        self.shared.check_running()?;
        model::bounded_json(event, 64 * 1024)?;
        let software = event["softwareId"]
            .as_str()
            .context("observation software ID is missing")?;
        let app_id = event["appId"]
            .as_str()
            .context("observation app ID is missing")?;
        let kind = event["kind"]
            .as_str()
            .context("observation kind is missing")?;
        ensure!(
            matches!(kind, "app_open" | "app_close" | "change_hint"),
            "unsupported application observation"
        );
        let roots = event["rootIds"]
            .as_array()
            .context("observation exact root IDs are missing")?;
        ensure!(
            !roots.is_empty() && roots.len() <= MAX_ROOTS,
            "invalid observation root count"
        );
        let mut ids = BTreeSet::new();
        for root in roots {
            let id = root.as_str().context("invalid observed root ID")?;
            validate_id(id)?;
            ensure!(ids.insert(id.to_owned()), "duplicate observed root");
        }
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software)
            .context("observation software is not indexed")?;
        self.shared.validate_tracking(app)?;
        ensure!(
            !app.scheduler.paused
                && app.record.app_id.as_deref() == Some(app_id)
                && ids
                    .iter()
                    .all(|id| app.record.roots.iter().any(|root| &root.id == id)),
            "native observation identity/root ownership does not match indexed authority"
        );
        let scope = json!({
            "version": 1, "softwareId": software, "appId": app_id, "kind": kind,
            "rootIds": ids,
            "trackingScopeHash": digest(&app.record.tracking_scope())?,
        });
        ensure!(
            event["scope"] == scope
                && self.shared.store.verify_grant(
                    "tracking_observation",
                    &scope,
                    &event["grant"]
                )?,
            "application observation was not authenticated by the native owner"
        );
        app.event_epoch.fetch_add(1, Ordering::AcqRel);
        app.scheduler.hint(self.shared.now())?;
        // Normal lifecycle/use hints are not filesystem proof gaps. A qualified
        // native metadata reconciliation can still prove an unchanged baseline;
        // overflow/watch-error epochs independently force uncertain capture.
        if kind == "app_open" {
            app.record.app_running = Some(true);
        }
        if kind == "app_close" {
            app.record.app_running = Some(false);
        }
        self.shared.persist(app)?;
        self.shared.wake();
        Ok(
            json!({"softwareId": software, "reconciliationRequired": true,
            "dirtyGeneration": app.scheduler.dirty_generation, "cloudWrite": false}),
        )
    }

    /// Native-only revocation. Keeps every source byte, index, immutable local
    /// manifest and engine/cloud revision; disables only future authority.
    pub fn disable_automatic_tracking(&self) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let mut policies = BTreeSet::new();
        let mut disabled = Vec::new();
        // Revoke every global scope before any fallible record write, so a
        // persistence failure cannot leave other auto-enrolled apps authorized.
        for app in apps.values() {
            if let Some(enrollment) = &app.record.auto_enrollment {
                if policies.insert(digest(&enrollment.policy_scope)?) {
                    self.shared
                        .store
                        .revoke_grant("app_tracking_policy", &enrollment.policy_scope)?;
                }
            }
        }
        for app in apps.values_mut() {
            let Some(_) = &app.record.auto_enrollment else {
                continue;
            };
            self.shared.revoke_autosave(app)?;
            self.shared
                .store
                .revoke_grant("tracking", &app.record.tracking_scope())?;
            app.scheduler.revoke();
            app.watch_ok = false;
            app.record.tracked = false;
            app.record.error = Some(
                "Automatic tracking is disabled; saved local/cloud history is retained.".into(),
            );
            self.shared.persist(app)?;
            disabled.push(json!({"softwareId": app.record.id,
                "revisionId": app.record.bundle_index_source.as_ref().map(|source| &source.revision_id)}));
        }
        self.shared.reconfigure.store(true, Ordering::Release);
        self.shared.wake();
        Ok(json!({"disabled": disabled, "keepsLocalData": true, "keepsVersionHistory": true}))
    }

    /// Counts refer to authenticated actual records, never discovery-plan rows.
    /// The service owns whether a global policy is enabled before any app exists.
    pub fn automatic_tracking_status(&self) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let mut indexed = 0_u64;
        let mut inactive = 0_u64;
        let mut dirty = 0_u64;
        let mut diagnostics = Vec::new();
        for app in apps
            .values_mut()
            .filter(|app| app.record.auto_enrollment.is_some())
        {
            if self.shared.validate_tracking(app).is_err() {
                inactive += 1;
                dirty += 1;
                if diagnostics.len() < MAX_DIAGNOSTICS {
                    diagnostics.push(json!({"softwareId":app.record.id,
                        "code":"tracking_authorization_unavailable",
                        "message":"Tracking authorization is unavailable; approvals and history are retained. This app is not counted as verified or Saved."}));
                }
                continue;
            }
            crate::sync_record(app);
            if app.record.tracked
                && !app.scheduler.paused
                && app.current.is_some()
                && app.record.bundle_index_source.is_some()
            {
                indexed += 1;
            } else {
                inactive += 1;
            }
            if app.record.dirty {
                dirty += 1;
            }
            if let Some(error) = &app.record.error {
                if diagnostics.len() < MAX_DIAGNOSTICS {
                    diagnostics.push(json!({"softwareId": app.record.id, "message": error}));
                }
            }
        }
        Ok(json!({
            "policyOwner": "native_service", "indexedApplications": indexed,
            "inactiveApplications": inactive, "dirtyApplications": dirty,
            "diagnostics": diagnostics, "io": self.shared.io.value(),
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetadataRenewal {
    DeferredLegacy,
    StaleEnrollment,
    #[cfg(target_os = "linux")]
    LinuxPolicyExpansion,
}

fn metadata_renewal(app: &Runtime, error: &anyhow::Error) -> Option<MetadataRenewal> {
    if !pristine_metadata_enrollment(app) {
        return None;
    }
    if error.is::<crate::DeferredLegacyAuthority>() {
        Some(MetadataRenewal::DeferredLegacy)
    } else if cfg!(windows)
        && error.is::<EnrollmentGrantDenied>()
        && app.authorization_paused
        && !app.record.autosave
        && app.record.autosave_grant.is_none()
    {
        Some(MetadataRenewal::StaleEnrollment)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn can_renew_linux_policy(
    app: &Runtime,
    template: &AutoEnrollment,
    store: &dyn TrackingStore,
) -> Result<bool> {
    let old = &app.record;
    let Some(enrollment) = &old.auto_enrollment else {
        return Ok(false);
    };
    if enrollment.policy_scope == template.policy_scope
        || !app.authorization_paused
        || !app.scheduler.paused
        || !old.authorization_pending
        || !old.tracked
        || old.autosave
        || old.autosave_grant.is_some()
        || !pristine_metadata_enrollment(app)
        || app.scheduler.last_confirmed_uploaded_generation != 0
        || old
            .backup_destinations
            .values()
            .any(|history| history != &model::BackupDestination::default())
        || !old.bundle_index_source.as_ref().is_some_and(|source| {
            source.version == 1
                && source.content_state == "metadata_indexed"
                && source.capture_receipt_hash.is_none()
        })
    {
        return Ok(false);
    }
    // A superseded policy is not a revocation of the exact native roots. The
    // previous policy must actually be denied, and the raw tracking MAC must
    // still authenticate the old enrollment independently of that policy.
    let tracking_scope = old.tracking_scope();
    if verify_exact_grant_batch(
        store,
        [
            crate::tracking_grant_check(old, &tracking_scope),
            (
                "app_tracking_policy",
                &enrollment.policy_scope,
                &enrollment.policy_grant,
            ),
        ],
    )? != [true, false]
    {
        return Ok(false);
    }
    enrollment.verify_record_evidence(old)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn linux_policy_preserves_roots(old_roots: &[ApprovedRoot], roots: &[ApprovedRoot]) -> bool {
    // Root order and signed provenance can change under fresh discovery, but
    // the old IDs, paths, roles, native identities and leaf scopes cannot.
    old_roots.iter().all(|old| {
        roots
            .iter()
            .find(|root| root.id == old.id)
            .is_some_and(|root| root.authority() == old.authority())
    }) && roots.iter().all(|root| {
        old_roots.iter().any(|old| old.id == root.id)
            || (matches!(root.role.as_str(), "installation" | "runtime")
                && root
                    .source
                    .as_ref()
                    .and_then(|source| source["roles"].as_array())
                    .is_some_and(|roles| {
                        !roles.is_empty()
                            && roles.iter().all(|role| {
                                matches!(role.as_str(), Some("installation" | "runtime"))
                            })
                    }))
    })
}

fn pristine_metadata_enrollment(app: &crate::Runtime) -> bool {
    app.record.auto_enrollment.is_some()
        && app.record.last_saved_at.is_none()
        && app.record.last_confirmed_uploaded_generation == 0
        && app.record.baseline.is_none()
        && !app.record.baseline_full_scope
        && app.baseline.is_none()
        && app.record.capture_receipt.is_none()
        && app.record.pending_references().next().is_none()
        && app.pending.is_none()
        && app.scheduler.flight.is_none()
        && app.record.previous_bundle_manifest.is_none()
}

fn container_boundary(root: &ApprovedRoot) -> bool {
    matches!(
        root.source
            .as_ref()
            .and_then(|source| source["classification"].as_str()),
        Some("container" | "group_container")
    )
}

fn normalization_note(root: &ApprovedRoot) -> Value {
    json!({
        "rootId": root.id, "path": root.path,
        "classification": root.source.as_ref().and_then(|source| source.get("classification")),
        "code": "container_boundary_indexed_via_verified_children",
        "preventsFullScopeCapture":true,"complete":false,
        "message": "Only independently verified child scopes are indexed; the enclosing container is not claimed as fully captured.",
    })
}

fn merge_root_provenance(parent: &mut ApprovedRoot, child: &ApprovedRoot) -> Result<()> {
    let source = parent
        .source
        .as_mut()
        .context("normalized root has no native provenance")?;
    let mut roles = BTreeSet::from([parent.role.clone()]);
    let empty = Value::Null;
    for value in [
        &source["roles"],
        child
            .source
            .as_ref()
            .map(|source| &source["roles"])
            .unwrap_or(&empty),
    ] {
        if let Some(values) = value.as_array() {
            for value in values {
                roles.insert(
                    value
                        .as_str()
                        .context("invalid normalized native role")?
                        .to_owned(),
                );
            }
        }
    }
    source["roles"] = json!(roles);
    let proof = json!({
        "rootId": child.id, "path": child.path, "identity": child.identity,
        "allowedFiles": child.allowed_files, "role": child.role,
        "candidateRootId": child.source.as_ref().and_then(|s| s.get("candidateRootId")),
        "classification": child.source.as_ref().and_then(|s| s.get("classification")),
        "evidenceHash": child.source.as_ref().and_then(|s| s.get("evidenceHash")),
        "baseId": child.source.as_ref().and_then(|s| s.get("baseId")),
        "baseIdentity": child.source.as_ref().and_then(|s| s.get("baseIdentity")),
    });
    if source.get("normalizedRootProofs").is_none() {
        source["normalizedRootProofs"] = json!([]);
    }
    let proofs = source["normalizedRootProofs"]
        .as_array_mut()
        .context("invalid normalized root proofs")?;
    proofs.push(proof);
    if let Some(previous) = child
        .source
        .as_ref()
        .and_then(|s| s["normalizedRootProofs"].as_array())
    {
        proofs.extend(previous.iter().cloned());
    }
    ensure!(
        proofs.len() <= MAX_ROOTS,
        "normalized root proofs exceed bound"
    );
    parent.validate()
}

/// These are native candidate pins, not grants or disjointness proofs. A
/// parent may subsume a verified child only on positive native containment;
/// retained roots receive full policy/alias audits after normalization.
/// Container boundaries instead yield to independently evidenced
/// children, preserving partial coverage rather than claiming caches/vaults or
/// unselected container siblings. No bytes are counted twice.
fn normalize_root(
    roots: &mut Vec<ApprovedRoot>,
    pins: &mut Vec<scan::PinnedRoot>,
    mut root: ApprovedRoot,
    pin: scan::PinnedRoot,
    notes: &mut Vec<Value>,
) -> Result<()> {
    let mut index = 0;
    while index < roots.len() {
        if roots[index].path == root.path
            && roots[index].identity == root.identity
            && roots[index].allowed_files == root.allowed_files
        {
            merge_root_provenance(&mut roots[index], &root)?;
            return Ok(());
        }
        let previous_contains = roots[index].allowed_files.is_none()
            && root.path.starts_with(&roots[index].path)
            && pin.is_inside(&pins[index])?;
        if previous_contains {
            if container_boundary(&roots[index]) {
                notes.push(normalization_note(&roots[index]));
                roots.remove(index);
                pins.remove(index);
                continue;
            }
            merge_root_provenance(&mut roots[index], &root)?;
            return Ok(());
        }
        let new_contains = root.allowed_files.is_none()
            && roots[index].path.starts_with(&root.path)
            && pins[index].is_inside(&pin)?;
        if new_contains {
            if container_boundary(&root) {
                notes.push(normalization_note(&root));
                return Ok(());
            }
            merge_root_provenance(&mut root, &roots[index])?;
            roots.remove(index);
            pins.remove(index);
            continue;
        }
        // Lack of native containment is NOT disjointness. Preserve both
        // candidates for the mandatory final anti-alias audit.
        index += 1;
    }
    roots.push(root);
    pins.push(pin);
    Ok(())
}

fn audit_normalized_root_aliases(
    roots: &[ApprovedRoot],
    pins: &BTreeMap<String, scan::PinnedRoot>,
    policy: &TrackingPolicy,
) -> Result<()> {
    let context =
        |root: &ApprovedRoot| RootContext::approved(root, None, "audit_normalized_root_aliases");
    let reject_overlap = |overlap: bool| -> Result<()> {
        ensure!(
            !overlap,
            diagnostics::ScopeGrantViolation(
                "incompatible native root aliases/overlaps require explicit reviewed scopes"
            )
        );
        Ok(())
    };
    let mut pairs = Vec::new();
    let mut endpoints = Vec::new();
    for (index, right) in roots.iter().enumerate() {
        for left in &roots[..index] {
            context(right).run(policy, || {
                if left.path == right.path && left.identity == right.identity {
                    return reject_overlap(match (&left.allowed_files, &right.allowed_files) {
                        (Some(a), Some(b)) => !a.is_disjoint(b),
                        _ => true,
                    });
                }
                // On Linux a leaf's parent handle is not a whole-tree grant.
                // Audit its real file IDs against the bounded metadata index
                // before publication, without walking unselected siblings.
                let left_leaves = left.allowed_files.is_some();
                let right_leaves = right.allowed_files.is_some();
                if (cfg!(target_os = "linux") && (left_leaves || right_leaves))
                    || (left_leaves && right_leaves)
                {
                    return Ok(());
                }
                let a = pins
                    .get(&left.id)
                    .context("normalized left root has no native pin")?;
                let b = pins
                    .get(&right.id)
                    .context("normalized right root has no native pin")?;
                pairs.push((&a.safe, &b.safe));
                endpoints.push((left, right));
                Ok(())
            })?;
        }
    }
    #[cfg(windows)]
    match SafeRoot::overlaps_for_approval_group(&pairs) {
        Ok(overlaps) => {
            for ((_, root), overlap) in endpoints.iter().zip(overlaps) {
                reject_overlap(overlap).map_err(|error| context(root).attach(error))?;
            }
            return Ok(());
        }
        Err(error) if error.is::<quicksave_platform::ApprovalGroupBudgetExceeded>() => {
            // Fall back to fresh independent pair proofs only for aggregate
            // group capacity. Never retry a native inspection as disjointness.
        }
        Err(error) => {
            use quicksave_platform::{
                ApprovalGroupFailure, DirectoryIdentityInspectionFailure,
                DirectoryIdentityInspectionSide,
            };
            if let Some((left, right)) = error
                .downcast_ref::<ApprovalGroupFailure>()
                .and_then(|failure| failure.pair_index)
                .and_then(|index| endpoints.get(index))
            {
                let root = if error
                    .downcast_ref::<DirectoryIdentityInspectionFailure>()
                    .is_some_and(|failure| {
                        failure.side == DirectoryIdentityInspectionSide::Selected
                    }) {
                    left
                } else {
                    right
                };
                return Err(context(root).attach(error));
            }
            return Err(error);
        }
    }
    for ((_, right), (left_pin, right_pin)) in endpoints.into_iter().zip(pairs) {
        reject_overlap(
            left_pin
                .overlaps_for_approval(right_pin)
                .map_err(|error| context(right).attach(error))?,
        )
        .map_err(|error| context(right).attach(error))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn audit_linux_selected_leaf_aliases(roots: &[ApprovedRoot], snapshot: &Snapshot) -> Result<()> {
    let leaf_roots: BTreeMap<_, _> = roots
        .iter()
        .filter(|root| root.allowed_files.is_some())
        .map(|root| (root.id.as_str(), root))
        .collect();
    if leaf_roots.is_empty() || roots.len() < 2 {
        return Ok(());
    }
    let mut selected = BTreeMap::new();
    let alias_error = |root: &ApprovedRoot| {
        RootContext::approved(root, None, "audit_normalized_root_aliases").attach(
            diagnostics::ScopeGrantViolation("a selected native file aliases another bundle root")
                .into(),
        )
    };
    for node in snapshot.nodes.values() {
        if let Some(&root) = leaf_roots.get(node.root_id.as_str()) {
            let stamp = node
                .stamp
                .as_ref()
                .context("indexed leaf lacks a file stamp")?;
            if selected
                .insert((stamp.device, stamp.file_id), root)
                .is_some()
            {
                return Err(alias_error(root));
            }
        }
    }
    for node in snapshot.nodes.values() {
        if !leaf_roots.contains_key(node.root_id.as_str()) {
            if let Some(root) = node
                .stamp
                .as_ref()
                .and_then(|stamp| selected.get(&(stamp.device, stamp.file_id)))
            {
                return Err(alias_error(root));
            }
        }
    }
    Ok(())
}

fn bounded_error(error: &anyhow::Error) -> String {
    // Native diagnostics only. Never format grants, keys or source file bytes.
    diagnostics::message(error)
}

fn push_diagnostic(output: &mut Vec<Value>, bytes: &mut u64, omitted: &mut u64, diagnostic: Value) {
    let size = model::serialized_size(&diagnostic, MAX_DIAGNOSTIC_BYTES);
    if output.len() < MAX_DIAGNOSTICS {
        if let Ok(size) = size {
            if let Some(total) = bytes
                .checked_add(size)
                .filter(|total| *total <= MAX_DIAGNOSTIC_BYTES)
            {
                *bytes = total;
                output.push(diagnostic);
                return;
            }
        }
    }
    *omitted = omitted.saturating_add(1);
}
