// SPDX-License-Identifier: GPL-3.0-only
//! Native-only enrollment policy construction; no webview candidate authority.

use anyhow::{ensure, Context, Result};
use quicksave_platform::SafeRoot;
use quicksave_state::WorkspaceStore;
use quicksave_tracking::Tracker;
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

const OWNERSHIP: &[&str] = &[
    "native_installation_handle",
    "native_executable_handle",
    "cf_bundle_identifier",
    "cf_bundle_executable_native_handle",
    "validated_signed_bundle_identifier",
    "exact_cf_bundle_identifier_path",
    "cf_bundle_identifier_and_executable_handle",
    "container_metadata_identifier",
    "validated_signed_application_group",
    "xdg_desktop_file_id",
    "exact_flatpak_desktop_identifier",
    "exact_namespaced_desktop_id_path",
    "xdg_desktop_or_flatpak_identifier",
    "exact_numeric_steam_app_id",
    "exact_steam_appmanifest_id_and_installdir",
    "inventory_approved_exact_steam_app_id_userdata_path",
    "windows_registry_or_package_identity",
    "exact_windows_package_family",
    "reviewed_exact_windows_product_mapping",
    "reviewed_exact_product_mapping",
];

fn diagnostic_message(diagnostic: &Value) -> &str {
    fn message(value: &Value) -> Option<&str> {
        value.as_str().filter(|text| {
            !text.is_empty() && text.len() <= 4096 && !text.chars().any(char::is_control)
        })
    }
    message(&diagnostic["message"])
        .or_else(|| diagnostic["unresolvedReasons"].as_array()
            .and_then(|reasons| reasons.iter().take(32)
                .find_map(|reason| message(&reason["message"]))))
        .unwrap_or("Native ownership, root permissions, or application coverage needs review. No placeholder bundle was created.")
}

fn project_diagnostics(input: &Value) -> Vec<Value> {
    fn clean(value: &Value, limit: usize) -> Option<&str> {
        value.as_str().filter(|text| {
            !text.is_empty() && text.len() <= limit && !text.chars().any(char::is_control)
        })
    }
    let mut output = Vec::new();
    let mut shared_protection =
        std::collections::BTreeMap::<(String, String, String, String), usize>::new();
    for diagnostic in input.as_array().into_iter().flatten().take(256) {
        if output.len() == 256 {
            break;
        }
        let mut item = super::boundary::copy_fields(diagnostic, &["appId", "code"]);
        if let Some(name) = diagnostic
            .get("displayName")
            .or_else(|| diagnostic.get("name"))
            .and_then(|value| clean(value, 512))
        {
            item["name"] = json!(name);
        }
        let shared_failure = diagnostic["rootDiagnostics"]
            .as_array()
            .is_some_and(|roots| {
                roots
                    .iter()
                    .take(48)
                    .any(|root| root["inspectionSide"] == "protected")
            });
        item["message"] = if shared_failure {
            json!("Indexing is blocked by a shared protected-folder safety check. Existing revisions are retained; affected roots remain unverified.")
        } else {
            json!(diagnostic_message(diagnostic))
        };
        output.push(item.clone());
        let mut counted = BTreeSet::new();
        for root in diagnostic["rootDiagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .take(48)
        {
            if output.len() == 256 {
                break;
            }
            let omitted = matches!(
                root["code"].as_str(),
                Some(
                    "unselected_role"
                        | "data_only_container_boundary_omitted"
                        | "container_boundary_indexed_via_verified_children"
                        | "windows_installation_projected"
                )
            );
            if omitted {
                let mut detail = super::boundary::copy_fields(&item, &["appId", "name"]);
                detail["code"] = root["code"].clone();
                detail["message"] = json!(clean(&root["message"], 1024).unwrap_or(
                    "This root was intentionally omitted; application coverage remains partial."
                ));
                detail["severity"] = json!("info");
                if let Some(path) = clean(&root["path"], 4096) {
                    detail["path"] = json!(path);
                }
                output.push(detail);
                continue;
            }
            let role = clean(&root["role"], 64).unwrap_or("application");
            let stage = clean(&root["stage"], 128).unwrap_or("native metadata");
            let reason = clean(&root["reason"], 1024)
                .unwrap_or("Native access or root identity could not be verified.");
            if root["inspectionSide"] == "protected" {
                let path = clean(&root["protectedRootPath"], 4096)
                    .or_else(|| clean(&root["path"], 4096))
                    .unwrap_or("");
                let relative = clean(&root["relativePath"], 1024).unwrap_or("");
                let key = (
                    path.to_owned(),
                    stage.to_owned(),
                    relative.to_owned(),
                    reason.to_owned(),
                );
                if let Some(index) = shared_protection.get(&key).copied() {
                    if counted.insert(key) {
                        let count = output[index]["affectedApplications"].as_u64().unwrap_or(1);
                        output[index]["affectedApplications"] = json!(count + 1);
                    }
                    continue;
                }
                counted.insert(key.clone());
                let mut detail = json!({
                    "code":"tracking_policy_protection_unavailable",
                    "name":"Shared tracking safety rule",
                    "message":format!("Protected-folder safety check, {stage}: {reason}. Do not change secret-folder permissions; affected roots remain blocked."),
                    "affectedApplications":1,"stage":stage,
                });
                if !path.is_empty() {
                    detail["path"] = json!(path);
                }
                if !relative.is_empty() {
                    detail["relativePath"] = json!(relative);
                }
                shared_protection.insert(key, output.len());
                output.push(detail);
                continue;
            }
            let subject = match clean(&root["inspectionSide"], 32) {
                Some("protected") => "Protected-folder safety check".to_owned(),
                Some("both" | "undetermined") => "Folder-overlap safety check".to_owned(),
                _ => format!("{role} root"),
            };
            let mut detail = super::boundary::copy_fields(&item, &["appId", "name"]);
            detail["code"] = json!("native_root_unavailable");
            detail["message"] = json!(match clean(&root["relativePath"], 1024) {
                Some(relative) => format!("{subject}, {stage}: {reason} Entry: {relative}"),
                None => format!("{subject}, {stage}: {reason}"),
            });
            if let Some(path) = clean(&root["path"], 4096) {
                detail["path"] = json!(path);
            } else if let Some(path) = clean(&root["protectedRootPath"], 4096) {
                detail["path"] = json!(path);
            }
            output.push(detail);
        }
    }
    output
}

/// `input` is assembled solely from trusted Rust discovery and the spent native
/// tracking ticket. This helper is not an IPC dispatcher.
pub(super) fn materialize(
    store: &WorkspaceStore,
    tracker: &Tracker,
    input: &Value,
) -> Result<Value> {
    materialize_with_progress(store, tracker, input, &|_| {})
}

pub(super) fn materialize_with_progress(
    store: &WorkspaceStore,
    tracker: &Tracker,
    input: &Value,
    progress: &(dyn Fn(quicksave_tracking::BundleMaterializationProgress) + Send + Sync),
) -> Result<Value> {
    materialize_inner(
        store,
        tracker,
        input,
        progress,
        #[cfg(windows)]
        None,
    )
}

#[cfg(windows)]
pub(super) fn materialize_with_handoff(
    store: &WorkspaceStore,
    tracker: &Tracker,
    input: &Value,
    progress: &(dyn Fn(quicksave_tracking::BundleMaterializationProgress) + Send + Sync),
    on_index: &mut dyn FnMut(&str, Option<crate::observation::FreshSourceCensus>),
) -> Result<Value> {
    materialize_inner(store, tracker, input, progress, Some(on_index))
}

fn materialize_inner(
    store: &WorkspaceStore,
    tracker: &Tracker,
    input: &Value,
    progress: &(dyn Fn(quicksave_tracking::BundleMaterializationProgress) + Send + Sync),
    #[cfg(windows)] on_index: Option<
        &mut dyn FnMut(&str, Option<crate::observation::FreshSourceCensus>),
    >,
) -> Result<Value> {
    let report = input
        .get("report")
        .context("Native discovery report is missing")?;
    let candidates = report["bundlePlans"]
        .as_array()
        .context("Verified native plans are missing")?;
    ensure!(
        candidates.len() <= 4096,
        "Native application plan count exceeds its bound"
    );
    let policy = enrollment_policy(store, input)?;
    let scope = &policy["policyScope"];
    let discovery_scope = json!({"version":1,"source":"verified_native_discovery",
        "policyHash":blake3::hash(&serde_json::to_vec(scope)?).to_hex().to_string(),
        "candidatesHash":blake3::hash(&serde_json::to_vec(candidates)?).to_hex().to_string(),
    });
    // Reissuing an identical scope rotates its native nonce and revokes every
    // enrollment referencing the previous batch attestation. Reuse only an
    // exact, still-native-verified attestation; metadata alone is not authority.
    let mut retained = None;
    let mut seen = BTreeSet::new();
    for software in &store.document()?.software {
        if let Some(enrollment) = &software.auto_enrollment {
            if enrollment.policy_scope == *scope
                && enrollment.discovery_scope == discovery_scope
                && seen.insert(
                    blake3::hash(&serde_json::to_vec(&enrollment.discovery_grant)?)
                        .to_hex()
                        .to_string(),
                )
            {
                match store.verify_grant(
                    "bundle_discovery",
                    &discovery_scope,
                    &enrollment.discovery_grant,
                ) {
                    Ok(true) => {
                        retained = Some(enrollment.discovery_grant.clone());
                        break;
                    }
                    Ok(false) => {}
                    Err(error) if quicksave_state::is_legacy_credential_deferred(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    let grant = match retained {
        Some(grant) => grant,
        None => store.issue_grant("bundle_discovery", &discovery_scope)?,
    };
    let authority = json!({"policyScope":scope,"policyGrant":policy["policyGrant"],
        "discoveryScope":discovery_scope,"discoveryGrant":grant});
    let explicit_recheck = input["explicitAuthorizationRecheck"] == true;
    let materialize = || {
        tracker.materialize_bundles_with_handoff(
            candidates,
            &authority,
            explicit_recheck,
            progress,
            &mut |_| {},
        )
    };
    #[cfg(windows)]
    let mut output = if let Some(on_index) = on_index {
        tracker.materialize_bundles_with_windows_source_handoff(
            candidates,
            &authority,
            explicit_recheck,
            progress,
            on_index,
        )?
    } else {
        materialize()?
    };
    #[cfg(not(windows))]
    let mut output = materialize()?;
    let diagnostics = output["diagnostics"]
        .as_array_mut()
        .context("Materialization diagnostics are unavailable")?;
    // Keep named apps that could not produce a bundle ahead of general probe notices.
    for diagnostic in report
        .get("unresolvedApplications")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            report
                .get("diagnostics")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .take(256usize.saturating_sub(diagnostics.len()))
    {
        diagnostics.push(super::boundary::copy_fields(
            diagnostic,
            &[
                "appId",
                "displayName",
                "code",
                "message",
                "unresolvedReasons",
            ],
        ));
    }
    output["incomplete"] = json!(
        output["incomplete"] == true
            || report["inventoryIncomplete"] == true
            || report["unresolvedApplications"]
                .as_array()
                .is_some_and(|apps| !apps.is_empty())
    );
    output["enabled"] = json!(true);
    Ok(output)
}

fn reviewed_link_base(path: &Path) -> bool {
    cfg!(target_os = "linux")
        && quicksave_integrations::bundles::LINUX_REVIEWED_LINK_BASES
            .iter()
            .any(|base| path == Path::new(base))
}

fn reviewed_resource_base(path: &Path) -> bool {
    cfg!(target_os = "linux")
        && quicksave_integrations::bundles::LINUX_REVIEWED_RESOURCE_BASES
            .iter()
            .any(|base| path == Path::new(base))
}

fn reviewed_snap_runtime_base(path: &Path) -> bool {
    cfg!(target_os = "linux")
        && quicksave_integrations::bundles::LINUX_REVIEWED_SNAP_RUNTIME_BASES
            .iter()
            .any(|base| path == Path::new(base))
}

fn roles_for_base(
    native: &Value,
    path: &Path,
    requested: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    if reviewed_link_base(path) || reviewed_resource_base(path) || reviewed_snap_runtime_base(path)
    {
        let exact_role = if reviewed_snap_runtime_base(path) {
            "runtime"
        } else {
            "installation"
        };
        return Ok(requested
            .iter()
            .filter(|role| role.as_str() == exact_role)
            .cloned()
            .collect());
    }
    let installations = native
        .get("installationDirectories")
        .and_then(Value::as_array);
    ensure!(
        !cfg!(windows) || installations.is_some(),
        "Native Windows installation bases are missing"
    );
    if let Some(installations) = installations {
        ensure!(
            installations.len() <= 32,
            "Native installation base count exceeds its bound"
        );
        if !installations
            .iter()
            .any(|base| base.as_str().is_some_and(|base| Path::new(base) == path))
        {
            return Ok(requested
                .iter()
                .filter(|role| !matches!(role.as_str(), "installation" | "runtime"))
                .cloned()
                .collect());
        }
    }
    Ok(requested.clone())
}

// Callers must supply only a policy returned by WorkspaceStore::app_tracking_policy.
fn resolve_policy_provider(input: &Value, verified_policy: Option<&Value>) -> Value {
    input.get("defaultProviderId").cloned().unwrap_or_else(|| {
        verified_policy
            .map(|policy| policy["policyScope"]["providerId"].clone())
            .unwrap_or(Value::Null)
    })
}

pub(super) fn requested_tracking_roles(input: &Value) -> Result<BTreeSet<String>> {
    let defaults = ["installation", "save", "config", "runtime"];
    let Some(requested) = input.get("roles") else {
        return Ok(defaults.into_iter().map(str::to_owned).collect());
    };
    let requested = requested.as_array().context("Invalid native role policy")?;
    let mut roles = BTreeSet::new();
    for value in requested {
        let role = value.as_str().context("Invalid native root role")?;
        ensure!(
            defaults.contains(&role) && roles.insert(role.to_owned()),
            "Invalid native role policy"
        );
    }
    ensure!(!roles.is_empty(), "Invalid native role policy");
    Ok(roles)
}

/// Create/verify the real persistent policy before any inventory metadata read,
/// not merely after discovery when materialization happens.
pub(super) fn enrollment_policy(store: &WorkspaceStore, input: &Value) -> Result<Value> {
    let policy = if input["replacePolicy"] == true {
        let previous = match store.app_tracking_policy() {
            Ok(previous) => previous,
            // Explicit native reapproval creates local tracking authority. A
            // deferred legacy policy grants neither roots nor an inherited
            // provider, and must not force credential import for local indexing.
            Err(error) if quicksave_state::is_legacy_credential_deferred(&error) => None,
            Err(error) => return Err(error),
        };
        if let Some(expected) = input.get("_priorPolicy") {
            ensure!(
                expected == previous.as_ref().unwrap_or(&Value::Null),
                "The approved tracking policy changed; obtain new native approval"
            );
        }
        let provider = resolve_policy_provider(input, previous.as_ref());
        let native = input
            .get("nativeScope")
            .context("The native tracking scope is missing")?;
        let paths = native["baseDirectories"]
            .as_array()
            .context("Native tracking bases are missing")?;
        ensure!(
            !paths.is_empty() && paths.len() <= 32,
            "Native tracking base count is invalid"
        );
        let mut roles = requested_tracking_roles(input)?;
        // Exact app-owned container/data mappings belong to save/config coverage,
        // not arbitrary permission to read all of AppData/Application Support.
        if roles.contains("save") || roles.contains("config") {
            roles.extend(
                ["container", "group_container", "data"]
                    .into_iter()
                    .map(str::to_owned),
            );
        }
        let mut bases = Vec::new();
        let mut seen = BTreeSet::new();
        for path in paths {
            let path = Path::new(path.as_str().context("Invalid native base path")?);
            ensure!(path.is_absolute(), "Native tracking base must be absolute");
            let base_roles = roles_for_base(native, path, &roles)?;
            if base_roles.is_empty() {
                continue;
            }
            let pinned = match SafeRoot::open(path) {
                Ok(pinned) => pinned,
                Err(_) => continue, // Absent/denied bases create no authority.
            };
            let identity = pinned.identity()?;
            if input["replacePolicy"] == true {
                let proofs = input["_approvedPaths"]
                    .as_array()
                    .context("Native enrollment base proofs are missing")?;
                let proof = proofs
                    .iter()
                    .find(|proof| proof["path"].as_str() == path.to_str())
                    .context("A native enrollment base was not approved")?;
                ensure!(
                    proof["kind"] == "directory"
                        && proof["identity"] == serde_json::to_value(&identity)?,
                    "Native-approved enrollment base identity changed"
                );
            }
            if !seen.insert((identity.device, identity.file_id)) {
                continue;
            }
            let id = format!(
                "base-{}",
                blake3::hash(
                    path.as_os_str()
                        .to_str()
                        .context("Non-UTF8 native base")?
                        .as_bytes()
                )
                .to_hex()
            );
            let ownership = if reviewed_link_base(path) {
                &[quicksave_integrations::bundles::LINUX_REVIEWED_LINK_EVIDENCE][..]
            } else if reviewed_resource_base(path) || reviewed_snap_runtime_base(path) {
                &["reviewed_exact_product_mapping"][..]
            } else {
                OWNERSHIP
            };
            bases.push(json!({"id":id,"path":path,"identity":identity,
                "allowedRoles":base_roles,"ownershipRules":ownership}));
        }
        ensure!(
            !bases.is_empty(),
            "No eligible native installation/data bases are available for tracking"
        );
        let scope = json!({
            "version":1,"policyId":uuid::Uuid::new_v4().to_string(),"rolePolicyVersion":1,
            "source":"verified_native_discovery","enabled":true,"baseDirectories":bases,
            "appIdentityPolicy":{"allowedAppIds":[],"allowNewVerifiedApps":true,
                "allowedEvidenceKinds":OWNERSHIP,"allowNativeInstallationOnly":true},
            "excludedPaths":native["excludedPaths"],
            "providerId":provider,
        });
        let grant = store.issue_grant("app_tracking_policy", &scope)?;
        let policy = json!({"policyScope":scope,"policyGrant":grant});
        store.set_app_tracking_policy(&policy)?;
        policy
    } else {
        store
            .app_tracking_policy()?
            .context("Automatic app tracking is disabled or its native policy was revoked")?
    };
    Ok(policy)
}

pub(super) fn discovery_authority(store: &WorkspaceStore, input: &Value) -> Result<Value> {
    let policy = enrollment_policy(store, input)?;
    let bases = policy["policyScope"]["baseDirectories"]
        .as_array()
        .context("Native enrollment policy has no approved bases")?;
    let mut proofs = Vec::new();
    for base in bases {
        let path = Path::new(
            base["path"]
                .as_str()
                .context("Native policy base path is missing")?,
        );
        let root = SafeRoot::open(path)?;
        ensure!(
            serde_json::to_value(root.identity()?)? == base["identity"],
            "The approved discovery base identity changed"
        );
        proofs.push(json!({"path":path,"kind":"directory","identity":base["identity"]}));
    }
    Ok(
        json!({"baseDirectories":proofs,"excludedPaths":policy["policyScope"]["excludedPaths"],
        "policyId":policy["policyScope"]["policyId"]}),
    )
}

#[derive(Clone, Copy)]
enum ScanStage {
    Policy,
    Inventory,
    Report,
    Index,
}

fn scan_failure(stage: ScanStage, enabled: bool) -> Value {
    let (phase, code, message) = match stage {
        ScanStage::Policy => ("authorizing_policy", "native_tracking_policy_failed",
            "The native tracking policy could not be verified or persisted. Review approval and pinned base identities."),
        ScanStage::Inventory => ("discovering_verified_roots", "native_inventory_failed",
            "Native application inventory failed. Review Windows registry availability, native folder access, and approved installation bases."),
        ScanStage::Report => ("validating_inventory", "native_inventory_report_invalid",
            "Native inventory exceeded the bounded report contract. No unvalidated report was indexed."),
        ScanStage::Index => ("materializing_real_file_indices", "native_index_materialization_failed",
            "Native indexing or persistence failed. Existing revisions are retained; review approved roots and filesystem permissions."),
    };
    json!({"enabled":enabled,"state":"error","scanning":false,"canRefresh":enabled,
        "phase":phase,"error":message,"diagnostics":[{"code":code,"message":message}]})
}

#[cfg(any(debug_assertions, test))]
fn scan_log_stage(stage: Option<&str>) -> &'static str {
    match stage {
        Some("enumerate_metadata") => "enumerate_metadata",
        Some("metadata") => "metadata",
        Some("approve_directory_identity") => "approve_directory_identity",
        Some("inspect_policy_overlap") => "inspect_policy_overlap",
        Some("prepare_native_root") => "prepare_native_root",
        Some("index_complete_root") => "index_complete_root",
        Some("pin_approved_root") => "pin_approved_root",
        Some("pin_root") => "pin_root",
        Some("validate_root_declaration") => "validate_root_declaration",
        Some("approve_file_parent") => "approve_file_parent",
        Some("pin_file_parent") => "pin_file_parent",
        Some("observe_candidate_file_metadata") => "observe_candidate_file_metadata",
        Some("verify_candidate_file_metadata") => "verify_candidate_file_metadata",
        Some("normalize_approved_roots") => "normalize_approved_roots",
        Some("audit_normalized_root_aliases") => "audit_normalized_root_aliases",
        Some("open_payload") => "open_payload",
        Some("read_payload") => "read_payload",
        Some("observe_file_metadata") => "observe_file_metadata",
        Some("read_root_metadata") => "read_root_metadata",
        Some("read_root_stamp") => "read_root_stamp",
        Some("read_required_metadata") => "read_required_metadata",
        Some("verify_link_metadata") => "verify_link_metadata",
        Some("verify_namespace") => "verify_namespace",
        Some("verify_root_metadata") => "verify_root_metadata",
        Some("verify_root_stamp") => "verify_root_stamp",
        Some("verify_absent_manual_metadata") => "verify_absent_manual_metadata",
        Some("verify_required_metadata") => "verify_required_metadata",
        Some("verify_root_identity") => "verify_root_identity",
        Some("verify_payload_stamp") => "verify_payload_stamp",
        Some("verify_file_metadata") => "verify_file_metadata",
        Some("audit_normalized_root_policy") => "audit_normalized_root_policy",
        Some("verify_materialized_root_identity") => "verify_materialized_root_identity",
        Some("verify_persisted_root_identity") => "verify_persisted_root_identity",
        _ => "native_inspection",
    }
}

#[cfg(any(debug_assertions, test))]
fn scan_log_reason(root: &Value) -> &'static str {
    // These codes originate in typed tracker errors; do not infer authority from
    // Display strings. The exact-text fallback only selects static log wording.
    match root["code"].as_str() {
        Some("native_root_link_layout_unsupported") => {
            return "Symlink target escapes logical root."
        }
        Some("native_scope_grant_violation") => return "Native scope grant violation.",
        _ => {}
    }
    #[cfg(windows)]
    match root["osError"].as_i64() {
        Some(5) => return "Permission denied (Windows error 5).",
        Some(2 | 3) => return "Native path not found (Windows error 2 or 3).",
        Some(32) => return "Native sharing violation (Windows error 32).",
        Some(1314) => return "Required native privilege unavailable (Windows error 1314).",
        _ => {}
    }
    #[cfg(unix)]
    match root["osError"].as_i64() {
        Some(1) => return "Operation not permitted (OS error 1).",
        Some(2) => return "Native path not found (OS error 2).",
        Some(5) => return "Native input-output failure (OS error 5).",
        Some(13) => return "Permission denied (OS error 13).",
        Some(24) => return "Native open-file limit reached (OS error 24).",
        _ => {}
    }
    match root["reason"].as_str() {
        Some("directory-identity census exceeds bounded entry/name work limit") => {
            "Directory identity inspection exceeded its entry or name work limit."
        }
        Some("directory-identity census exceeds bounded directory inventory limit") => {
            "Directory identity inspection exceeded its directory inventory limit."
        }
        Some("Permission denied") => "Permission denied",
        Some("only native relative symbolic-link reparse data is supported") => {
            "Only native relative symbolic-link reparse data is supported."
        }
        Some("tree contains an unsupported reparse point or device") => {
            "Tree contains an unsupported reparse point or device."
        }
        Some("symlink target escapes logical root") => "Symlink target escapes logical root.",
        Some("native file metadata or identity changed during inspection") => {
            "Native file metadata or identity changed during inspection."
        }
        _ => "Native inspection failed; unclassified reason withheld.",
    }
}

// Keep the projection testable in release tests without enabling release logging.
#[cfg(any(debug_assertions, test))]
fn scan_diagnostics_json(status: &Value) -> String {
    const MAX_BYTES: usize = 256 * 1024;
    const MAX_DIAGNOSTICS: usize = 256;

    fn text(value: &Value, limit: usize, item: &Value, truncated: &mut bool) -> Option<String> {
        let original = value.as_str()?;
        // The UI projection appends a relative entry name; logs must not carry it.
        let source = original.split(" Entry: ").next().unwrap_or("");
        if source.len() != original.len() {
            *truncated = true;
        }
        // Fail closed for path-shaped text and explicit identities in projected fields.
        if source.contains(['/', '\\'])
            || ["appId", "path", "relativePath"].iter().any(|field| {
                item[*field]
                    .as_str()
                    .is_some_and(|private| !private.is_empty() && source.contains(private))
            })
        {
            *truncated = true;
            return Some("[redacted]".to_owned());
        }
        let mut output = String::new();
        for character in source.chars() {
            if character.is_control()
                || matches!(character, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                *truncated = true;
                continue;
            }
            if output.len() + character.len_utf8() > limit {
                *truncated = true;
                break;
            }
            output.push(character);
        }
        Some(output)
    }

    // Native error Display text can contain paths, credentials, or mutable state.
    // Classify structured diagnostics before the UI joins that text into messages.
    let safe_diagnostics: Vec<Value> = status["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_DIAGNOSTICS)
        .map(|diagnostic| {
            let mut safe = super::boundary::copy_fields(
                diagnostic,
                &["appId", "displayName", "name", "code", "message"],
            );
            if diagnostic["code"] == "bundle_materialization_rejected" {
                safe["message"] = json!("Native application index rejected; see root diagnostics.");
            }
            let roots: Vec<Value> = diagnostic["rootDiagnostics"]
                .as_array()
                .into_iter()
                .flatten()
                .take(48)
                .map(|root| {
                    let mut safe = super::boundary::copy_fields(
                        root,
                        &[
                            "code",
                            "inspectionSide",
                            "path",
                            "protectedRootPath",
                            "relativePath",
                        ],
                    );
                    safe["stage"] = json!(scan_log_stage(root["stage"].as_str()));
                    safe["role"] = json!(match root["role"].as_str() {
                        Some("installation") => "installation",
                        Some("runtime") => "runtime",
                        Some("save") => "save",
                        Some("config") => "config",
                        _ => "application",
                    });
                    let native_stage = match root["nativeInspectionStage"].as_str() {
                        Some("validate_pinned_root") => Some("validate_pinned_root"),
                        Some("record_directories") => Some("record_directories"),
                        Some("verify_directories") => Some("verify_directories"),
                        Some("revalidate_root_identity") => Some("revalidate_root_identity"),
                        Some("revalidate_pinned_root") => Some("revalidate_pinned_root"),
                        Some("unsupported_platform") => Some("unsupported_platform"),
                        Some("native_namespace_proof") => Some("native_namespace_proof"),
                        _ => None,
                    };
                    safe["reason"] = json!(match native_stage {
                        Some(stage) => format!("{} Native phase: {stage}.", scan_log_reason(root)),
                        None => scan_log_reason(root).to_owned(),
                    });
                    safe
                })
                .collect();
            safe["rootDiagnostics"] = json!(roots);
            safe
        })
        .collect();
    let projected = project_diagnostics(&json!(safe_diagnostics));
    // At the upstream projection cap we cannot prove that every diagnostic survived.
    let mut truncated = projected.len() >= MAX_DIAGNOSTICS
        || status["diagnostics"].as_array().is_some_and(|items| {
            items.len() > MAX_DIAGNOSTICS
                || items.iter().take(MAX_DIAGNOSTICS).any(|item| {
                    item["rootDiagnostics"]
                        .as_array()
                        .is_some_and(|roots| roots.len() >= 48)
                })
        });
    let mut output = json!({"diagnostics":[], "truncated":false});
    for field in [
        "completedApplications",
        "totalApplications",
        "indexedApplications",
    ] {
        if let Some(count) = status[field].as_u64() {
            output[field] = json!(count);
        }
    }
    for field in ["state", "phase"] {
        if let Some(value) = text(&status[field], 128, &Value::Null, &mut truncated) {
            output[field] = json!(value);
        }
    }
    if let Some(incomplete) = status["incomplete"].as_bool() {
        output["incomplete"] = json!(incomplete);
    }
    // Reserve envelope space; account for JSON escaping, not just source string bytes.
    let mut bytes = serde_json::to_vec(&output)
        .expect("JSON value serialization")
        .len();
    for diagnostic in projected.iter().take(MAX_DIAGNOSTICS) {
        let mut item = json!({});
        for (field, limit) in [
            ("name", 512),
            ("code", 128),
            ("message", 4096),
            ("stage", 128),
        ] {
            if let Some(value) = text(&diagnostic[field], limit, diagnostic, &mut truncated) {
                item[field] = json!(value);
            }
        }
        let size = serde_json::to_vec(&item)
            .expect("JSON value serialization")
            .len()
            + 1;
        if bytes + size > MAX_BYTES - 64 {
            truncated = true;
            break;
        }
        bytes += size;
        output["diagnostics"].as_array_mut().unwrap().push(item);
    }
    output["truncated"] = json!(truncated);
    serde_json::to_string(&output).expect("JSON value serialization")
}

#[cfg(debug_assertions)]
fn log_scan_diagnostics(status: &Value) {
    if std::env::var_os("QUICKSAVE_DEV_SCAN_DIAGNOSTICS").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    // Logging must never turn a completed scan into a failure (e.g. closed stderr).
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr().lock(),
        "[QuickSave scan diagnostics] {}",
        scan_diagnostics_json(status)
    );
}

fn apply_scan_progress(
    status: &mut Value,
    progress: quicksave_tracking::BundleMaterializationProgress,
) {
    status["completedApplications"] = json!(progress.completed_applications);
    status["indexedApplications"] = json!(progress.indexed_applications);
    status["totalApplications"] = json!(progress.total_applications);
    status["currentApp"] = json!(progress.current_app);
    status["phase"] = json!(progress.phase);
}

const MAX_DETECTED_APP_ROWS: usize = 256;

fn detection_id(app: &Value) -> Option<String> {
    // Native inventory IDs may contain filesystem or registry paths. Both
    // phases hash the private key rather than interpreting it as an action ID.
    let app_id = super::boundary::text(app, "appId", 32_768).ok()?;
    Some(format!(
        "detected-{}",
        blake3::hash(app_id.as_bytes()).to_hex()
    ))
}

fn project_detected_apps(status: &mut Value, report: &Value) {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for (field, checked) in [("bundlePlans", true), ("unresolvedApplications", false)] {
        for app in report[field].as_array().into_iter().flatten().take(4096) {
            let (Some(id), Ok(name)) = (
                detection_id(app),
                super::boundary::text(app, "displayName", 512),
            ) else {
                continue;
            };
            if !seen.insert(id.clone()) || rows.len() == MAX_DETECTED_APP_ROWS {
                continue;
            }
            let mut row = json!({"id":id,"name":name,"status":if checked { "checking" } else { "unavailable" }});
            if !checked {
                row["reason"] = json!(if app["source"] == "xdg_steam_game_shortcut" {
                    "Steam shortcut detected, but no matching game installation was verified in the approved Steam libraries."
                } else {
                    "Detected by native inventory, but no app-owned root was verified. Review discovery diagnostics or track approved files separately."
                });
            }
            rows.push(row);
        }
    }
    let count = report["discoveredApplications"]
        .as_u64()
        .unwrap_or(seen.len() as u64)
        .min(4096);
    status["omittedDetectedApps"] = json!(count.saturating_sub(rows.len() as u64));
    status["detectedApps"] = json!(rows);
}

fn finish_detected_apps(status: &mut Value, result: Option<&Value>) {
    let indexed: BTreeSet<_> = result
        .into_iter()
        .filter_map(|result| result["bundles"].as_array())
        .flatten()
        .filter_map(detection_id)
        .collect();
    if let Some(rows) = status["detectedApps"].as_array_mut() {
        for row in rows {
            if row["status"] != "checking" {
                continue;
            }
            if row["id"].as_str().is_some_and(|id| indexed.contains(id)) {
                row["status"] = json!("indexed");
            } else {
                row["status"] = json!("unavailable");
                row["reason"] = json!("No file index was verified for this app in this scan. Existing approvals and backups are retained.");
            }
        }
    }
}

fn finish_scan(mut status: Value, result: Result<Value>, stage: ScanStage, enabled: bool) -> Value {
    match result {
        Ok(result) => {
            finish_detected_apps(&mut status, Some(&result));
            // Legacy injected trackers have no callbacks; success still means all
            // candidates were checked, not that every candidate produced an index.
            status["completedApplications"] = status["totalApplications"].clone();
            let indexed = result["bundles"].as_array().map_or(0, Vec::len);
            status["indexedApplications"] = json!(indexed);
            let all_rejected = indexed == 0
                && result["diagnostics"].as_array().is_some_and(|items| {
                    items.iter().any(|item| {
                        matches!(
                            item["code"].as_str(),
                            Some(
                                "bundle_materialization_rejected"
                                    | "saved_enrollment_reapproval_required"
                            )
                        )
                    })
                });
            let failed = all_rejected || !enabled;
            status["state"] = json!(if failed { "error" } else { "ready" });
            status["phase"] = json!(if failed {
                "reconciliation_required"
            } else {
                "indexed"
            });
            if all_rejected {
                status["error"] = json!("No application indexes could be verified. Review the discovery diagnostics before refreshing.");
            } else if !enabled {
                status["error"] = json!(
                    "The app tracking policy could not be verified at the end of the refresh."
                );
            }
            status["currentApp"] = Value::Null;
            for field in ["incomplete", "diagnostics", "observation"] {
                status[field] = result[field].clone();
            }
            status["refreshRecommended"] = json!(!failed && result["incomplete"] == true);
        }
        Err(_) => {
            finish_detected_apps(&mut status, None);
            for (key, value) in scan_failure(stage, enabled).as_object().unwrap() {
                status[key] = value.clone();
            }
        }
    }
    status["enabled"] = json!(enabled);
    status["scanning"] = json!(false);
    status["canRefresh"] = json!(enabled);
    status
}

impl super::WorkspaceService {
    pub(super) fn app_tracking_status(&self) -> Result<Value> {
        let mut status = self
            .app_tracking
            .lock()
            .map_err(|_| anyhow::anyhow!("Native tracking status lock failed"))?
            .clone();
        let completed = status["completedApplications"].as_u64().unwrap_or(0);
        let total = status["totalApplications"]
            .as_u64()
            .unwrap_or(completed)
            .max(completed);
        status["completedApps"] = json!(completed);
        status["totalApps"] = json!(total);
        status["platform"] = json!(std::env::consts::OS);
        status["refreshRecommended"] = json!(
            status["state"] == "ready"
                && status["scanning"] == false
                && status["canRefresh"] == true
                && status["refreshRecommended"] == true
        );
        if let Some(revision) = self.tracking.manual_upload_progress() {
            status["manualUploadRevision"] = json!(revision);
        }
        let mut diagnostics = project_diagnostics(&status["diagnostics"]);

        let pending = self
            .tracking_authorization_issues
            .lock()
            .map_err(|_| anyhow::anyhow!("Tracking diagnostic lock failed"))?;
        for diagnostic in pending
            .iter()
            .take(256usize.saturating_sub(diagnostics.len()))
        {
            diagnostics.push(diagnostic.clone());
        }
        status["diagnostics"] = json!(diagnostics);
        Ok(status)
    }

    pub(super) fn start_app_tracking(
        &self,
        params: Value,
        replace_policy: bool,
        explicit_recheck: bool,
    ) -> Result<Value> {
        let current = self.app_tracking_status()?;
        ensure!(
            current["phase"] != "provider_diagnostics_only",
            "Local index verification is paused for this provider diagnostics launch"
        );
        if !replace_policy && current["scanning"] == true {
            return Ok(json!({"appTracking":current}));
        }
        let native_scope = self.discovery.tracking_scope()?;
        let persisted_enabled =
            self.store.snapshot()?["settings"]["appTracking"]["enabled"] == true;
        let prior_policy = params.get("_priorPolicy").cloned().unwrap_or(Value::Null);

        let service = self.strong()?;
        let active = super::Active::acquire(&self.lifetime, false)?;
        {
            let mut status = self
                .app_tracking
                .lock()
                .map_err(|_| anyhow::anyhow!("Native tracking status lock failed"))?;
            ensure!(
                status["scanning"] != true,
                "Application indexing is already active"
            );
            *status = json!({"enabled":persisted_enabled,"state":"scanning","scanning":true,"canRefresh":false,
                "phase":"authorizing_policy","completedApplications":0,"indexedApplications":0,"totalApplications":0,"currentApp":null,"diagnostics":[]});
        }
        let task = tokio::spawn(async move {
            let _active = active;
            let mut stage = ScanStage::Policy;
            let result = async {
                let mut policy = json!({"nativeScope":native_scope,"replacePolicy":replace_policy});
                if replace_policy {
                    policy["_priorPolicy"] = prior_policy;
                }
                for field in ["roles", "defaultProviderId", "_approvedPaths"] {
                    if let Some(value) = params.get(field) {
                        policy[field] = value.clone();
                    }
                }
                let authority = service
                    .tracking_call("app_discovery_authority", policy)
                    .await?;
                if let Ok(mut status) = service.app_tracking.lock() {
                    status["enabled"] = json!(true);
                    status["phase"] = json!("discovering_verified_roots");
                }
                stage = ScanStage::Inventory;
                let discovery = service.discovery.clone();
                let report = tokio::task::spawn_blocking(move || {
                    discovery.software_bundles_approved(&authority)
                })
                .await
                .context("Native inventory worker failed")??;
                stage = ScanStage::Report;
                super::boundary::bounded(&report, 64 * 1024 * 1024)?;
                if let Ok(mut status) = service.app_tracking.lock() {
                    project_detected_apps(&mut status, &report);
                    let candidates = report["bundlePlans"].as_array().map_or(0, Vec::len);
                    status["phase"] = json!("materializing_real_file_indices");
                    status["totalApplications"] = json!(candidates);
                    if let Some(detected) = report["discoveredApplications"]
                        .as_u64()
                        .filter(|total| (candidates as u64..=4096).contains(total))
                    {
                        status["discoveredApplications"] = json!(detected);
                    }
                }

                stage = ScanStage::Index;
                // Startup may use a saved policy, but only a native user
                // action can clear paused authority and replace a stale index.
                let input = json!({"report":report,"replacePolicy":false,
                    "explicitAuthorizationRecheck":explicit_recheck});
                let worker = service.clone();
                tokio::task::spawn_blocking(move || {
                    worker
                        .tracking
                        .materialize_with_progress(&input, &|progress| {
                            if let Ok(mut status) = worker.app_tracking.lock() {
                                apply_scan_progress(&mut status, progress);
                            }
                        })
                })
                .await
                .context("Native indexing worker failed")?
            }
            .await;
            let enabled = service
                .tracking_call("verify_app_tracking_policy", json!({}))
                .await
                .is_ok();
            let previous = service
                .app_tracking
                .lock()
                .map(|status| status.clone())
                .unwrap_or_default();
            let status = finish_scan(previous, result, stage, enabled);
            #[cfg(debug_assertions)]
            log_scan_diagnostics(&status);
            if let Ok(mut stored) = service.app_tracking.lock() {
                *stored = status;
            }
        });
        self.remember_task(task)?;
        Ok(json!({"appTracking":self.app_tracking_status()?}))
    }
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    #[test]
    fn omitted_provider_inherits_only_the_verified_policy_binding() {
        let prior = json!({"policyScope":{"providerId":"provider-original"}});
        let roles = json!({"roles":["installation","save","config","runtime"]});
        assert_eq!(
            resolve_policy_provider(&roles, Some(&prior)),
            "provider-original"
        );
        assert_eq!(resolve_policy_provider(&roles, None), Value::Null);
        assert_eq!(
            resolve_policy_provider(&roles, Some(&json!({"policyScope":{}}))),
            Value::Null
        );
        assert_eq!(
            resolve_policy_provider(&roles, Some(&json!({"policyScope":{"providerId":null}}))),
            Value::Null
        );
    }

    #[test]
    fn explicit_provider_is_exact_and_never_inherits() {
        let prior = json!({"policyScope":{"providerId":"provider-original"}});
        for provider in [json!("provider-replacement"), Value::Null] {
            let input = json!({"defaultProviderId":provider});
            assert_eq!(resolve_policy_provider(&input, Some(&prior)), provider);
            assert_eq!(resolve_policy_provider(&input, None), provider);
        }
        // The public boundary still rejects explicit null; resolution must not
        // reinterpret a present value as an omitted field.
        assert!(crate::boundary::validate_action(
            "enable_app_tracking",
            &json!({
                "enabled":true,"defaultProviderId":null
            })
        )
        .is_err());
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn new_snap_bases_only_grant_reviewed_runtime_roles() -> Result<()> {
        let all = requested_tracking_roles(&json!({}))?;
        let data_only = requested_tracking_roles(&json!({"roles":["save","config"]}))?;
        for base in quicksave_integrations::bundles::LINUX_REVIEWED_SNAP_RUNTIME_BASES {
            let path = Path::new(base);
            assert_eq!(
                roles_for_base(&json!({}), path, &all)?,
                BTreeSet::from(["runtime".to_owned()])
            );
            assert!(roles_for_base(&json!({}), path, &data_only)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn detected_app_projection_is_independent_of_verified_file_indices() {
        let report = json!({"bundlePlans":[
            {"appId":"fixture:a","displayName":"Candidate A","sourceRoots":[{"path":"/private-path"}]},
            {"appId":"fixture:b","displayName":"Candidate B"},
        ],"unresolvedApplications":[{"appId":"unresolved:/private-path","displayName":"Detected without a root"}],
        "discoveredApplications":3});
        let mut status = json!({"totalApplications":2});
        project_detected_apps(&mut status, &report);
        assert_eq!(status["detectedApps"][0]["status"], "checking");
        assert_eq!(status["detectedApps"][2]["status"], "unavailable");
        assert!(!status.to_string().contains("/private-path"));
        let completed = finish_scan(
            status,
            Ok(json!({"bundles":[{"appId":"fixture:b"}],"diagnostics":[]})),
            ScanStage::Index,
            true,
        );
        assert_eq!(completed["detectedApps"][0]["status"], "unavailable");
        assert_eq!(completed["detectedApps"][1]["status"], "indexed");
        assert_eq!(completed["indexedApplications"], 1);
        assert_eq!(completed["refreshRecommended"], false);
    }

    #[test]
    fn incomplete_refresh_recommends_followup_only_if_policy_is_still_valid() {
        let result = json!({"bundles":[{"appId":"fixture:a"}],"incomplete":true});
        let partial = finish_scan(json!({}), Ok(result.clone()), ScanStage::Index, true);
        assert_eq!(partial["state"], "ready");
        assert_eq!(partial["refreshRecommended"], true);
        let revoked = finish_scan(json!({}), Ok(result), ScanStage::Index, false);
        assert_eq!(revoked["state"], "error");
        assert_eq!(revoked["refreshRecommended"], false);
    }

    #[test]
    fn detected_registry_launcher_is_indexed_without_exposing_its_registry_id() {
        let app_id = r"windows-registry:HKEY_CURRENT_USER:software\microsoft\windows\currentversion\uninstall\fixture";
        let report = json!({"bundlePlans":[{"appId":app_id,"displayName":"Registry fixture"}]});
        let mut status = json!({"totalApplications":1});
        project_detected_apps(&mut status, &report);
        let display_id = status["detectedApps"][0]["id"].clone();
        assert_eq!(status["detectedApps"][0]["status"], "checking");
        finish_detected_apps(&mut status, Some(&json!({"bundles":[{"appId":app_id}]})));
        assert_eq!(status["detectedApps"][0]["id"], display_id);
        assert_eq!(status["detectedApps"][0]["status"], "indexed");
        assert!(!status.to_string().contains("HKEY_CURRENT_USER"));
    }

    #[test]
    fn scan_progress_counts_rejects_separately_and_retains_terminal_total() {
        let mut status = json!({"scanning":true,"discoveredApplications":101});
        apply_scan_progress(
            &mut status,
            quicksave_tracking::BundleMaterializationProgress {
                completed_applications: 5,
                indexed_applications: 3,
                total_applications: 78,
                current_app: Some("Synthetic app".into()),
                phase: "materializing_real_file_indices",
            },
        );
        assert_eq!(status["completedApplications"], 5);
        assert_eq!(status["indexedApplications"], 3);
        assert_eq!(status["currentApp"], "Synthetic app");
        let failed = finish_scan(
            status.clone(),
            Err(anyhow::anyhow!("synthetic failure")),
            ScanStage::Index,
            true,
        );
        for field in [
            "completedApplications",
            "indexedApplications",
            "totalApplications",
            "discoveredApplications",
            "currentApp",
        ] {
            assert_eq!(failed[field], status[field]);
        }
        assert_eq!(failed["state"], "error");
        assert_eq!(failed["scanning"], false);
        let finished = finish_scan(
            status,
            Ok(json!({"bundles":[{}, {}, {}], "diagnostics":[]})),
            ScanStage::Index,
            true,
        );
        assert_eq!(finished["completedApplications"], 78);
        assert_eq!(finished["totalApplications"], 78);
        assert_eq!(finished["discoveredApplications"], 101);
        assert_eq!(finished["indexedApplications"], 3);
        assert_eq!(finished["currentApp"], Value::Null);
    }

    #[test]
    fn scan_progress_status_is_readable_while_synthetic_worker_is_blocked() {
        use std::sync::{mpsc, Arc, Mutex};
        let status = Arc::new(Mutex::new(json!({"scanning":true})));
        let worker_status = status.clone();
        let (sent, received) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let progress =
                |progress| apply_scan_progress(&mut worker_status.lock().unwrap(), progress);
            progress(quicksave_tracking::BundleMaterializationProgress {
                completed_applications: 4,
                indexed_applications: 3,
                total_applications: 78,
                current_app: Some("Synthetic next app".into()),
                phase: "materializing_real_file_indices",
            });
            sent.send(()).unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
        received
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let snapshot = status
            .try_lock()
            .expect("status must not wait for indexing")
            .clone();
        assert_eq!(snapshot["completedApplications"], 4);
        assert_eq!(snapshot["indexedApplications"], 3);
        release.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn scan_log_projects_only_approved_fields() {
        let status = json!({
            "state":"ready", "phase":"indexed", "incomplete":true,
            "completedApplications":2, "indexedApplications":2,
            "grants":{"secret":"grant-secret"}, "provider":"provider-secret",
            "observation":{"raw":"raw-state"},
            "diagnostics":[{"appId":"private-app-id", "displayName":"Synthetic",
                "code":"partial", "message":"Independent-root coverage is partial.",
                "rootDiagnostics":[{"stage":"metadata", "role":"save",
                    "reason":"Permission denied", "path":"/private/root",
                    "relativePath":"private-entry", "grant":"grant-secret"}]}]
        });
        let encoded = scan_diagnostics_json(&status);
        let output: Value = serde_json::from_str(&encoded).unwrap();
        for key in output.as_object().unwrap().keys() {
            assert!([
                "state",
                "phase",
                "incomplete",
                "completedApplications",
                "indexedApplications",
                "totalApplications",
                "diagnostics",
                "truncated"
            ]
            .contains(&key.as_str()));
        }
        for item in output["diagnostics"].as_array().unwrap() {
            assert!(item
                .as_object()
                .unwrap()
                .keys()
                .all(|key| ["name", "code", "message", "stage"].contains(&key.as_str())));
        }
        for private in [
            "private-app-id",
            "/private/root",
            "private-entry",
            "grant-secret",
            "provider-secret",
            "raw-state",
        ] {
            assert!(!encoded.contains(private));
        }
        assert!(encoded.contains("Permission denied"));
        assert_eq!(output["incomplete"], true);
        assert_eq!(output["truncated"], true);
        let failure: Value = serde_json::from_str(&scan_diagnostics_json(&scan_failure(
            ScanStage::Inventory,
            true,
        )))
        .unwrap();
        assert_eq!(failure["diagnostics"][0]["code"], "native_inventory_failed");
        assert_eq!(failure["truncated"], false);
    }

    #[test]
    fn scan_log_native_failures_keep_static_reason_and_stage_not_private_text() {
        for path in [
            r"C:\Users\Synthetic User\secret.json",
            r"\\server\share\private",
            r"\\?\C:\private\state.json",
            "relative-private.txt",
        ] {
            for (code, reason, expected) in [
                (
                    "native_root_link_layout_unsupported",
                    format!("escape at {path}; token=secret-value"),
                    "Symlink target escapes logical root.",
                ),
                (
                    "native_root_index_unavailable",
                    "only native relative symbolic-link reparse data is supported".into(),
                    "Only native relative symbolic-link reparse data is supported.",
                ),
                (
                    "native_root_index_unavailable",
                    format!("unknown at {path}; password=secret-value"),
                    "Native inspection failed; unclassified reason withheld.",
                ),
            ] {
                let status = json!({"diagnostics":[{"displayName":"Synthetic",
                    "code":"bundle_materialization_rejected", "message":format!("raw {path} secret-value"),
                    "rootDiagnostics":[{"code":code,"role":"installation","stage":"enumerate_metadata",
                        "path":path,"relativePath":"private-entry","reason":reason}]}]});
                let encoded = scan_diagnostics_json(&status);
                let output: Value = serde_json::from_str(&encoded).unwrap();
                assert_eq!(
                    output["diagnostics"][1]["message"],
                    format!("installation root, enumerate_metadata: {expected}")
                );
                for secret in [path, "secret-value", "private-entry", "password=", "token="] {
                    assert!(!encoded.contains(secret), "private diagnostic text escaped");
                }
            }
        }
        assert_eq!(scan_log_stage(Some("secret-stage")), "native_inspection");
        #[cfg(windows)]
        assert_eq!(
            scan_log_reason(&json!({"osError":5,"reason":"private credentials"})),
            "Permission denied (Windows error 5)."
        );
    }

    #[test]
    fn scan_log_bounds_serialized_bytes_and_sanitizes_controls() {
        let status = json!({"state":"ready", "phase":"indexed", "diagnostics":vec![
            json!({"displayName":"Synthetic", "code":"bad\n\r\t\u{001b}\u{202e}code",
                "message":"\"".repeat(4096)}); 300]});
        let encoded = scan_diagnostics_json(&status);
        assert!(encoded.len() <= 256 * 1024);
        assert!(!encoded.chars().any(char::is_control));
        let output: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(output["truncated"], true);
        let diagnostics = output["diagnostics"].as_array().unwrap();
        assert!(!diagnostics.is_empty());
        assert!(diagnostics.len() < 256);
        assert_eq!(diagnostics[0]["code"], "badcode");
        let oversized = json!({"diagnostics":[{"code":"é".repeat(10000),
            "message":"Denied at C:\\private\\file"}]});
        let output: Value = serde_json::from_str(&scan_diagnostics_json(&oversized)).unwrap();
        assert_eq!(
            output["diagnostics"][0]["code"].as_str().unwrap().len(),
            128
        );
        assert_eq!(output["diagnostics"][0]["message"], "[redacted]");
        assert_eq!(output["truncated"], true);
    }

    #[test]
    fn installation_roles_do_not_leak_through_broader_data_bases() {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("LocalData");
        let programs = local.join("Programs");
        let native = json!({"installationDirectories":[programs]});
        let all = ["installation", "runtime", "save", "config"]
            .map(str::to_owned)
            .into_iter()
            .collect();
        assert_eq!(roles_for_base(&native, &programs, &all).unwrap(), all);
        assert_eq!(
            roles_for_base(&native, &local, &all).unwrap(),
            BTreeSet::from(["save".into(), "config".into()])
        );
        let installation_only = BTreeSet::from(["installation".into(), "runtime".into()]);
        assert!(roles_for_base(&native, &local, &installation_only)
            .unwrap()
            .is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reviewed_resource_bases_require_installation_role() {
        let native = json!({});
        let save_config = BTreeSet::from(["save".into(), "config".into(), "data".into()]);
        let mut all = save_config.clone();
        all.extend(["runtime".into(), "installation".into()]);
        for base in quicksave_integrations::bundles::LINUX_REVIEWED_RESOURCE_BASES {
            assert!(roles_for_base(&native, Path::new(base), &save_config)
                .unwrap()
                .is_empty());
            assert_eq!(
                roles_for_base(&native, Path::new(base), &all).unwrap(),
                BTreeSet::from(["installation".into()])
            );
        }
    }

    #[test]
    fn rejecting_every_candidate_is_terminal_not_indexed() {
        let diagnostics =
            json!([{"code":"saved_enrollment_reapproval_required","name":"Synthetic"}]);
        let status = finish_scan(
            json!({"totalApplications":1,"scanning":true}),
            Ok(json!({"bundles":[],"incomplete":true,"diagnostics":diagnostics})),
            ScanStage::Index,
            true,
        );
        assert_eq!(status["phase"], "reconciliation_required");
        assert_eq!(status["state"], "error");
        assert_eq!(status["scanning"], false);
        assert_eq!(status["indexedApplications"], 0);
        assert_eq!(status["diagnostics"], diagnostics);
    }

    #[test]
    fn scan_failures_are_static_bounded_and_preserve_stage_and_policy_state() {
        let mut codes = BTreeSet::new();
        for stage in [
            ScanStage::Policy,
            ScanStage::Inventory,
            ScanStage::Report,
            ScanStage::Index,
        ] {
            for enabled in [false, true] {
                let status = scan_failure(stage, enabled);
                assert_eq!(status["enabled"], enabled);
                assert_eq!(status["canRefresh"], enabled);
                assert_eq!(status["scanning"], false);
                assert_eq!(status["state"], "error");
                assert!(serde_json::to_vec(&status).unwrap().len() < 1024);
                let projected = project_diagnostics(&status["diagnostics"]);
                assert_eq!(projected.len(), 1);
                codes.insert(projected[0]["code"].as_str().unwrap().to_owned());
            }
        }
        assert_eq!(codes.len(), 4);
    }

    #[test]
    fn unresolved_apps_preserve_the_actual_native_reason_instead_of_generic_fallback() {
        let diagnostic = json!({"displayName":"Synthetic.app","unresolvedReasons":[
            {"code":"installation_identity_unverified",
             "message":"App installation is linked, missing, denied or not a real directory."}
        ]});
        assert_eq!(
            diagnostic_message(&diagnostic),
            "App installation is linked, missing, denied or not a real directory."
        );
        assert_eq!(
            diagnostic_message(&json!({"message":"Explicit native reason"})),
            "Explicit native reason"
        );
    }

    #[test]
    fn invalid_native_reason_text_is_not_forwarded() {
        let diagnostic = json!({"message":"bad\nmessage","unresolvedReasons":[
            {"message":"x".repeat(4097)},{"message":"Bounded native diagnosis"}
        ]});
        assert_eq!(diagnostic_message(&diagnostic), "Bounded native diagnosis");
    }

    #[test]
    #[cfg(unix)]
    fn scan_log_preserves_native_policy_phase_and_errno_without_private_text() {
        let output = scan_diagnostics_json(&json!({"diagnostics":[{
            "code":"bundle_materialization_rejected","name":"Synthetic app",
            "rootDiagnostics":[{
                "inspectionSide":"protected","stage":"inspect_policy_overlap",
                "nativeInspectionStage":"record_directories","osError":13,
                "path":"/private/secret","reason":"private credential text",
                "relativePath":"secret-child"
            }]
        }]}));
        assert!(output.contains("Permission denied (OS error 13)."));
        assert!(output.contains("Native phase: record_directories."));
        for private in ["/private/secret", "private credential text", "secret-child"] {
            assert!(!output.contains(private), "{output}");
        }
    }

    #[test]
    fn protected_policy_failures_are_not_presented_as_an_unreadable_application() {
        let projected = project_diagnostics(&json!([{
            "displayName":"Synthetic application","message":"Policy inspection failed",
            "rootDiagnostics":[{"role":"install","inspectionSide":"protected",
                "stage":"inspect_policy_overlap","reason":"Permission denied",
                "path":"/synthetic/protected","selectedRootPath":"/synthetic/app"}],
        }]));
        assert_eq!(projected[1]["path"], "/synthetic/protected");
        assert!(projected[1]["message"]
            .as_str()
            .unwrap()
            .starts_with("Protected-folder safety check"));
        assert!(!projected[1]["message"]
            .as_str()
            .unwrap()
            .contains("install root"));
    }

    #[test]
    fn one_protected_rule_failure_is_grouped_across_application_rulesets() {
        let input = [
            "bundle-id",
            "container",
            "group-container",
            "steam",
            "xdg",
            "windows",
        ]
        .into_iter()
        .map(|name| {
            json!({
                "displayName":name,"message":"Do not repeat raw protected paths per app",
                "rootDiagnostics":[{"inspectionSide":"protected","role":"save",
                    "stage":"inspect_policy_overlap","reason":"Permission denied (os error 13)",
                    "path":"/synthetic/protected","relativePath":"private-directory",
                    "selectedRootPath":format!("/synthetic/{name}"),
                    "grant":{"mustNotBeProjected":true}}]
            })
        })
        .collect::<Vec<_>>();
        let projected = project_diagnostics(&json!(input));
        let shared = projected
            .iter()
            .filter(|item| item["code"] == "tracking_policy_protection_unavailable")
            .collect::<Vec<_>>();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0]["affectedApplications"], 6);
        assert_eq!(shared[0]["path"], "/synthetic/protected");
        assert!(shared[0].get("grant").is_none());
        assert_eq!(projected.len(), 7);
        assert!(projected
            .iter()
            .filter(|item| item["name"] != "Shared tracking safety rule")
            .all(|item| item["message"]
                .as_str()
                .unwrap()
                .contains("shared protected-folder")));
    }

    #[test]
    fn intentionally_omitted_roles_are_not_reported_as_permission_failures() {
        for code in [
            "unselected_role",
            "data_only_container_boundary_omitted",
            "container_boundary_indexed_via_verified_children",
        ] {
            let projected = project_diagnostics(&json!([{
                "displayName":"Synthetic partial app","message":"Coverage is partial",
                "rootDiagnostics":[{"code":code,"omitted":true,
                    "message":"Explicitly not selected; no complete-application coverage.",
                    "path":"/synthetic/installation"}],
            }]));
            assert_eq!(projected[1]["code"], code);
            assert_eq!(projected[1]["severity"], "info");
            assert!(!projected[1]["message"]
                .as_str()
                .unwrap()
                .contains("could not be verified"));
            assert!(!projected[1]["message"]
                .as_str()
                .unwrap()
                .contains("Permission"));
        }
    }

    #[test]
    fn root_denials_reach_the_ui_with_name_stage_and_approved_path() {
        let result = project_diagnostics(&json!([{
            "appId":"native-instance","displayName":"Synthetic",
            "message":"Independent-root coverage is partial.",
            "rootDiagnostics":[{"role":"save","stage":"enumerate_metadata",
                "reason":"Permission denied (os error 13)",
                "path":"/synthetic/approved","relativePath":"private-directory",
                "grant":{"mustNeverReachUi":true}}],
        }]));
        assert_eq!(result.len(), 2);
        assert_eq!(result[1]["name"], "Synthetic");
        assert_eq!(result[1]["path"], "/synthetic/approved");
        assert!(result[1]["message"]
            .as_str()
            .unwrap()
            .contains("enumerate_metadata"));
        assert!(result[1]["message"]
            .as_str()
            .unwrap()
            .contains("private-directory"));
        assert!(result[1].get("grant").is_none());
        let oversized = project_diagnostics(&json!(vec![
            json!({
                "message":"Synthetic","rootDiagnostics":vec![json!({
                    "reason":"Denied","path":"/synthetic","role":"save","stage":"metadata",
                });48],
            });
            256
        ]));
        assert_eq!(oversized.len(), 256);
    }
}
