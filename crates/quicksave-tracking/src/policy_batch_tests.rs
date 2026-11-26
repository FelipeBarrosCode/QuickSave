// SPDX-License-Identifier: GPL-3.0-only
//! Windows batch approval against isolated roots; no vault or tracker startup.
use super::*;
use crate::diagnostics;
use serde_json::json;

thread_local! {
    // Actual API admissions: calls, maximum inputs, total inputs. No retained paths.
    pub(super) static BATCH_COUNTS: std::cell::Cell<(usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0)) };
    pub(super) static STARTUP_GROUP_COUNTS: std::cell::Cell<(usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0)) };
    pub(super) static SELECTED_ROOT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SELECTED_ANCHOR_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn directory(parent: &Path, name: &str) -> std::path::PathBuf {
    let path = parent.join(name);
    std::fs::create_dir(&path).unwrap();
    path
}

fn junction(link: &Path, target: &Path) {
    let result = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "isolated junction fixture failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn projected(selected: &Path, error: anyhow::Error) -> serde_json::Value {
    let error = RootContext::candidate(
        &json!({"rootId":"fixture", "path":selected,"classification":"save"}),
        "approve_fixture",
    )
    .attach(error);
    diagnostics::root_failure(&error).unwrap()
}

#[test]
fn missing_exclusions_keep_batch_failure_mapped_to_original_protected_path() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let selected = directory(&home, "selected");
    let healthy = directory(&home, "healthy");
    let denied = directory(&home, "denied");
    let target = directory(&home, "target");
    let link = denied.join("junction");
    junction(&link, &target);
    let mut policy = TrackingPolicy::new(home.join("missing-state"));
    policy.excluded_paths = vec![
        home.join("missing-first"),
        healthy,
        home.join("missing-middle"),
        denied.clone(),
    ];
    let error = check_policy(&selected, &policy, false).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<quicksave_platform::ApprovalBatchFailure>()
            .unwrap()
            .protected_index,
        Some(1)
    );
    let native = error
        .downcast_ref::<quicksave_platform::DirectoryIdentityInspectionFailure>()
        .unwrap();
    let native_relative = native
        .relative_path
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
        .map(|path| path.to_str().unwrap().to_owned());
    assert!(
        !diagnostics::unavailable(&error),
        "protected failure cannot omit an app root"
    );
    let value = projected(&selected, error);
    assert_eq!(value["protectedRootPath"], json!(denied));
    assert_eq!(value["selectedRootPath"], json!(selected));
    assert_eq!(value["path"], json!(denied));
    assert_eq!(value["inspectionSide"], "protected");
    assert_eq!(value["stage"], "inspect_policy_overlap");
    // Native enumeration may report the containing directory, not the child.
    // Projection must preserve that evidence, never infer a path from text.
    assert_eq!(value["relativePath"], json!(native_relative));
    // Identity-only approvals must not start recursive sibling censuses.
    check_policy(&selected, &policy, true).unwrap();
    check_policy_mode(&selected, &policy, false, false).unwrap();
    std::fs::remove_dir(&link).unwrap();
    check_policy(&selected, &policy, false).unwrap();
}

#[test]
fn selected_batch_failure_never_borrows_a_protected_path() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let selected = directory(&home, "selected");
    let protected = directory(&home, "protected");
    let target = directory(&home, "target");
    let link = selected.join("junction");
    junction(&link, &target);
    let policy = TrackingPolicy::new(protected);
    let error = check_policy(&selected, &policy, false).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<quicksave_platform::ApprovalBatchFailure>()
            .unwrap()
            .protected_index,
        None
    );
    let value = projected(&selected, error);
    assert_eq!(value["inspectionSide"], "selected");
    assert_eq!(value["path"], json!(selected));
    assert_eq!(value["protectedRootPath"], serde_json::Value::Null);
    std::fs::remove_dir(link).unwrap();
}

#[test]
fn raw_protections_are_bounded_before_exact_dedup_and_keep_attribution() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let selected = directory(&home, "selected");
    let healthy = directory(&home, "healthy");
    let denied = directory(&home, "denied");
    let target = directory(&home, "target");
    let mut policy = TrackingPolicy::new(healthy.clone());
    policy.excluded_paths = vec![healthy.clone(); 253];
    let alias = healthy.join(""); // Adds a separator without changing Path equality.
    assert_eq!(healthy, alias);
    assert_ne!(healthy.as_os_str(), alias.as_os_str());
    policy
        .excluded_paths
        .extend([home.join("missing"), alias, denied.clone()]);
    BATCH_COUNTS.set((0, 0, 0));
    check_policy(&selected, &policy, false).unwrap();
    assert_eq!(BATCH_COUNTS.get(), (1, 3, 3));

    let link = denied.join("junction");
    junction(&link, &target);
    let error = check_policy(&selected, &policy, false).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<quicksave_platform::ApprovalBatchFailure>()
            .unwrap()
            .protected_index,
        Some(2),
    );
    assert_eq!(
        projected(&selected, error)["protectedRootPath"],
        json!(denied)
    );
    std::fs::remove_dir(link).unwrap();

    policy.excluded_paths.push(healthy);
    SELECTED_ROOT_OPENS.set(0);
    SELECTED_ANCHOR_OPENS.set(0);
    BATCH_COUNTS.set((0, 0, 0));
    let error = check_policy(&selected, &policy, false).unwrap_err();
    assert!(error
        .to_string()
        .contains("too many effective protected paths"));
    assert_eq!(BATCH_COUNTS.get(), (0, 0, 0));
    assert_eq!(
        (SELECTED_ROOT_OPENS.get(), SELECTED_ANCHOR_OPENS.get()),
        (0, 0)
    );
}

#[test]
fn candidate_and_approval_reuse_live_selected_pins_not_paths() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let selected = directory(&home, "selected");
    let other = directory(&home, "other");
    let protected = directory(&home, "protected");
    let target = directory(&home, "target");
    let policy = TrackingPolicy::new(protected.clone());
    let opens = || (SELECTED_ROOT_OPENS.get(), SELECTED_ANCHOR_OPENS.get());
    SELECTED_ROOT_OPENS.set(0);
    SELECTED_ANCHOR_OPENS.set(0);
    let pin = pin_candidate_root(&selected, &policy, CandidateScope::Tree).unwrap();
    assert_eq!(opens(), (1, 1));
    check_policy_with_pin(&selected, &policy, false, Some(&pin)).unwrap();
    assert_eq!(opens(), (1, 1));
    assert!(check_policy_with_pin(&other, &policy, false, Some(&pin))
        .unwrap_err()
        .is::<AuthorityChanged>());

    policy
        .faults
        .deny(&selected, "verify_policy_selected_anchor", None, 5);
    let error = check_policy_with_pin(&selected, &policy, false, Some(&pin)).unwrap_err();
    assert_eq!(
        projected(&selected, error)["stage"],
        "verify_policy_selected_anchor"
    );
    policy.faults.clear();

    // A retained provenance pin never exempts the final audit from new topology.
    let link = protected.join("new-junction");
    junction(&link, &target);
    let error = check_policy_with_pin(&selected, &policy, false, Some(&pin)).unwrap_err();
    assert_eq!(
        projected(&selected, error)["protectedRootPath"],
        json!(protected)
    );
    assert_eq!(opens(), (1, 1));
    std::fs::remove_dir(link).unwrap();
    assert_eq!(
        approve_root_identity(&selected, &policy, false).unwrap(),
        pin.identity()
    );
    assert_eq!(opens(), (2, 2));
}

#[test]
fn lexical_rejection_precedes_pins_and_batch_is_bounded_without_partial_approval() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let selected = directory(&home, "selected");
    let protected = directory(&home, "protected");
    let mut policy = TrackingPolicy::new(protected.clone());
    policy.excluded_paths = vec![selected.join("missing-but-overlapping")];
    policy
        .faults
        .deny(&protected, "pin_policy_protected_root", None, 5);
    assert!(check_policy(&selected, &policy, false)
        .unwrap_err()
        .is::<ScopeGrantViolation>());
    policy.excluded_paths.clear();
    let error = check_policy(&selected, &policy, false).unwrap_err();
    assert_eq!(diagnostics::os_error(&error), Some(5));
    assert_eq!(
        projected(&selected, error)["protectedRootPath"],
        json!(protected)
    );
    policy.faults.clear();
    for i in 0..64 {
        policy
            .excluded_paths
            .push(directory(&home, &format!("protected-{i}")));
    }
    BATCH_COUNTS.set((0, 0, 0));
    check_policy(&selected, &policy, false).unwrap();
    assert_eq!(BATCH_COUNTS.get(), (2, 64, 65));

    // Cover both policy-size limits plus data_dir; do not silently truncate.
    for i in 64..256 {
        policy
            .excluded_paths
            .push(directory(&home, &format!("protected-{i}")));
        if i == 127 {
            BATCH_COUNTS.set((0, 0, 0));
            check_policy(&selected, &policy, false).unwrap();
            assert_eq!(BATCH_COUNTS.get(), (3, 64, 129));
        }
    }
    BATCH_COUNTS.set((0, 0, 0));
    check_policy(&selected, &policy, false).unwrap();
    assert_eq!(BATCH_COUNTS.get(), (5, 64, 257));

    // Missing paths compact the last exclusion into chunk four, not five.
    // They still count against the raw policy bound.
    let denied = policy.excluded_paths.last().unwrap().clone();
    policy.excluded_paths[64] = home.join("missing-between-chunks");
    policy.excluded_paths[200] = home.join("missing-later");
    let target = directory(&home, "junction-target");
    let link = denied.join("junction");
    junction(&link, &target);
    BATCH_COUNTS.set((0, 0, 0));
    let error = check_policy(&selected, &policy, false).unwrap_err();
    assert_eq!(BATCH_COUNTS.get(), (4, 64, 255));
    assert_eq!(
        error
            .downcast_ref::<quicksave_platform::ApprovalBatchFailure>()
            .unwrap()
            .protected_index,
        Some(62)
    );
    assert!(!diagnostics::unavailable(&error));
    let value = projected(&selected, error);
    assert_eq!(value["protectedRootPath"], json!(denied));
    assert_eq!(value["path"], json!(denied));
    assert_eq!(value["inspectionSide"], "protected");
    assert_eq!(value["stage"], "inspect_policy_overlap");
    std::fs::remove_dir(link).unwrap();
}

fn saved_root(path: std::path::PathBuf, id: &str) -> ApprovedRoot {
    ApprovedRoot {
        id: id.into(),
        identity: pin_identity(&path).unwrap(),
        path,
        role: "save".into(),
        allowed_files: None,
        source: None,
    }
}

fn startup_results<const N: usize>(
    roots: [&ApprovedRoot; N],
    policy: &TrackingPolicy,
) -> [Result<PinnedRoot>; N] {
    let results = check_startup_root_policies(&roots, policy);
    assert_eq!(results.len(), N);
    results.try_into().ok().unwrap()
}

#[test]
fn startup_policy_groups_independent_saved_roots_against_shared_protections() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let first = saved_root(directory(&home, "first"), "app-one");
    let second = saved_root(directory(&home, "second"), "app-two");
    let protected = directory(&home, "protected");
    let extra = directory(&home, "extra-protected");
    let mut policy = TrackingPolicy::new(protected.clone());
    policy.excluded_paths = vec![home.join("missing"), protected, extra];

    STARTUP_GROUP_COUNTS.set((0, 0, 0));
    let roots = [&first, &second];
    for (root, result) in roots.into_iter().zip(startup_results(roots, &policy)) {
        result.unwrap().check_approved(root).unwrap();
    }
    assert_eq!(STARTUP_GROUP_COUNTS.get(), (1, 4, 4));
}

#[test]
fn startup_policy_preserves_selected_census_failure_and_proves_other_roots() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let first = saved_root(directory(&home, "first"), "first");
    let invalid = saved_root(directory(&home, "invalid"), "invalid");
    let last = saved_root(directory(&home, "last"), "last");
    let protected = directory(&home, "protected");
    let target = directory(&home, "target");
    let link = invalid.path.join("junction");
    junction(&link, &target);
    let mut policy = TrackingPolicy::new(home.join("missing"));
    policy.excluded_paths.push(protected);

    let [first_pin, invalid_result, last_pin] = startup_results([&first, &invalid, &last], &policy);
    first_pin.unwrap().check_approved(&first).unwrap();
    last_pin.unwrap().check_approved(&last).unwrap();
    let error = invalid_result.map(drop).unwrap_err();
    assert!(error.is::<quicksave_platform::UnsupportedWindowsReparse>());
    assert_eq!(
        error
            .downcast_ref::<ApprovalGroupFailure>()
            .unwrap()
            .pair_index,
        Some(1)
    );
    let value = projected(&invalid.path, error);
    assert_eq!(value["inspectionSide"], "selected");
    assert_eq!(value["path"], json!(invalid.path));
    assert!(value["protectedRootPath"].is_null());
    std::fs::remove_dir(link).unwrap();
}

#[test]
fn startup_policy_checks_saved_identity_even_without_live_protections() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let replaced = saved_root(directory(&home, "replaced"), "replaced");
    let valid = saved_root(directory(&home, "valid"), "valid");
    std::fs::rename(&replaced.path, home.join("original")).unwrap();
    std::fs::create_dir(&replaced.path).unwrap();
    let policy = TrackingPolicy::new(home.join("missing"));

    STARTUP_GROUP_COUNTS.set((0, 0, 0));
    let [replaced, valid_result] = startup_results([&replaced, &valid], &policy);
    assert!(replaced.map(drop).unwrap_err().is::<AuthorityChanged>());
    valid_result.unwrap().check_approved(&valid).unwrap();
    assert_eq!(STARTUP_GROUP_COUNTS.get(), (0, 0, 0));

    policy
        .faults
        .deny(&valid.path, "verify_policy_selected_anchor", None, 5);
    let [result] = startup_results([&valid], &policy);
    let error = result.map(drop).unwrap_err();
    assert_eq!(
        projected(&valid.path, error)["stage"],
        "verify_policy_selected_anchor"
    );
}

#[test]
fn startup_policy_retained_pin_blocks_replacement_until_released() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let root = saved_root(directory(&home, "selected"), "selected");
    let policy = TrackingPolicy::new(directory(&home, "protected"));
    let [result] = startup_results([&root], &policy);
    let pin = result.unwrap();
    let moved = home.join("original");

    assert!(std::fs::rename(&root.path, &moved).is_err());
    pin.check_approved(&root).unwrap();
    drop(pin);

    std::fs::rename(&root.path, &moved).unwrap();
    std::fs::create_dir(&root.path).unwrap();
    let [result] = startup_results([&root], &policy);
    assert!(result.map(drop).unwrap_err().is::<AuthorityChanged>());
}

#[test]
fn startup_policy_rejects_native_protected_alias_without_rejecting_sibling() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let aliased = saved_root(directory(&home, "aliased"), "aliased");
    let sibling = saved_root(directory(&home, "sibling"), "sibling");
    let protected = Path::new(
        aliased
            .path
            .to_str()
            .unwrap()
            .strip_prefix(r"\\?\")
            .unwrap(),
    );
    assert!(!aliased.path.starts_with(protected) && !protected.starts_with(&aliased.path));
    let policy = TrackingPolicy::new(protected);

    let [sibling_pin, aliased_result] = startup_results([&sibling, &aliased], &policy);
    sibling_pin.unwrap().check_approved(&sibling).unwrap();
    let error = aliased_result.map(drop).unwrap_err();
    assert!(error.is::<ScopeGrantViolation>());
    assert_eq!(
        error.to_string(),
        "selected native root aliases an excluded root"
    );
}

#[test]
fn startup_policy_fails_closed_for_protected_census_errors() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let first = saved_root(directory(&home, "first"), "first");
    let second = saved_root(directory(&home, "second"), "second");
    let protected = directory(&home, "protected");
    let target = directory(&home, "target");
    let link = protected.join("junction");
    junction(&link, &target);
    let mut policy = TrackingPolicy::new(home.join("missing"));
    policy.excluded_paths.push(protected.clone());

    let roots = [&first, &second];
    for (root, result) in roots.into_iter().zip(startup_results(roots, &policy)) {
        let error = result.map(drop).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<DirectoryIdentityInspectionFailure>()
                .unwrap()
                .side,
            DirectoryIdentityInspectionSide::Protected
        );
        assert!(!diagnostics::unavailable(&error));
        let value = projected(&root.path, error);
        assert_eq!(value["inspectionSide"], "protected");
        assert_eq!(value["selectedRootPath"], json!(root.path));
        assert_eq!(value["protectedRootPath"], json!(protected));
    }
    std::fs::remove_dir(link).unwrap();
}

#[test]
fn startup_policy_preserves_leaf_scope_but_rejects_tree_with_protected_descendant() {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let tree = saved_root(directory(&home, "selected"), "tree");
    let mut leaves = tree.clone();
    leaves.id = "leaves".into();
    leaves.allowed_files = Some(["settings.ini".into()].into_iter().collect());
    let mut policy = TrackingPolicy::new(directory(&tree.path, "protected"));
    // Lexical rejection also applies to missing paths, before native inspection.
    policy.excluded_paths.push(tree.path.join("missing"));
    let [leaf_pin, tree_result] = startup_results([&leaves, &tree], &policy);
    leaf_pin.unwrap().check_approved(&leaves).unwrap();
    let error = tree_result.map(drop).unwrap_err();
    assert!(error.is::<ScopeGrantViolation>());
    assert_eq!(
        error.to_string(),
        "selected root overlaps excluded QuickSave/repository/config/key material"
    );
}
