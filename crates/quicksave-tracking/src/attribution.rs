// SPDX-License-Identifier: GPL-3.0-only
//! Display attribution for a page of explicitly approved standalone files.

use crate::{model, ApprovedRoot, Runtime, Shared, TrackingProjectionChanged};
use anyhow::Result;
use quicksave_platform::FileStamp;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Included, Unbounded},
    path::{Path, PathBuf},
    sync::atomic::Ordering::Acquire,
};

const MAX_PATH_PROBES: usize = 4_096;
const MAX_OWNER_CHECKS: usize = 16;

struct Target<'a> {
    row: usize,
    root: &'a ApprovedRoot,
    stamp: &'a FileStamp,
}

#[derive(Clone, Copy)]
enum Claim<'a> {
    Unassigned,
    Unique { id: &'a str, app: &'a Runtime },
    Ambiguous,
}

impl Claim<'_> {
    fn could_change(self, id: &str) -> bool {
        match self {
            Self::Unassigned => true,
            Self::Unique { id: previous, .. } => previous != id,
            Self::Ambiguous => false,
        }
    }
}

// A materialized metadata index need not be content-clean, but a known source
// event or coverage gap makes its cached stamp ineligible until reconciliation.
fn usable(app: &Runtime, uncertainty: u64) -> bool {
    app.record.tracked
        && !app.authorization_paused
        && !app.record.authorization_pending
        && !app.scheduler.paused
        && !app.policy_pending
        && (!app.scheduler.needs_reconcile || app.record.error.is_none())
        && app.pending.is_none()
        && app.current.is_some()
        && app.index_identity.is_some()
        && app.record.bundle_index_source.is_some()
        && app.observation_uncertainty_epoch == uncertainty
        && app.event_epoch.load(Acquire) == app.observation_event_epoch
}

fn canonical_owner(app: &Runtime) -> Option<&str> {
    // A manual reapproval can retain an app ID (and even its display identity)
    // without retaining the discovery evidence for the newly approved roots.
    app.record.auto_enrollment.as_ref()?;
    let id = app.record.source_identity.as_ref()?["app_id"].as_str()?;
    model::validate_id(id).ok()?;
    (!id.starts_with("quicksave.observed:") && !id.starts_with("quicksave.manual.")).then_some(id)
}

fn regular_stamp(node: &model::Node) -> Option<&FileStamp> {
    node.stamp.as_ref().filter(|stamp| {
        node.kind() == "file"
            && stamp.file_id != [0, 0]
            && stamp.size == node.size
            && stamp.modified_nanoseconds < 1_000_000_000
            && stamp.changed_nanoseconds < 1_000_000_000
    })
}

fn verify_index(shared: &Shared, app: &Runtime, tracking_checked: bool) -> Result<bool> {
    let Some(source) = &app.record.bundle_index_source else {
        return Ok(false);
    };
    if app.indexed_identity().is_none() || app.record.pending_references().next().is_some() {
        return Ok(false);
    }
    let scope = app.record.tracking_scope();
    if !tracking_checked && !shared.verify_tracking_record_in_order(&app.record, &scope)? {
        return Ok(false);
    }
    // Existing grant verifier only: don't open sidecars or update/pause the
    // candidate's runtime as a side effect of browsing a different source.
    source.verify_reference_grants(&scope, shared.store.as_ref())?;
    Ok(true)
}

fn find_claims<'a>(
    shared: &Shared,
    apps: &'a BTreeMap<String, Runtime>,
    targets: &BTreeMap<PathBuf, Vec<Target<'_>>>,
    row_count: usize,
    uncertainty: u64,
) -> Option<Vec<Claim<'a>>> {
    let mut claims = vec![Claim::Unassigned; row_count];
    let mut probes = MAX_PATH_PROBES;
    let mut checks = MAX_OWNER_CHECKS;
    // One pass over cached approved roots (not app indexes). A prefix only
    // narrows the page paths to probe; owner evidence requires the exact
    // indexed root-relative node and full device/ID/length/time stamp.
    for app in apps.values().filter(|app| usable(app, uncertainty)) {
        let Some(id) = canonical_owner(app) else {
            continue;
        };
        let index = app.current.as_ref()?;
        let mut matched = BTreeSet::new();
        for root in &app.record.roots {
            for (absolute, rows) in
                targets.range::<Path, _>((Included(root.path.as_path()), Unbounded))
            {
                let Ok(relative) = absolute.strip_prefix(&root.path) else {
                    break;
                };
                probes = probes.checked_sub(1)?;
                let relative = relative.to_str()?;
                #[cfg(windows)]
                let logical = relative.replace('\\', "/");
                #[cfg(windows)]
                let relative = logical.as_str();
                if relative.is_empty()
                    || root
                        .allowed_files
                        .as_ref()
                        .is_some_and(|leaves| !leaves.contains(relative))
                    || !rows
                        .iter()
                        .any(|target| claims[target.row].could_change(id))
                {
                    continue;
                }
                let Some(node) = index.nodes.get(&model::file_id(&root.id, relative)) else {
                    continue;
                };
                if node.path != relative || node.root_id != root.id {
                    continue;
                }
                if let Some(stamp) = regular_stamp(node) {
                    matched.extend(rows.iter().filter_map(|target| {
                        (target.stamp == stamp
                            && (target.root.path != root.path
                                || target.root.identity == root.identity)
                            && claims[target.row].could_change(id))
                        .then_some(target.row)
                    }));
                }
            }
        }
        if matched.is_empty() {
            continue;
        }
        // Only grant-check actual matches, once per candidate record. If the
        // budget is exhausted, partial results cannot establish uniqueness.
        checks = checks.checked_sub(1)?;
        match verify_index(shared, app, false) {
            Ok(true) if usable(app, uncertainty) => {}
            Err(error) if error.is::<TrackingProjectionChanged>() => return None,
            _ => continue,
        }
        for row in matched {
            claims[row] = match claims[row] {
                Claim::Unassigned => Claim::Unique { id, app },
                _ => Claim::Ambiguous,
            };
        }
    }
    Some(claims)
}

pub(super) fn project_page(
    shared: &Shared,
    apps: &BTreeMap<String, Runtime>,
    source: &Runtime,
    page: &[(&model::Node, &str)],
) -> Vec<Value> {
    let mut files: Vec<_> = page
        .iter()
        .map(|(node, status)| node.item(status))
        .collect();
    if !source.record.is_unassigned_source() {
        return files;
    }
    let uncertainty = shared.uncertainty_epoch.load(Acquire);
    let source_usable = usable(source, uncertainty);
    let roots: BTreeMap<_, _> = source
        .record
        .roots
        .iter()
        .map(|root| (root.id.as_str(), root))
        .collect();
    let mut targets = BTreeMap::<_, Vec<_>>::new();
    for (row, (node, status)) in page.iter().enumerate() {
        if !matches!(*status, "new" | "changed" | "saved") || node.kind() != "file" {
            continue;
        }
        files[row]["softwareOwner"] = Value::Null;
        if !source_usable {
            continue;
        }
        let (Some(&root), Some(stamp)) = (roots.get(node.root_id.as_str()), regular_stamp(node))
        else {
            continue;
        };
        if model::validate_relative(&node.path).is_err()
            || root
                .allowed_files
                .as_ref()
                .is_some_and(|leaves| !leaves.contains(&node.path))
        {
            continue;
        }
        targets
            .entry(root.path.join(&node.path))
            .or_default()
            .push(Target { row, root, stamp });
    }
    if targets.is_empty() {
        return files;
    }
    let Some(claims) = find_claims(shared, apps, &targets, files.len(), uncertainty) else {
        return files;
    };
    // The page's own tracking grant was already checked by file_listing.
    if !claims
        .iter()
        .any(|claim| matches!(claim, Claim::Unique { .. }))
        || !verify_index(shared, source, true).unwrap_or(false)
        || !usable(source, uncertainty)
        || shared.uncertainty_epoch.load(Acquire) != uncertainty
    {
        return files;
    }
    for (file, claim) in files.iter_mut().zip(claims) {
        let Claim::Unique { id, app } = claim else {
            continue;
        };
        if !usable(app, uncertainty)
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-@".contains(&b))
        {
            continue;
        }
        let name = app
            .record
            .source_identity
            .as_ref()
            .and_then(|identity| identity["display_name"].as_str());
        if let Some(name) = name.filter(|name| model::validate_name(name).is_ok()) {
            file["softwareOwner"] = json!({"id": id, "name": name});
        }
    }
    files
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::{bundle, Tracker, TrackingPolicy, TrackingStore};
    use std::{
        fs,
        sync::{atomic::AtomicUsize, Arc, Mutex},
    };

    const NAME: &str = "Fixture editor";
    const CANONICAL_ID: &str = "desktop:fixture-editor";

    #[derive(Default)]
    struct Store {
        checks: Mutex<Vec<(String, String)>>,
        denied: Mutex<BTreeSet<String>>,
        writes: AtomicUsize,
    }

    impl TrackingStore for Store {
        fn load_records(&self) -> Result<Vec<Value>> {
            Ok(Vec::new())
        }
        fn save_record(&self, _: &Value) -> Result<()> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
            Ok(json!(bundle::digest(&json!([kind, scope]))?))
        }
        fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
            let id = scope["softwareId"]
                .as_str()
                .or(scope["tracking"]["softwareId"].as_str());
            self.checks
                .lock()
                .unwrap()
                .push((kind.into(), id.unwrap_or_default().into()));
            Ok(grant == &self.issue_grant(kind, scope)?
                && !grant
                    .as_str()
                    .is_some_and(|proof| self.denied.lock().unwrap().contains(proof)))
        }
        fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
            let grant = self.issue_grant(kind, scope)?;
            self.denied
                .lock()
                .unwrap()
                .insert(grant.as_str().unwrap().into());
            Ok(())
        }
        fn provider_writable(&self, _: &str) -> Result<bool> {
            Ok(false)
        }
    }

    struct Fixture {
        tracker: Tracker,
        store: Arc<Store>,
        base: PathBuf,
        _temp: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let home = fs::canonicalize(temp.path())?;
            let base = home.join("synthetic-input");
            fs::create_dir(&base)?;
            let mut policy = TrackingPolicy::new(home.join("state"));
            policy.supports_metadata_snapshots = true;
            let store = Arc::new(Store::default());
            let tracker = Tracker::open_impl(store.clone(), Arc::new(|_| Ok(())), policy, false)?;
            Ok(Self {
                tracker,
                store,
                base,
                _temp: temp,
            })
        }

        fn dir(&self, path: &str) -> Result<PathBuf> {
            let path = self.base.join(path);
            fs::create_dir_all(&path)?;
            Ok(path)
        }

        fn folder(&self, root: &Path) -> Result<String> {
            self.index(&self.tracker.approve_software(&json!({
                "appId":format!("quicksave.manual.{}", uuid::Uuid::new_v4()), "name":NAME,
                "roots":[{"path":root,"role":"manual"}],
            }))?)
        }

        fn index(&self, approved: &Value) -> Result<String> {
            let id = approved["id"].as_str().unwrap();
            self.tracker.scan_metadata(id)?;
            Ok(id.into())
        }

        fn enroll(&self, candidates: &[Value]) -> Result<Vec<String>> {
            let native = quicksave_platform::SafeRoot::open(&self.base)?.identity()?;
            let policy = json!({
                "version":1,"policyId":"fixture-policy","rolePolicyVersion":1,
                "source":"verified_native_discovery","enabled":true,
                "baseDirectories":[{"id":"fixture-base","path":self.base,"identity":native,
                    "allowedRoles":["installation"],"ownershipRules":["native_installation_handle"]}],
                "appIdentityPolicy":{"allowedAppIds":[],"allowNewVerifiedApps":true,
                    "allowedEvidenceKinds":["native_installation_handle"],"allowNativeInstallationOnly":false},
                "excludedPaths":[],
            });
            let discovery = json!({
                "version":1,"source":"verified_native_discovery",
                "policyHash":bundle::digest(&policy)?, "candidatesHash":bundle::digest(&json!(candidates))?,
            });
            let report = self.tracker.materialize_bundles(candidates, &json!({
                "policyScope":policy, "policyGrant":self.store.issue_grant("app_tracking_policy", &policy)?,
                "discoveryScope":discovery, "discoveryGrant":self.store.issue_grant("bundle_discovery", &discovery)?,
            }))?;
            let rows = report["bundles"].as_array().unwrap();
            assert_eq!(rows.len(), candidates.len(), "{report}");
            Ok(rows
                .iter()
                .map(|row| row["id"].as_str().unwrap().into())
                .collect())
        }
    }

    fn candidate(instance: &str, canonical: Option<&str>, path: &Path) -> Result<Value> {
        let root = quicksave_platform::SafeRoot::open(path)?.identity()?;
        let native = json!({"platform":"unix","device":root.device,"inode":root.file_id[0],"kind":"directory"});
        let evidence = json!([{"kind":"native_installation_handle","identifier":instance,
            "metadataPath":null,"nativeIdentity":native}]);
        Ok(json!({
            "appId":instance,"productId":canonical.unwrap_or(instance),"displayName":NAME,
            "source":"isolated_native_fixture","platform":"mac_os","installationIdentity":native,
            "sourceIdentity":canonical.map(|id| json!({"app_id":id,"display_name":NAME})),
            "identityEvidence":evidence,
            "sourceRoots":[{"rootId":format!("native:{instance}"),"path":path,
                "classification":"install","roles":["install"],"nativeIdentity":native,
                "status":"verified_candidate","confidence":"native_installation","evidence":evidence,
                "ownership":"exact_installation","contentScanAuthorized":false,
                "trackingAuthorized":false,"uploadAuthorized":false}],
            "unresolvedRoots":[],"unresolvedReasons":[],"rootsComplete":false,"trackingAuthorized":false,
        }))
    }

    fn row<'a>(page: &'a Value, path: &str) -> &'a Value {
        page["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|file| file["path"] == path)
            .unwrap()
    }

    fn unassigned(file: &Value) {
        assert_eq!(file.get("softwareOwner"), Some(&Value::Null), "{file}");
    }

    #[test]
    fn exact_native_match_is_per_file_not_a_title_or_storage_key_inference() -> Result<()> {
        let f = Fixture::new()?;
        let owner = f.dir("picked-folder/owned/nested")?;
        let lookalike = f.dir(&format!("picked-folder/{NAME}"))?;
        let unrelated = f.dir("unrelated")?;
        fs::write(owner.join("save.dat"), b"fixture")?;
        fs::write(owner.join("other.dat"), b"fixture two")?;
        fs::write(lookalike.join("save.dat"), b"fixture")?;
        fs::write(unrelated.join("save.dat"), b"fixture")?;
        let manual = f.folder(&f.base.join("picked-folder"))?;
        // Even an exact index overlap and a matching appId/name are not enough
        // when the native source has no canonical SourceAppIdentity.
        let legacy = f.enroll(&[candidate(CANONICAL_ID, None, &owner)?])?;
        unassigned(row(
            &f.tracker.file_listing(&manual, None, 20)?,
            "owned/nested/save.dat",
        ));
        let owners = f.enroll(&[
            candidate("fixture-installation", Some(CANONICAL_ID), &owner)?,
            candidate(
                "unrelated-installation",
                Some("desktop:unrelated"),
                &unrelated,
            )?,
        ])?;
        f.store.checks.lock().unwrap().clear();
        let counters = f.tracker.performance_counters();
        let writes = f.store.writes.load(Acquire);
        let page = f.tracker.file_listing(&manual, None, 20)?;
        let expected = json!({"id":CANONICAL_ID,"name":NAME});
        let owned = row(&page, "owned/nested/save.dat");
        assert_eq!(owned["softwareOwner"], expected);
        assert_eq!(
            row(&page, "owned/nested/other.dat")["softwareOwner"],
            expected
        );
        unassigned(row(&page, &format!("{NAME}/save.dat")));
        assert!(row(&page, "owned/nested").get("softwareOwner").is_none());
        assert_eq!(
            owned["id"],
            model::file_id(owned["rootId"].as_str().unwrap(), "owned/nested/save.dat")
        );
        assert_eq!(f.tracker.performance_counters(), counters);
        assert_eq!(f.store.writes.load(Acquire), writes);
        {
            let checks = f.store.checks.lock().unwrap();
            assert_eq!(
                checks
                    .iter()
                    .filter(|(kind, id)| kind == "tracking" && id == &owners[0])
                    .count(),
                1
            );
            assert!(checks
                .iter()
                .all(|(_, id)| id != &legacy[0] && id != &owners[1]));
        }

        let mut cursor = None;
        for file in page["files"].as_array().unwrap() {
            let next = f.tracker.file_listing(&manual, cursor.as_deref(), 1)?;
            assert_eq!(&next["files"][0], file);
            cursor = next["nextCursor"].as_str().map(str::to_owned);
        }
        assert!(cursor.is_none());
        let leaves = f.index(
            &f.tracker
                .add_files(&json!({"paths":[owner.join("save.dat")]}))?,
        )?;
        let picked = f.tracker.file_listing(&leaves, None, 20)?;
        assert_eq!(picked["files"].as_array().unwrap().len(), 1);
        assert_eq!(row(&picked, "save.dat")["softwareOwner"], expected);
        assert_ne!(row(&picked, "save.dat")["id"], owned["id"]);
        Ok(())
    }

    #[test]
    fn same_canonical_owner_collapses_but_distinct_granted_owners_are_ambiguous() -> Result<()> {
        let f = Fixture::new()?;
        let root = f.dir("owned")?;
        fs::write(root.join("save.dat"), b"fixture")?;
        let manual = f.folder(&root)?;
        f.enroll(&[
            candidate("fixture-install-a", Some(CANONICAL_ID), &root)?,
            candidate("fixture-install-b", Some(CANONICAL_ID), &root)?,
        ])?;
        let browse = || f.tracker.file_listing(&manual, None, 1);
        assert_eq!(browse()?["files"][0]["softwareOwner"]["id"], CANONICAL_ID);
        let second = f.enroll(&[candidate(
            "another-install",
            Some("desktop:another-editor"),
            &root,
        )?])?;
        unassigned(&browse()?["files"][0]);
        {
            let apps = f.tracker.shared.apps()?;
            f.store
                .revoke_grant("tracking", &apps[&second[0]].record.tracking_scope())?;
        }
        assert_eq!(browse()?["files"][0]["softwareOwner"]["id"], CANONICAL_ID);
        Ok(())
    }

    fn mutate_and_scan(
        f: &Fixture,
        manual: &str,
        mutate: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        let approved = f.tracker.shared.apps()?[manual].record.roots[0].clone();
        let session = f.tracker.shared.io.sessions.acquire(&approved);
        let revision = session
            .as_ref()
            .map(|session| session.test_revision())
            .transpose()?;
        mutate()?;
        if let (Some(session), Some(revision)) = (session, revision) {
            session.wait_for_test_revision(revision)?;
        }
        f.tracker.scan_metadata(manual)?;
        Ok(())
    }

    #[test]
    fn stale_paused_pending_or_revoked_evidence_does_not_claim_a_file() -> Result<()> {
        let f = Fixture::new()?;
        let root = f.dir("owned")?;
        let path = root.join("save.dat");
        fs::write(&path, b"fixture")?;
        let manual = f.folder(&root)?;
        let owners = f.enroll(&[candidate("fixture-install", Some(CANONICAL_ID), &root)?])?;
        let owner = &owners[0];
        let browse = || f.tracker.file_listing(&manual, None, 20);
        assert_eq!(
            row(&browse()?, "save.dat")["softwareOwner"]["id"],
            CANONICAL_ID
        );
        let grants = {
            let apps = f.tracker.shared.apps()?;
            let record = &apps[owner].record;
            [
                record.tracking_grant.clone(),
                record
                    .auto_enrollment
                    .as_ref()
                    .unwrap()
                    .policy_grant
                    .clone(),
                record
                    .bundle_index_source
                    .as_ref()
                    .unwrap()
                    .index
                    .grant
                    .clone(),
                apps[&manual]
                    .record
                    .bundle_index_source
                    .as_ref()
                    .unwrap()
                    .manifest
                    .grant
                    .clone(),
            ]
        };
        for grant in grants {
            let proof = grant.as_str().unwrap();
            f.store.denied.lock().unwrap().insert(proof.into());
            unassigned(row(&browse()?, "save.dat"));
            f.store.denied.lock().unwrap().remove(proof);
        }
        f.tracker
            .shared
            .apps()?
            .get_mut(owner)
            .unwrap()
            .scheduler
            .paused = true;
        unassigned(row(&browse()?, "save.dat"));
        {
            let mut apps = f.tracker.shared.apps()?;
            let app = apps.get_mut(owner).unwrap();
            app.scheduler.paused = false;
            app.policy_pending = true;
        }
        unassigned(row(&browse()?, "save.dat"));
        {
            let mut apps = f.tracker.shared.apps()?;
            let app = apps.get_mut(owner).unwrap();
            app.policy_pending = false;
            app.record.authorization_pending = true;
        }
        unassigned(row(&browse()?, "save.dat"));
        {
            let mut apps = f.tracker.shared.apps()?;
            let app = apps.get_mut(owner).unwrap();
            app.record.authorization_pending = false;
            app.event_epoch
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        unassigned(row(&browse()?, "save.dat"));
        f.tracker.scan_metadata(owner)?;
        assert_eq!(
            row(&browse()?, "save.dat")["softwareOwner"]["id"],
            CANONICAL_ID
        );

        // Same exact path and length, but a new native file identity. Keep the
        // old inode allocated so the filesystem cannot reuse it in this test.
        mutate_and_scan(&f, &manual, || {
            fs::rename(&path, root.join("old.dat"))?;
            fs::write(&path, b"fixture")
        })?;
        unassigned(row(&browse()?, "save.dat"));
        unassigned(row(&browse()?, "old.dat"));
        Ok(())
    }

    #[test]
    fn current_symlinks_and_baseline_only_tombstones_have_no_attribution() -> Result<()> {
        let f = Fixture::new()?;
        let root = f.dir("owned")?;
        fs::write(root.join("deleted.dat"), b"fixture")?;
        fs::write(root.join("retained.dat"), b"fixture")?;
        std::os::unix::fs::symlink("retained.dat", root.join("link.dat"))?;
        let manual = f.folder(&root)?;
        f.enroll(&[candidate("fixture-install", Some(CANONICAL_ID), &root)?])?;
        {
            let mut apps = f.tracker.shared.apps()?;
            let app = apps.get_mut(&manual).unwrap();
            app.baseline = app.current.clone();
        }
        mutate_and_scan(&f, &manual, || fs::remove_file(root.join("deleted.dat")))?;
        let page = f.tracker.file_listing(&manual, None, 20)?;
        assert_eq!(
            row(&page, "retained.dat")["softwareOwner"]["id"],
            CANONICAL_ID
        );
        let deleted = row(&page, "deleted.dat");
        let link = row(&page, "link.dat");
        assert_eq!(deleted["status"], "deleted");
        assert_eq!(link["kind"], "symlink");
        assert!(deleted.get("softwareOwner").is_none());
        assert!(link.get("softwareOwner").is_none());
        Ok(())
    }

    #[test]
    fn exceeding_the_grant_check_budget_cannot_leave_a_partial_winner() -> Result<()> {
        let f = Fixture::new()?;
        let root = f.dir("owned")?;
        fs::write(root.join("save.dat"), b"fixture")?;
        let manual = f.folder(&root)?;
        let candidates = (0..=MAX_OWNER_CHECKS)
            .map(|i| {
                candidate(
                    &format!("fixture-install-{i}"),
                    Some(&format!("desktop:fixture-{i}")),
                    &root,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let mut owners = f.enroll(&candidates)?;
        owners.sort();
        // The first and last owners are valid. A truncated search would see
        // only the first, so it must leave the row explicitly unassigned.
        {
            let apps = f.tracker.shared.apps()?;
            for id in &owners[1..MAX_OWNER_CHECKS] {
                f.store
                    .revoke_grant("tracking", &apps[id].record.tracking_scope())?;
            }
        }
        f.store.checks.lock().unwrap().clear();
        unassigned(&f.tracker.file_listing(&manual, None, 1)?["files"][0]);
        let calls = f.store.checks.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .filter(|(kind, id)| kind == "tracking" && id != &manual)
                .count(),
            MAX_OWNER_CHECKS
        );
        assert!(calls.iter().all(|(_, id)| id != owners.last().unwrap()));
        Ok(())
    }
}
