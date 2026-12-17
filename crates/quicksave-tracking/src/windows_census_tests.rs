// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::model::WindowsMetadata;
use std::{fs, os::windows::fs::OpenOptionsExt};

fn fixture() -> Result<(tempfile::TempDir, ApprovedRoot, TrackingPolicy)> {
    let temp = tempfile::tempdir()?;
    let base = fs::canonicalize(temp.path())?;
    let path = base.join("source");
    fs::create_dir(&path)?;
    let root = ApprovedRoot {
        id: "windows-census-fixture".into(),
        identity: pin_identity(&path)?,
        path,
        role: "save".into(),
        allowed_files: None,
        source: None,
    };
    Ok((temp, root, TrackingPolicy::new(base.join("state"))))
}

// Close a handle to each populated directory before arming ReadDirectoryChangesW.
// NTFS can otherwise publish the fixture's deferred directory updates when the
// census opens those directories for the first time.
fn finish_directory_setup(path: &std::path::Path) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?
        .metadata()?;
    Ok(())
}

#[test]
fn deep_metadata_only_census_matches_legacy_metadata_without_prefix_rebuilds() -> Result<()> {
    let (_temp, root, policy) = fixture()?;
    let mut directory = root.path.clone();
    for _ in 0..24 {
        directory.push("d");
        fs::create_dir(&directory)?;
        fs::write(directory.join("payload"), b"synthetic fixture")?;
    }
    let mut permissions = fs::metadata(directory.join("payload"))?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(directory.join("payload"), permissions)?;
    for path in directory
        .ancestors()
        .take_while(|p| p.starts_with(&root.path))
    {
        finish_directory_setup(path)?;
    }
    let stop = AtomicBool::new(false);
    anchor::LEGACY_DESCENDANT_PATHS.set(0);
    let legacy = capture(std::slice::from_ref(&root), None, true, &policy, &stop)?;
    assert_eq!(
        anchor::LEGACY_DESCENDANT_PATHS.get(),
        2 * legacy.nodes.len()
    );
    anchor::LEGACY_DESCENDANT_PATHS.set(0);
    let counters = IoCounters::default();
    let rich = capture_index_mode(
        std::slice::from_ref(&root),
        Some(&legacy),
        false,
        CaptureMode::Metadata(MetadataCensus::WindowsSource),
        &policy,
        &stop,
        &counters,
    )?;
    assert_eq!(anchor::LEGACY_DESCENDANT_PATHS.get(), 0);
    assert_eq!(rich.identity()?, legacy.identity()?);
    assert_eq!(serde_json::to_value(&rich)?, serde_json::to_value(&legacy)?);
    assert_eq!(
        counters.value(),
        serde_json::json!({"bytesRead": 0, "filesHashed": 0, "fsWalks": 2, "metadataNodes": 48,
            "watchWalks": 0, "watchDirectories": 1, "watchFallbacks": 0})
    );
    let payload = rich
        .nodes
        .values()
        .filter(|node| node.path.ends_with("/payload"))
        .max_by_key(|node| node.path.len())
        .unwrap();
    let Some(NativeMetadata::Windows(WindowsMetadata {
        attributes,
        link_count,
        ..
    })) = &payload.metadata
    else {
        panic!("native Windows metadata must be recorded");
    };
    assert_eq!(*link_count, 1);
    assert_ne!(attributes & 1, 0);
    // Restore removability of this synthetic fixture on Windows.
    let mut permissions = fs::metadata(directory.join("payload"))?.permissions();
    permissions.set_readonly(false);
    fs::set_permissions(directory.join("payload"), permissions)?;
    Ok(())
}

#[test]
fn multiple_links_are_rejected_before_reading_tree_or_selected_payloads() -> Result<()> {
    let (_temp, mut root, policy) = fixture()?;
    let payload = root.path.join("payload");
    fs::write(&payload, b"synthetic fixture")?;
    fs::hard_link(&payload, root.path.with_file_name("outside-alias"))?;
    let stop = AtomicBool::new(false);
    for leaves in [None, Some(["payload".to_owned()].into_iter().collect())] {
        root.allowed_files = leaves;
        let counters = IoCounters::default();
        for mode in [
            CaptureMode::Metadata(MetadataCensus::WindowsSource),
            CaptureMode::Content,
        ] {
            let error = capture_index_mode(
                std::slice::from_ref(&root),
                None,
                true,
                mode,
                &policy,
                &stop,
                &counters,
            )
            .unwrap_err();
            assert!(
                error.is::<WindowsTreeOmission>()
                    || error.root_cause().to_string()
                        == "Windows source payload must have exactly one hard link",
                "{error:#}"
            );
        }
        assert_eq!(counters.bytes_read.load(Ordering::Relaxed), 0);
        assert_eq!(counters.files_hashed.load(Ordering::Relaxed), 0);
    }
    Ok(())
}

#[test]
fn independent_census_rejects_required_metadata_and_exact_namespace_mismatches() -> Result<()> {
    let (_temp, root, policy) = fixture()?;
    fs::write(root.path.join("first"), b"first")?;
    fs::write(root.path.join("second"), b"second")?;
    let stop = AtomicBool::new(false);
    let counters = IoCounters::default();
    let first = capture_index(
        std::slice::from_ref(&root),
        None,
        true,
        false,
        &policy,
        &stop,
        &counters,
    )?;
    let handle = PinnedRoot::open(&root)?;
    let verify = |before: &Snapshot| {
        verify_windows_metadata(
            before,
            &root,
            &handle,
            first.nodes.len(),
            &policy,
            &stop,
            &counters,
            MetadataCensus::WindowsSource,
        )
    };
    verify(&first)?;
    // Hold the portable FileStamp unchanged and challenge the richer compare.
    for change in [
        |metadata: &mut WindowsMetadata| metadata.link_count += 1,
        |metadata: &mut WindowsMetadata| metadata.attributes ^= 1,
    ] {
        let mut wrong = first.clone();
        let node = wrong
            .nodes
            .get_mut(&crate::file_id(&root.id, "first"))
            .unwrap();
        let Some(NativeMetadata::Windows(metadata)) = &mut node.metadata else {
            panic!("Windows metadata missing")
        };
        change(metadata);
        let error = verify(&wrong).unwrap_err();
        assert!(format!("{error:#}").contains("source native metadata changed"));
    }
    fs::rename(root.path.join("second"), root.path.join("unexpected"))?;
    assert!(format!("{:#}", verify(&first).unwrap_err()).contains("unexpected entry"));
    fs::remove_file(root.path.join("unexpected"))?;
    assert!(format!("{:#}", verify(&first).unwrap_err()).contains("missing entries"));
    Ok(())
}

#[test]
fn directory_links_are_compared_as_links_not_traversed() -> Result<()> {
    let (_temp, root, policy) = fixture()?;
    fs::create_dir(root.path.join("actual"))?;
    fs::write(root.path.join("actual/payload"), b"one real path")?;
    match std::os::windows::fs::symlink_dir("actual", root.path.join("link")) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(1314) => {
            eprintln!("directory symlink fixture skipped: Windows symlink privilege unavailable");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }
    finish_directory_setup(&root.path.join("actual"))?;
    finish_directory_setup(&root.path)?;
    let stop = AtomicBool::new(false);
    let counters = IoCounters::default();
    let mut before = capture_index(
        std::slice::from_ref(&root),
        None,
        true,
        false,
        &policy,
        &stop,
        &counters,
    )?;
    assert_eq!(before.nodes.len(), 3);
    let link = before
        .nodes
        .get_mut(&crate::file_id(&root.id, "link"))
        .unwrap()
        .link
        .as_mut()
        .unwrap();
    assert_eq!(link.target, "actual");
    assert_eq!(link.target_is_directory, Some(true));
    link.target = "different".into(); // Challenge target equality independently of FileStamp.
    let handle = PinnedRoot::open(&root)?;
    let error = verify_windows_metadata(
        &before,
        &root,
        &handle,
        before.nodes.len(),
        &policy,
        &stop,
        &counters,
        MetadataCensus::WindowsSource,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("source link changed"));
    Ok(())
}

#[test]
fn manual_metadata_scope_never_lists_siblings_and_rechecks_absence() -> Result<()> {
    let (_temp, mut root, policy) = fixture()?;
    fs::write(root.path.join("allowed"), b"selected fixture")?;
    fs::write(root.path.join("unselected"), b"outside scope")?;
    let _locked = fs::OpenOptions::new()
        .write(true)
        .share_mode(0)
        .open(root.path.join("unselected"))?;
    root.allowed_files = Some(["allowed".into(), "missing".into()].into_iter().collect());
    let stop = AtomicBool::new(false);
    let counters = IoCounters::default();
    anchor::LEGACY_DESCENDANT_PATHS.set(0);
    let first = capture_index(
        std::slice::from_ref(&root),
        None,
        true,
        false,
        &policy,
        &stop,
        &counters,
    )?;
    assert_eq!(anchor::LEGACY_DESCENDANT_PATHS.get(), 0);
    assert_eq!(first.nodes.len(), 1);
    assert_eq!(first.nodes.values().next().unwrap().path, "allowed");
    assert!(first.root_metadata.is_empty());
    assert!(first.root_stamps.is_empty());
    assert_eq!(counters.fs_walks.load(Ordering::Relaxed), 0);
    let handle = PinnedRoot::open(&root)?;
    fs::write(root.path.join("missing"), b"appeared after observation")?;
    let error = verify_windows_metadata(
        &first,
        &root,
        &handle,
        first.nodes.len(),
        &policy,
        &stop,
        &counters,
        MetadataCensus::WindowsSource,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("manual file appeared"));
    Ok(())
}
