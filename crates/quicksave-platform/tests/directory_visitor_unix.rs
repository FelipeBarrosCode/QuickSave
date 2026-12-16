// SPDX-License-Identifier: GPL-3.0-only
#![cfg(unix)]
use quicksave_platform::{EntryKind, SafeRoot, MAX_DEPTH};
use std::{
    fs,
    os::unix::{
        fs::{symlink, MetadataExt},
        net::UnixListener,
    },
};

#[test]
fn visitor_borrows_each_real_directory_before_listing_without_following_links() {
    let temp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(temp.path()).unwrap();
    fs::create_dir_all(path.join("nested/deeper")).unwrap();
    fs::write(path.join("nested/file"), b"isolated").unwrap();
    symlink("nested", path.join("alias")).unwrap();
    let root = SafeRoot::open(&path).unwrap();
    let mut visited = Vec::new();
    let entries = root
        .metadata_entries_with_directory_visitor(|relative, directory| {
            let held = directory.metadata()?;
            let named = fs::symlink_metadata(if relative.is_empty() {
                path.clone()
            } else {
                path.join(relative)
            })?;
            assert!(held.is_dir());
            assert_eq!((held.dev(), held.ino()), (named.dev(), named.ino()));
            visited.push(relative.to_owned());
            Ok(())
        })
        .unwrap();
    assert_eq!(visited, ["", "nested", "nested/deeper"]);
    assert_eq!(entries, root.metadata_entries().unwrap());
    assert!(entries
        .iter()
        .any(|entry| entry.relative_path == "alias" && entry.kind == EntryKind::Symlink));
}

#[test]
fn callback_error_precedes_invalid_children_and_never_returns_a_partial_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(temp.path()).unwrap();
    fs::create_dir(path.join("nested")).unwrap();
    // APFS rejects non-UTF8 names at creation. A socket is an unsupported
    // child on every Unix host and exercises the same enumeration ordering.
    let _socket = UnixListener::bind(path.join("nested/s")).unwrap();
    let root = SafeRoot::open(&path).unwrap();
    let error = root
        .metadata_entries_with_directory_visitor(|relative, _| {
            anyhow::ensure!(
                relative != "nested",
                "fixture visitor cancelled before enumeration"
            );
            Ok(())
        })
        .unwrap_err();
    assert!(error.to_string().contains("fixture visitor cancelled"));
    assert!(root.metadata_entries().is_err());
}

#[test]
fn ancestor_replacement_during_callback_cannot_redirect_the_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let path = base.join("approved");
    fs::create_dir(&path).unwrap();
    let root = SafeRoot::open(&path).unwrap();
    let mut calls = 0;
    assert!(root
        .metadata_entries_with_directory_visitor(|_, directory| {
            calls += 1;
            assert!(directory.metadata()?.is_dir());
            fs::rename(&path, base.join("old"))?;
            fs::create_dir(&path)?;
            fs::write(path.join("replacement"), b"not approved")?;
            Ok(())
        })
        .is_err());
    assert_eq!(calls, 1);
}

#[test]
fn visitor_keeps_existing_depth_bound() {
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let mut path = base.clone();
    for _ in 0..=MAX_DEPTH {
        path.push("d");
        fs::create_dir(&path).unwrap();
    }
    let root = SafeRoot::open(&base).unwrap();
    let mut calls = 0;
    assert!(root
        .metadata_entries_with_directory_visitor(|_, _| {
            calls += 1;
            Ok(())
        })
        .is_err());
    assert!(calls <= MAX_DEPTH + 1);
}
