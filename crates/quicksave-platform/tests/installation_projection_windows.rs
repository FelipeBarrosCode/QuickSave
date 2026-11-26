// SPDX-License-Identifier: GPL-3.0-only
#![cfg(windows)]

use anyhow::{ensure, Result};
use quicksave_platform::SafeRoot;
use std::{fs, os::windows::fs::MetadataExt, process::Command};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

#[test]
fn projects_exact_direct_regular_leaves_without_weakening_other_censuses() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let installation = temp.path().join("installation");
    let outside = temp.path().join("outside");
    fs::create_dir_all(installation.join("Nested.exe"))?;
    fs::create_dir(&outside)?;
    fs::write(installation.join("z-last.exe"), b"ordinary")?;
    fs::write(installation.join("Alpha.EXE"), b"ordinary")?;
    fs::write(installation.join("excluded.bin"), b"excluded by name")?;
    fs::write(installation.join("Nested.exe/child.exe"), b"not direct")?;
    fs::write(outside.join("target.exe"), b"not in this root")?;
    fs::hard_link(outside.join("target.exe"), installation.join("Hard.exe"))?;

    let junction = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J", "Junction.exe", r"..\outside"])
        .current_dir(&installation)
        .output()?;
    ensure!(
        junction.status.success(),
        "create isolated junction fixture: {} {}",
        String::from_utf8_lossy(&junction.stdout),
        String::from_utf8_lossy(&junction.stderr)
    );
    assert_ne!(
        fs::symlink_metadata(installation.join("Junction.exe"))?.file_attributes()
            & FILE_ATTRIBUTE_REPARSE_POINT,
        0
    );
    match std::os::windows::fs::symlink_file(
        r"..\outside\target.exe",
        installation.join("Symlink.exe"),
    ) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(1314) => {
            eprintln!("symlink fixture unavailable: {error}");
        }
        Err(error) => return Err(error.into()),
    }

    let root = SafeRoot::open(&installation)?;
    let expected = root.identity()?;
    let mut seen = Vec::new();
    assert_eq!(
        root.project_windows_installation_leaves(&expected, 2, |name| {
            seen.push(name.to_owned());
            name != "excluded.bin"
        })?,
        ["Alpha.EXE", "z-last.exe"]
    );
    assert_eq!(
        seen,
        ["Alpha.EXE", "Hard.exe", "excluded.bin", "z-last.exe"]
    );
    let overflow = root
        .project_windows_installation_leaves(&expected, 1, |name| name != "excluded.bin")
        .unwrap_err();
    assert!(overflow
        .to_string()
        .contains("installation leaf limit exceeded"));
    assert!(root.entries().is_err());
    assert!(root.metadata_entries().is_err());
    assert!(root.visit_windows_metadata(&expected, |_| Ok(())).is_err());
    assert!(root
        .overlaps_directory_identities(&SafeRoot::open(&outside)?)
        .is_err());
    Ok(())
}

#[test]
fn enforces_output_bounds_and_rejects_a_replacement_root() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let named = temp.path().join("installation");
    let moved = temp.path().join("moved");
    fs::create_dir(&named)?;
    fs::write(named.join("Only.exe"), b"fixture")?;
    let root = SafeRoot::open(&named)?;
    let expected = root.identity()?;
    assert!(root
        .project_windows_installation_leaves(&expected, 0, |_| false)?
        .is_empty());
    let overflow = root
        .project_windows_installation_leaves(&expected, 0, |_| true)
        .unwrap_err();
    assert!(overflow
        .to_string()
        .contains("installation leaf limit exceeded"));
    assert_eq!(
        root.project_windows_installation_leaves(&expected, 1, |_| true)?,
        ["Only.exe"]
    );
    assert!(fs::rename(&named, &moved).is_err());
    drop(root);
    fs::rename(&named, &moved)?;
    fs::create_dir(&named)?;
    fs::write(named.join("Only.exe"), b"replacement")?;
    let replacement = SafeRoot::open(&named)?;
    assert!(replacement
        .project_windows_installation_leaves(&expected, 1, |_| panic!(
            "unexpected root must not reach the name predicate"
        ))
        .is_err());
    Ok(())
}

#[test]
fn rejects_leaf_replacement_and_directory_changes_after_listing() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let leaf = temp.path().join("Leaf.exe");
    fs::write(&leaf, b"listed")?;
    let root = SafeRoot::open(temp.path())?;
    let expected = root.identity()?;
    let replaced = root
        .project_windows_installation_leaves(&expected, 1, |_| {
            fs::rename(&leaf, temp.path().join("moved")).unwrap();
            fs::write(&leaf, b"replacement").unwrap();
            true
        })
        .unwrap_err();
    assert!(replaced
        .to_string()
        .contains("native installation leaf was replaced"));

    let changed = root
        .project_windows_installation_leaves(&expected, 1, |name| {
            if name == "Leaf.exe" {
                fs::create_dir(temp.path().join("new-ignored-directory")).unwrap();
            }
            false
        })
        .unwrap_err();
    assert!(changed
        .to_string()
        .contains("directory changed during installation projection"));
    Ok(())
}

#[test]
fn validates_even_directory_names_that_will_not_be_opened() -> Result<()> {
    let temp = tempfile::tempdir()?;
    // Legal on NTFS (86 UTF-16 code units), but outside the SafeRoot byte limit.
    fs::create_dir(temp.path().join("界".repeat(86)))?;
    let root = SafeRoot::open(temp.path())?;
    let invalid = root
        .project_windows_installation_leaves(&root.identity()?, 0, |_| {
            panic!("directory must not reach the name predicate")
        })
        .unwrap_err();
    assert!(invalid
        .to_string()
        .contains("invalid native path component"));
    Ok(())
}
