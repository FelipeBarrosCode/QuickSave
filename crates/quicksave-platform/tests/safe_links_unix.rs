// SPDX-License-Identifier: GPL-3.0-only
#![cfg(any(target_os = "macos", target_os = "linux"))]

use anyhow::Result;
use quicksave_platform::{EntryKind, SafeRoot};
use std::{fs, os::unix::fs::symlink};

fn isolated() -> tempfile::TempDir {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let preferred = base.join("opencode");
    tempfile::Builder::new()
        .prefix("quicksave-links-")
        .tempdir_in(if preferred.is_dir() { preferred } else { base })
        .unwrap()
}

#[test]
fn framework_current_and_binary_links_are_metadata_not_traversal() -> Result<()> {
    let temp = isolated();
    fs::create_dir_all(temp.path().join("Bundle.framework/Versions/A/Resources"))?;
    fs::write(
        temp.path().join("Bundle.framework/Versions/A/Binary"),
        b"binary",
    )?;
    symlink("A", temp.path().join("Bundle.framework/Versions/Current"))?;
    symlink(
        "Versions/Current/Binary",
        temp.path().join("Bundle.framework/Binary"),
    )?;
    symlink(
        "Versions/Current/Resources",
        temp.path().join("Bundle.framework/Resources"),
    )?;
    let root = SafeRoot::open(temp.path())?;
    let entries = root.metadata_entries()?;
    assert_eq!(entries, root.metadata_entries()?);
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == EntryKind::Symlink)
            .count(),
        3
    );
    assert!(!entries.iter().any(|e| e.relative_path.contains("Current/")));
    assert!(root.entries().is_err());
    assert!(root.read_file("Bundle.framework/Binary").is_err());
    Ok(())
}

#[test]
fn internal_parent_link_is_preserved_exactly() -> Result<()> {
    let temp = isolated();
    fs::create_dir(temp.path().join("Resources"))?;
    fs::create_dir(temp.path().join("Contents"))?;
    let root = SafeRoot::open(temp.path())?;
    let stamp = root.create_new_relative_symlink("Contents/Resources", "../Resources", None)?;
    assert_eq!(stamp.target, "../Resources");
    root.verify_link("Contents/Resources", &stamp)?;
    assert_eq!(
        fs::read_link(temp.path().join("Contents/Resources"))?.to_str(),
        Some("../Resources")
    );
    Ok(())
}

#[test]
fn dangling_internal_link_does_not_require_target_access() -> Result<()> {
    let temp = isolated();
    symlink("not-created", temp.path().join("link"))?;
    let root = SafeRoot::open(temp.path())?;
    assert_eq!(root.read_link("link")?.target, "not-created");
    assert_eq!(root.metadata_entries()?.len(), 1);
    Ok(())
}

#[test]
fn absolute_target_is_rejected_without_reading_it() -> Result<()> {
    let temp = isolated();
    symlink("/not-accessed", temp.path().join("link"))?;
    let root = SafeRoot::open(temp.path())?;
    assert!(root.metadata_entries().is_err());
    assert!(root.read_link("link").is_err());
    Ok(())
}

#[test]
fn escaping_parent_target_is_rejected() -> Result<()> {
    let temp = isolated();
    symlink("../outside", temp.path().join("link"))?;
    assert!(SafeRoot::open(temp.path())?.metadata_entries().is_err());
    Ok(())
}

#[test]
fn nested_escape_is_rejected_before_creation() -> Result<()> {
    let temp = isolated();
    fs::create_dir(temp.path().join("nested"))?;
    let root = SafeRoot::open(temp.path())?;
    assert!(root
        .create_new_relative_symlink("nested/link", "../../outside", None)
        .is_err());
    assert!(fs::symlink_metadata(temp.path().join("nested/link")).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reviewed_linux_link_matches_exact_text_without_relaxing_strict_apis() -> Result<()> {
    let temp = isolated();
    let install = temp.path().join("usr/lib/example");
    let program = install.join("program");
    let config = temp.path().join("usr/share/example/config");
    fs::create_dir_all(&program)?;
    fs::create_dir_all(config.parent().unwrap())?;
    fs::write(&config, b"fixture")?;
    let relative_target = "../../../share/example/config";
    symlink(relative_target, program.join("relative"))?;
    symlink(&config, program.join("absolute"))?;

    let root = SafeRoot::open(&install)?;
    for name in ["program/relative", "program/absolute"] {
        assert!(root.matches_reviewed_linux_link(name, &config)?);
        assert!(root.read_link(name).is_err());
        assert!(root.read_file(name).is_err());
    }
    assert!(root.entries().is_err());
    assert!(root.metadata_entries().is_err());
    for target in [relative_target, config.to_str().unwrap()] {
        assert!(root
            .create_new_relative_symlink("program/new", target, None)
            .is_err());
    }
    assert!(fs::symlink_metadata(program.join("new")).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reviewed_linux_link_does_not_normalize_either_spelling() -> Result<()> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

    let temp = isolated();
    let install = temp.path().join("install");
    let expected = temp.path().join("share/config");
    fs::create_dir(&install)?;
    let root = SafeRoot::open(&install)?;
    let absolute = expected.to_str().unwrap();
    for (index, target) in [
        "../share/other".into(),
        "./../share/config".into(),
        "../install/../share/config".into(),
        "../share/./config".into(),
        "../share//config".into(),
        "../share/config/".into(),
        format!("/{absolute}"),
        format!("{absolute}/"),
        format!("{}/share/./config", temp.path().display()),
        format!("{}/other/../share/config", temp.path().display()),
    ]
    .into_iter()
    .enumerate()
    {
        let leaf = format!("link-{index}");
        symlink(&target, install.join(&leaf))?;
        assert!(
            !root.matches_reviewed_linux_link(&leaf, &expected)?,
            "{target}"
        );
    }
    let non_utf8 = Path::new(OsStr::from_bytes(b"../share/config\xff"));
    symlink(non_utf8, install.join("non-utf8"))?;
    assert!(!root.matches_reviewed_linux_link("non-utf8", &expected)?);

    symlink(&expected, install.join("valid"))?;
    for invalid in [
        "share/config".into(),
        format!("/{absolute}"),
        format!("{absolute}/"),
        format!("{absolute}\0"),
        format!("{absolute}\n"),
        format!("{}/share//config", temp.path().display()),
        format!("{}/share/./config", temp.path().display()),
        format!("{}/other/../share/config", temp.path().display()),
    ] {
        assert!(root
            .matches_reviewed_linux_link("valid", Path::new(&invalid))
            .is_err());
    }
    assert!(root
        .matches_reviewed_linux_link("valid", Path::new(OsStr::from_bytes(b"/bad\xff")))
        .is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reviewed_linux_link_can_match_dangling_text_but_requires_a_symlink() -> Result<()> {
    let temp = isolated();
    let install = temp.path().join("install");
    fs::create_dir(&install)?;
    symlink("../missing/target", install.join("link"))?;
    symlink(".", install.join("here"))?;
    symlink("..", install.join("above"))?;
    fs::write(install.join("regular"), b"not a link")?;
    let root = SafeRoot::open(&install)?;
    let missing = temp.path().join("missing/target");
    assert!(!missing.exists());
    assert!(root.matches_reviewed_linux_link("link", &missing)?);
    assert!(root.matches_reviewed_linux_link("here", &install)?);
    assert!(root.matches_reviewed_linux_link("above", temp.path())?);
    assert!(root
        .matches_reviewed_linux_link("regular", &missing)
        .is_err());
    assert!(root
        .matches_reviewed_linux_link("not-there", &missing)
        .is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reviewed_linux_link_refuses_linked_parents_and_replaced_roots() -> Result<()> {
    let temp = isolated();
    let install = temp.path().join("install");
    let expected = temp.path().join("target");
    fs::create_dir_all(install.join("real"))?;
    symlink("real", install.join("alias"))?;
    symlink("../../target", install.join("real/link"))?;
    let root = SafeRoot::open(&install)?;
    assert!(root.matches_reviewed_linux_link("real/link", &expected)?);
    assert!(root
        .matches_reviewed_linux_link("alias/link", &expected)
        .is_err());

    fs::rename(&install, temp.path().join("old"))?;
    fs::create_dir_all(install.join("real"))?;
    symlink("../../target", install.join("real/link"))?;
    assert!(root
        .matches_reviewed_linux_link("real/link", &expected)
        .is_err());
    Ok(())
}

#[test]
fn windows_looking_targets_remain_literal_relative_unix_names() -> Result<()> {
    let temp = isolated();
    let root = SafeRoot::open(temp.path())?;
    for (index, target) in [
        r"C:\outside",
        "C:outside",
        r"\??\C:\outside",
        r"\\server\share",
        "file:stream",
        r"\\?\GLOBALROOT\Device",
    ]
    .into_iter()
    .enumerate()
    {
        let path = format!("link-{index}");
        let link = root.create_new_relative_symlink(&path, target, None)?;
        assert_eq!(link.target, target);
        assert_eq!(root.read_link(&path)?, link);
        assert!(
            root.read_file(&path).is_err(),
            "links are never payload-read authority"
        );
    }
    assert_eq!(root.metadata_entries()?.len(), 6);
    Ok(())
}

#[test]
fn nul_empty_and_ambiguous_targets_are_rejected() -> Result<()> {
    let temp = isolated();
    let root = SafeRoot::open(temp.path())?;
    for target in ["", "nul\0text", "a//b", "a/"] {
        assert!(root
            .create_new_relative_symlink("link", target, None)
            .is_err());
    }
    Ok(())
}

#[test]
fn symlink_parent_never_redirects_creation() -> Result<()> {
    let temp = isolated();
    fs::create_dir(temp.path().join("real"))?;
    symlink("real", temp.path().join("alias"))?;
    let root = SafeRoot::open(temp.path())?;
    assert!(root
        .create_new_relative_symlink("alias/link", "../real", None)
        .is_err());
    assert!(!temp.path().join("real/link").exists());
    Ok(())
}

#[test]
fn existing_symlink_is_never_replaced() -> Result<()> {
    let temp = isolated();
    symlink("original", temp.path().join("link"))?;
    let root = SafeRoot::open(temp.path())?;
    assert!(root
        .create_new_relative_symlink("link", "replacement", None)
        .is_err());
    assert_eq!(
        fs::read_link(temp.path().join("link"))?.to_str(),
        Some("original")
    );
    Ok(())
}

#[test]
fn existing_file_and_directory_are_never_replaced() -> Result<()> {
    let temp = isolated();
    fs::write(temp.path().join("file"), b"keep")?;
    fs::create_dir(temp.path().join("directory"))?;
    let root = SafeRoot::open(temp.path())?;
    for name in ["file", "directory"] {
        assert!(root
            .create_new_relative_symlink(name, "target", None)
            .is_err());
    }
    assert_eq!(fs::read(temp.path().join("file"))?, b"keep");
    assert!(temp.path().join("directory").is_dir());
    Ok(())
}

#[test]
fn read_link_never_opens_regular_file_data() -> Result<()> {
    let temp = isolated();
    fs::write(temp.path().join("file"), b"not-link")?;
    assert!(SafeRoot::open(temp.path())?.read_link("file").is_err());
    Ok(())
}

#[test]
fn replacing_link_invalidates_native_link_stamp() -> Result<()> {
    let temp = isolated();
    symlink("first", temp.path().join("link"))?;
    let root = SafeRoot::open(temp.path())?;
    let stamp = root.read_link("link")?;
    fs::remove_file(temp.path().join("link"))?;
    symlink("other", temp.path().join("link"))?;
    assert!(root.verify_link("link", &stamp).is_err());
    Ok(())
}

#[test]
fn replacing_root_invalidates_link_observations() -> Result<()> {
    let temp = isolated();
    fs::create_dir(temp.path().join("root"))?;
    symlink("inside", temp.path().join("root/link"))?;
    let root = SafeRoot::open(&temp.path().join("root"))?;
    fs::rename(temp.path().join("root"), temp.path().join("old"))?;
    fs::create_dir(temp.path().join("root"))?;
    assert!(root.read_link("link").is_err());
    assert!(root.metadata_entries().is_err());
    assert!(root
        .create_new_relative_symlink("new", "inside", None)
        .is_err());
    Ok(())
}

#[test]
fn cycles_are_observed_once_without_following() -> Result<()> {
    let temp = isolated();
    symlink("b", temp.path().join("a"))?;
    symlink("a", temp.path().join("b"))?;
    symlink(".", temp.path().join("self"))?;
    let entries = SafeRoot::open(temp.path())?.metadata_entries()?;
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().all(|e| e.kind == EntryKind::Symlink));
    Ok(())
}

#[test]
fn overlap_and_alias_checks_do_not_follow_confined_links() -> Result<()> {
    let temp = isolated();
    fs::create_dir(temp.path().join("left"))?;
    fs::create_dir(temp.path().join("right"))?;
    fs::write(temp.path().join("left/key"), b"key")?;
    symlink("missing", temp.path().join("left/link"))?;
    let left = SafeRoot::open(&temp.path().join("left"))?;
    let right = SafeRoot::open(&temp.path().join("right"))?;
    assert!(!left.overlaps(&right)?);
    let (_, stamp) = left.read_file("key")?;
    assert!(left.contains_file_identity(&stamp)?);
    Ok(())
}
