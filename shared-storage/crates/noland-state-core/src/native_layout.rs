// SPDX-License-Identifier: GPL-3.0-only
//! Authenticated native root-layout contract. Call only after manifest AEAD
//! authentication. Source path hints never participate in mapping.
//! New code for the audited No Land e81238a7536aae201540956ce76981364fd36595 fork.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::{
    validate_native_component, validate_native_relative_path,
    validate_relative_symlink_target_within_root, validate_unix_relative_path,
    validate_windows_relative_path, validate_windows_relative_symlink_target_within_root,
    BundleManifest, LogicalRoot, LogicalRootMap, Result, StateError,
};

pub const NATIVE_ROOT_LAYOUTS_KEY: &str = "quicksave_native_root_layouts";
pub const MAX_NATIVE_LAYOUT_ROOTS: usize = 64;
pub const MAX_NATIVE_LAYOUT_BYTES: usize = 512 * 1024;

pub fn native_logical_root(app: &str, root: &str) -> LogicalRoot {
    LogicalRoot::NolandCustomRoot {
        id: crate::path_reconciliation::native_key(app, root),
    }
}

/// Original tracking root ID and relative path, never an absolute host path.
pub fn tracking_file_id(root: &str, relative: &str) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"QuickSave logical file v1\0");
    hash.update(&(root.len() as u64).to_le_bytes());
    hash.update(root.as_bytes());
    hash.update(relative.as_bytes());
    format!("file-{}", hash.finalize().to_hex())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeLayoutPlatform {
    Macos,
    Windows,
    Linux,
}

impl NativeLayoutPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
    pub fn is_current(self) -> bool {
        matches!(
            (self, std::env::consts::OS),
            (Self::Macos, "macos") | (Self::Windows, "windows") | (Self::Linux, "linux")
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLayoutRole {
    Installation,
    Save,
    Config,
    Runtime,
    Container,
    GroupContainer,
    Data,
    Manual,
    Installer,
}

impl NativeLayoutRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Installation => "installation",
            Self::Save => "save",
            Self::Config => "config",
            Self::Runtime => "runtime",
            Self::Container => "container",
            Self::GroupContainer => "group_container",
            Self::Data => "data",
            Self::Manual => "manual",
            Self::Installer => "installer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeLayoutSourceKind {
    Directory,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRootLayout {
    pub logical_root: String,
    pub root_id: String,
    pub role: NativeLayoutRole,
    pub source_kind: NativeLayoutSourceKind,
    pub leaf_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRootLayouts {
    pub version: u32,
    pub platform: NativeLayoutPlatform,
    pub app_id: String,
    pub software_instance_id: String,
    pub roots: Vec<NativeRootLayout>,
}

#[derive(Debug, Clone)]
pub struct NativeRestoreLayout {
    /// Native-private. Never expose source logical tokens/root IDs over IPC.
    pub roots: BTreeMap<String, PathBuf>,
    pub metadata: Option<NativeRootLayouts>,
}

/// Exact basename for the current native filesystem. Only Windows applies its
/// device/stream aliases. Normalization detects collisions; it never renames.
pub fn validate_native_layout_leaf(leaf: &str) -> Result<()> {
    validate_native_component(leaf)?;
    validate_layout_leaf_for(leaf, cfg!(windows))
}

fn validate_layout_leaf_for(leaf: &str, windows: bool) -> Result<()> {
    if windows {
        validate_windows_relative_path(leaf)?;
    } else {
        validate_unix_relative_path(leaf)?;
    }
    if leaf.contains('/')
        || (windows && leaf.starts_with(' '))
        || collision_key(leaf).starts_with(".quicksave-")
        || collision_key(leaf).starts_with(".noland-")
    {
        return Err(StateError::UnsafePath(
            "invalid native root layout basename".into(),
        ));
    }
    Ok(())
}

fn collision_key(text: &str) -> String {
    text.nfkc()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

fn canonical_logical(token: &str) -> Result<LogicalRoot> {
    let root = LogicalRoot::parse(token).ok_or_else(|| {
        StateError::Integrity("native root layout uses an unknown logical root".into())
    })?;
    if token.len() > 4096 || root.as_token() != token || token.chars().any(char::is_control) {
        return Err(StateError::Integrity(
            "noncanonical native root layout token".into(),
        ));
    }
    Ok(root)
}

fn selected_tokens(manifest: &BundleManifest) -> Result<BTreeSet<&str>> {
    let mut tokens = BTreeSet::new();
    for token in manifest
        .files
        .iter()
        .map(|file| file.logical_root.as_str())
        .chain(
            manifest
                .tombstones
                .iter()
                .map(|entry| entry.logical_root.as_str()),
        )
    {
        canonical_logical(token)?;
        tokens.insert(token);
        if tokens.len() > 128 {
            return Err(StateError::Integrity(
                "native restore logical-root bound exceeded".into(),
            ));
        }
    }
    // Full captures can authenticate an actually empty directory root without
    // inventing ManifestFile placeholders. A reduced exact-file selection does
    // not acquire those otherwise-unselected roots.
    if manifest.environment["quicksave_native_download"]["whole_bundle"].as_bool() != Some(false) {
        if let Some(captures) =
            manifest.environment["quicksave_native"]["full_scope"]["rootCaptures"].as_array()
        {
            if captures.len() > 128
                || manifest.environment["quicksave_native"]["full_scope"]["version"].as_u64()
                    != Some(1)
            {
                return Err(StateError::Integrity(
                    "native captured-root metadata bound exceeded".into(),
                ));
            }
            let mut captured_tokens = BTreeSet::new();
            for capture in captures {
                let token = capture["logicalRoot"].as_str().ok_or_else(|| {
                    StateError::Integrity("native root capture is missing its logical root".into())
                })?;
                let id = capture["id"]
                    .as_str()
                    .filter(|id| !id.is_empty() && id.len() <= 256)
                    .ok_or_else(|| {
                        StateError::Integrity("native root capture ID is invalid".into())
                    })?;
                let expected = native_logical_root(manifest.app.app_id.as_str(), id).as_token();
                canonical_logical(token)?;
                if expected != token || !captured_tokens.insert(token) {
                    return Err(StateError::Integrity(
                        "native captured-root identity is inconsistent or duplicated".into(),
                    ));
                }
                tokens.insert(token);
                if tokens.len() > 128 {
                    return Err(StateError::Integrity(
                        "native restore logical-root bound exceeded".into(),
                    ));
                }
            }
        }
    }
    Ok(tokens)
}

fn bounded_metadata(value: &serde_json::Value) -> Result<()> {
    struct Limit(usize);
    impl Write for Limit {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .filter(|n| *n <= MAX_NATIVE_LAYOUT_BYTES)
                .ok_or_else(|| {
                    std::io::Error::other("native root layout metadata bound exceeded")
                })?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(&mut Limit(0), value)?;
    Ok(())
}

/// Strict parse and exact selected-root coverage. A present-but-invalid layout
/// never falls through to a legacy/source-path-hint mapping.
pub fn native_root_layouts(manifest: &BundleManifest) -> Result<Option<NativeRootLayouts>> {
    if !manifest.environment.is_object() && !manifest.environment.is_null() {
        return Err(StateError::Integrity(
            "native manifest environment is not an object".into(),
        ));
    }
    let Some(value) = manifest.environment.get(NATIVE_ROOT_LAYOUTS_KEY) else {
        return Ok(None);
    };
    bounded_metadata(value)?;
    let mut layouts: NativeRootLayouts = serde_json::from_value(value.clone())
        .map_err(|_| StateError::Integrity("invalid authenticated native root layout".into()))?;
    if layouts.version != 1
        || layouts.app_id != manifest.app.app_id.as_str()
        || layouts.app_id.is_empty()
        || layouts.app_id.len() > 512
        || layouts.app_id.chars().any(char::is_control)
        || layouts.software_instance_id.is_empty()
        || layouts.software_instance_id.len() > 256
        || layouts.software_instance_id.chars().any(char::is_control)
        || layouts.roots.is_empty()
        || layouts.roots.len() > MAX_NATIVE_LAYOUT_ROOTS
        || manifest.environment["quicksave_native"]["software_instance_id"]
            .as_str()
            .is_some_and(|id| id != layouts.software_instance_id)
        || manifest.environment["quicksave_native"]["platform"]
            .as_str()
            .is_some_and(|platform| platform != layouts.platform.as_str())
    {
        return Err(StateError::Integrity(
            "native root layout identity/version/bounds mismatch".into(),
        ));
    }
    let mut roots = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for layout in &layouts.roots {
        canonical_logical(&layout.logical_root)?;
        // Parse authenticated source syntax without letting the destination OS
        // reinterpret a Unix basename as a Windows path/stream.
        validate_layout_leaf_for(
            &layout.leaf_name,
            layouts.platform == NativeLayoutPlatform::Windows,
        )?;
        if layout.root_id.is_empty()
            || layout.root_id.len() > 256
            || layout
                .root_id
                .chars()
                .any(|c| c.is_control() || "/\\\0".contains(c))
            || !roots.insert(layout.logical_root.as_str())
            || !ids.insert(layout.root_id.as_str())
        {
            return Err(StateError::Integrity(
                "duplicate or invalid native layout root identity".into(),
            ));
        }
        let expected_token = native_logical_root(&layouts.app_id, &layout.root_id).as_token();
        if layout.logical_root != expected_token {
            return Err(StateError::Integrity(
                "native layout does not match its original app/root identity".into(),
            ));
        }
        if layout.role == NativeLayoutRole::Installation
            && !manifest
                .files
                .iter()
                .any(|file| file.logical_root == layout.logical_root)
        {
            return Err(StateError::Integrity(
                "an empty installation root cannot become a placeholder application".into(),
            ));
        }
        if layout.source_kind == NativeLayoutSourceKind::File
            && (manifest
                .files
                .iter()
                .filter(|file| file.logical_root == layout.logical_root)
                .any(|file| file.relative_path != layout.leaf_name || file.file_type != "file")
                || manifest
                    .tombstones
                    .iter()
                    .filter(|entry| entry.logical_root == layout.logical_root)
                    .any(|entry| entry.relative_path != layout.leaf_name))
        {
            return Err(StateError::Integrity(
                "native single-file layout widened its captured leaf".into(),
            ));
        }
    }
    if roots != selected_tokens(manifest)? {
        return Err(StateError::Integrity(
            "native root layout omits or adds selected logical roots".into(),
        ));
    }
    drop(roots);
    drop(ids);
    layouts
        .roots
        .sort_by(|a, b| a.logical_root.cmp(&b.logical_root));
    Ok(Some(layouts))
}

/// Use only after `native_root_layouts` validated the ORIGINAL authenticated
/// manifest, and after native exact-key filtering. Preserve selected layout rows;
/// never invent roots from source_path_hint or a UI mapping.
pub fn project_native_root_layouts(manifest: &mut BundleManifest) -> Result<()> {
    let Some(value) = manifest.environment.get(NATIVE_ROOT_LAYOUTS_KEY) else {
        return Ok(());
    };
    bounded_metadata(value)?;
    let mut layouts: NativeRootLayouts = serde_json::from_value(value.clone())
        .map_err(|_| StateError::Integrity("invalid native layout selection projection".into()))?;
    let tokens = selected_tokens(manifest)?;
    layouts
        .roots
        .retain(|root| tokens.contains(root.logical_root.as_str()));
    drop(tokens);
    manifest.environment[NATIVE_ROOT_LAYOUTS_KEY] = serde_json::to_value(layouts)?;
    native_root_layouts(manifest)?;
    Ok(())
}

pub fn native_restore_layout(
    manifest: &BundleManifest,
    destination: &Path,
) -> Result<NativeRestoreLayout> {
    // No target PathBuf (nor RootScaffold write in callers) may precede this
    // complete, string-only target-name compatibility gate.
    validate_native_restore_names(manifest)?;
    if !destination.is_absolute()
        || destination
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        || destination
            .to_str()
            .is_none_or(|text| text.len() > 32768 || text.chars().any(char::is_control))
    {
        return Err(StateError::UnsafePath(
            "invalid selected native restore destination".into(),
        ));
    }
    let metadata = native_root_layouts(manifest)?;
    let roots = if let Some(layouts) = &metadata {
        native_root_layout_mappings(layouts, destination)?
    } else {
        let mut roots = BTreeMap::new();
        for token in selected_tokens(manifest)? {
            let hash = blake3::hash(token.as_bytes()).to_hex().to_string();
            roots.insert(
                token.to_owned(),
                destination.join(format!("root-{}", &hash[..16])),
            );
        }
        roots
    };
    validate_native_root_mappings(destination, &roots)?;
    Ok(NativeRestoreLayout { roots, metadata })
}

/// Read-only preflight of an already authenticated/projected native manifest.
/// This checks the actual target OS, independently of the source platform.
/// Run before scaffolding destination roots or joining any source filenames.
pub fn validate_native_restore_names(manifest: &BundleManifest) -> Result<()> {
    validate_restore_names_for(manifest, cfg!(windows))
}

/// Pure Windows target-name preflight, also callable on Unix for rejection
/// tests. Original manifest strings and cryptographic identities are unchanged.
pub fn validate_windows_restore_names(manifest: &BundleManifest) -> Result<()> {
    validate_restore_names_for(manifest, true)
}

fn validate_restore_names_for(manifest: &BundleManifest, windows: bool) -> Result<()> {
    if manifest
        .files
        .len()
        .saturating_add(manifest.tombstones.len())
        > 250_000
    {
        return Err(StateError::Invalid(
            "native restore exceeds its 250000-entry bound".into(),
        ));
    }
    for file in &manifest.files {
        if windows {
            validate_windows_relative_path(&file.relative_path)?;
        } else {
            validate_native_relative_path(&file.relative_path)?;
        }
        if file.file_type == "symlink" {
            let target = file
                .symlink_target
                .as_deref()
                .ok_or_else(|| StateError::Integrity("native symlink target missing".into()))?;
            if windows {
                validate_windows_relative_symlink_target_within_root(&file.relative_path, target)?;
            } else {
                validate_relative_symlink_target_within_root(&file.relative_path, target)?;
            }
        }
    }
    for entry in &manifest.tombstones {
        if windows {
            validate_windows_relative_path(&entry.relative_path)?;
        } else {
            validate_native_relative_path(&entry.relative_path)?;
        }
    }
    if let Some(layouts) = native_root_layouts(manifest)? {
        for root in &layouts.roots {
            validate_layout_leaf_for(&root.leaf_name, windows)?;
        }
    }
    Ok(())
}

/// Rebuilds the SAME deterministic frame when checking a device-MAC-bound
/// preview after restart. This does not authenticate a manifest or grant access.
pub fn native_root_layout_mappings(
    layouts: &NativeRootLayouts,
    destination: &Path,
) -> Result<BTreeMap<String, PathBuf>> {
    if layouts.version != 1 || layouts.roots.len() > MAX_NATIVE_LAYOUT_ROOTS {
        return Err(StateError::Integrity(
            "invalid native root-layout frame".into(),
        ));
    }
    let mut roots = BTreeMap::new();
    for layout in &layouts.roots {
        validate_native_layout_leaf(&layout.leaf_name)?;
        let mapped = if layout.role == NativeLayoutRole::Installation
            && layout.source_kind == NativeLayoutSourceKind::Directory
        {
            destination.join(&layout.leaf_name)
        } else {
            let mut hash = blake3::Hasher::new();
            hash.update(b"QuickSave native root placement v1\0");
            hash.update(&(layouts.software_instance_id.len() as u64).to_le_bytes());
            hash.update(layouts.software_instance_id.as_bytes());
            hash.update(layout.logical_root.as_bytes());
            let guard = hash.finalize().to_hex().to_string();
            let parent = destination
                .join(layout.role.as_str())
                .join(format!("root-{guard}"));
            match layout.source_kind {
                NativeLayoutSourceKind::Directory => parent.join(&layout.leaf_name),
                // Single-file capture entries already include the real leaf.
                NativeLayoutSourceKind::File => parent,
            }
        };
        if roots.insert(layout.logical_root.clone(), mapped).is_some() {
            return Err(StateError::Integrity(
                "duplicate native root-layout frame token".into(),
            ));
        }
    }
    validate_native_root_mappings(destination, &roots)?;
    Ok(roots)
}

/// The only redirectable roots are portable application data directories.
/// A picker outside the matching local scope remains an explicit export.
pub fn reconcile_native_layout(
    manifest: &BundleManifest,
    destination: &Path,
    layout: &NativeRestoreLayout,
    anchors: &crate::path_reconciliation::Anchors,
    mut knowledge: crate::path_reconciliation::PathKnowledge,
) -> Result<BTreeMap<String, String>> {
    use crate::path_reconciliation::{portable_paths, steam_id, Evidence};
    let mut placements = BTreeMap::new();
    let Some(frame) = &layout.metadata else {
        return Ok(placements);
    };
    let facts = portable_paths(manifest)?;
    for root in &frame.roots {
        if !root.portable_directory() {
            continue;
        }
        let token = &root.logical_root;
        if let Some(source) = facts.get(token) {
            if source.suffix.rsplit('/').next() != Some(root.leaf_name.as_str()) {
                return Err(StateError::Integrity(
                    "portable root disagrees with captured name".into(),
                ));
            }
            if let Some(path) = anchors.translate(steam_id(manifest), source) {
                knowledge.observe(token, path, Evidence::Portable)?;
            }
        }
        if let Some(target) = knowledge.resolve(token)? {
            if let Ok(relative) = target.strip_prefix(destination) {
                if relative.as_os_str().is_empty() {
                    continue;
                }
                let components = relative
                    .components()
                    .map(|component| {
                        component.as_os_str().to_str().ok_or_else(|| {
                            StateError::UnsafePath("invalid restore component".into())
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                placements.insert(token.clone(), components.join("/"));
            }
        }
    }
    Ok(placements)
}

impl NativeRootLayout {
    pub fn portable_directory(&self) -> bool {
        self.source_kind == NativeLayoutSourceKind::Directory
            && matches!(
                self.role,
                NativeLayoutRole::Save | NativeLayoutRole::Config | NativeLayoutRole::Data
            )
    }
}

/// Rebuild only from frozen device-authenticated choices, never from a fresh
/// discovery snapshot during execution, journal replay or retry.
pub fn placed_root_mappings(
    frame: &NativeRootLayouts,
    destination: &Path,
    placements: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut roots = native_root_layout_mappings(frame, destination)?;
    for (token, relative) in placements {
        if !frame
            .roots
            .iter()
            .any(|root| &root.logical_root == token && root.portable_directory())
        {
            return Err(StateError::Integrity(
                "unapproved restore placement role".into(),
            ));
        }
        roots.insert(
            token.clone(),
            crate::join_native_relative(destination, relative)?,
        );
    }
    validate_native_root_mappings(destination, &roots)?;
    Ok(roots)
}

pub fn validate_native_root_mappings(
    destination: &Path,
    roots: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    if roots.len() > 128 {
        return Err(StateError::Integrity(
            "native mapping root bound exceeded".into(),
        ));
    }
    let mut destinations = Vec::new();
    for (token, path) in roots {
        canonical_logical(token)?;
        let relative = path.strip_prefix(destination).map_err(|_| {
            StateError::UnsafePath("native logical mapping escapes selected destination".into())
        })?;
        if relative.as_os_str().is_empty() {
            return Err(StateError::UnsafePath(
                "native mapping cannot overwrite its selected parent".into(),
            ));
        }
        let mut components = Vec::new();
        for component in relative.components() {
            let Component::Normal(leaf) = component else {
                return Err(StateError::UnsafePath(
                    "noncanonical native root mapping".into(),
                ));
            };
            let leaf = leaf
                .to_str()
                .ok_or_else(|| StateError::UnsafePath("non-UTF8 native mapping".into()))?;
            validate_native_layout_leaf(leaf)?;
            components.push(collision_key(leaf));
        }
        if destinations.iter().any(|prior: &Vec<String>| {
            prior.starts_with(&components) || components.starts_with(prior)
        }) {
            return Err(StateError::Conflict(
                "native installation/root leaf collision or nested root overlap".into(),
            ));
        }
        destinations.push(components);
    }
    Ok(())
}

/// Exact typed adapter for both native preview and the original pack pipeline.
pub fn logical_root_map(mappings: &BTreeMap<String, PathBuf>) -> Result<LogicalRootMap> {
    let mut roots = LogicalRootMap::default();
    for (token, mapped) in mappings {
        let mapped = mapped.clone();
        match canonical_logical(token)? {
            LogicalRoot::Home => roots.home = Some(mapped),
            LogicalRoot::XdgConfigHome => roots.xdg_config_home = Some(mapped),
            LogicalRoot::XdgDataHome => roots.xdg_data_home = Some(mapped),
            LogicalRoot::XdgCacheHome => roots.xdg_cache_home = Some(mapped),
            LogicalRoot::Documents => roots.documents = Some(mapped),
            LogicalRoot::Downloads => roots.downloads = Some(mapped),
            LogicalRoot::Games => roots.games = Some(mapped),
            LogicalRoot::SteamRoot => roots.steam_root = Some(mapped),
            LogicalRoot::SteamUserdata => roots.steam_userdata = Some(mapped),
            LogicalRoot::SteamLibrary { id } => {
                roots.steam_libraries.insert(id, mapped);
            }
            LogicalRoot::ProtonPrefix { steam_app_id } => {
                roots.proton_prefixes.insert(steam_app_id, mapped);
            }
            LogicalRoot::WinePrefix { id } => {
                roots.wine_prefixes.insert(id, mapped);
            }
            LogicalRoot::BottlesPrefix { id } => {
                roots.bottles_prefixes.insert(id, mapped);
            }
            LogicalRoot::AppInstallRoot { app_id } => {
                roots.app_install_roots.insert(app_id.0, mapped);
            }
            LogicalRoot::NolandCustomRoot { id } => {
                roots.custom_roots.insert(id, mapped);
            }
        }
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppId, BackupMode, ManifestApp, ManifestFile, ManifestSource};
    use serde_json::json;

    fn token(root: &str) -> String {
        format!(
            "$NOLAND_CUSTOM_ROOT:quicksave-v1-{}-{}",
            hex::encode(b"quicksave:layout-fixture"),
            hex::encode(root)
        )
    }

    fn manifest() -> BundleManifest {
        let mut manifest = BundleManifest::new(
            ManifestApp {
                app_id: AppId("quicksave:layout-fixture".into()),
                display_name: "Display name is not a package basename".into(),
                aliases: vec![],
                desktop_entry_id: None,
                steam_app_id: None,
                launcher: None,
                canonical_executable: Some(PathBuf::from("/original/not-authority")),
                icon_path: None,
            },
            ManifestSource {
                instance_id: uuid::Uuid::new_v4(),
                image_id: "isolated".into(),
                captured_at: chrono::Utc::now(),
            },
            BackupMode::CompleteApplication,
        );
        manifest.files = ["installation","saves"].iter().map(|root|
            serde_json::from_value::<ManifestFile>(json!({
                "logical_root":token(root),"relative_path":"captured.dat","file_type":"file",
                "size":0,"file_hash":format!("blake3:{}",blake3::hash(b"").to_hex()),
                "source_path_hint":"/absolute/source/is/not/authority",
                "persistence_class":"PERSISTENT_STATE","semantic_role":"USER_STATE","association_confidence":1.0,
            })).unwrap()).collect();
        manifest.environment[NATIVE_ROOT_LAYOUTS_KEY] = json!({
            "version":1,"platform":"macos","app_id":manifest.app.app_id.as_str(),
            "software_instance_id":"synthetic-instance","roots":[
                {"logical_root":token("installation"),"root_id":"installation","role":"installation",
                    "source_kind":"directory","leaf_name":"Actual Application.app"},
                {"logical_root":token("saves"),"root_id":"saves","role":"save",
                    "source_kind":"directory","leaf_name":"Original Saves"},
            ],
        });
        manifest
    }

    #[test]
    fn exact_basename_and_role_guard_mapping_never_uses_source_absolute_hints() {
        let manifest = manifest();
        let destination = std::env::temp_dir().join("layout-mapping-only-no-fs-access");
        let layout = native_restore_layout(&manifest, &destination).unwrap();
        assert_eq!(
            layout.roots[&token("installation")],
            destination.join("Actual Application.app")
        );
        assert!(layout.roots[&token("saves")].starts_with(destination.join("save")));
        assert!(layout
            .roots
            .values()
            .all(|path| path.starts_with(&destination)));
        let typed = logical_root_map(&layout.roots).unwrap();
        assert_eq!(
            typed
                .resolve(&LogicalRoot::parse(&token("installation")).unwrap())
                .unwrap(),
            destination.join("Actual Application.app")
        );
    }

    #[test]
    fn invalid_layout_never_falls_back_or_accepts_missing_roots_or_leaf_aliases() {
        let base = manifest();
        let destination = std::env::temp_dir().join("layout-pure-validation");
        for leaf in [
            ".",
            "..",
            "../outside",
            "/absolute",
            "bad/leaf",
            "nul\0byte",
            ".quicksave-reserved",
            ".noland-reserved",
        ] {
            let mut manifest = base.clone();
            manifest.environment[NATIVE_ROOT_LAYOUTS_KEY]["roots"][0]["leaf_name"] = json!(leaf);
            assert!(
                native_restore_layout(&manifest, &destination).is_err(),
                "{leaf}"
            );
        }
        let mut missing = base.clone();
        missing.environment[NATIVE_ROOT_LAYOUTS_KEY]["roots"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(native_restore_layout(&missing, &destination).is_err());
        let mut injected = base.clone();
        injected.environment[NATIVE_ROOT_LAYOUTS_KEY]["roots"][0]["source_path"] =
            json!("/outside");
        assert!(native_restore_layout(&injected, &destination).is_err());
        let mut collision = base;
        collision.environment[NATIVE_ROOT_LAYOUTS_KEY]["roots"][1]["role"] = json!("installation");
        collision.environment[NATIVE_ROOT_LAYOUTS_KEY]["roots"][1]["leaf_name"] =
            json!("ACTUAL APPLICATION.APP");
        assert!(native_restore_layout(&collision, &destination).is_err());
    }

    #[test]
    fn unix_source_layout_parse_is_distinct_from_windows_target_compatibility() {
        let mut manifest = manifest();
        let leaf = r"Actual:Application\literal.app";
        manifest.environment[NATIVE_ROOT_LAYOUTS_KEY]["roots"][0]["leaf_name"] = json!(leaf);
        let original = serde_json::to_vec(&manifest).unwrap();
        let layout = native_root_layouts(&manifest).unwrap().unwrap();
        assert_eq!(
            layout
                .roots
                .iter()
                .find(|root| root.root_id == "installation")
                .unwrap()
                .leaf_name,
            leaf
        );
        assert!(validate_windows_restore_names(&manifest).is_err());
        assert_eq!(serde_json::to_vec(&manifest).unwrap(), original);
        #[cfg(unix)]
        {
            let destination = std::env::temp_dir().join("native-exact-layout-no-io");
            let mapped = native_restore_layout(&manifest, &destination).unwrap();
            assert_eq!(mapped.roots[&token("installation")], destination.join(leaf));
        }
        manifest.environment[NATIVE_ROOT_LAYOUTS_KEY]["platform"] = json!("windows");
        assert!(
            native_root_layouts(&manifest).is_err(),
            "Windows source names remain strict too"
        );
    }

    #[test]
    fn windows_preflight_checks_entries_deletions_link_names_and_targets_without_rewriting() {
        let base = manifest();
        validate_windows_restore_names(&base).unwrap();
        for path in [
            r"a\b",
            "state:version",
            r"C:\absolute",
            "C:relative",
            r"\\server\share",
            "dir/../escape",
            "/absolute",
            "dir/NUL.txt",
            "dir/trailing.",
            "dir/ｃｏｎ",
        ] {
            for deletion in [false, true] {
                let mut manifest = base.clone();
                if deletion {
                    manifest.tombstones.push(crate::ManifestTombstone {
                        logical_root: token("saves"),
                        relative_path: path.into(),
                        reason: "pure target-name rejection fixture".into(),
                    });
                } else {
                    manifest.files[1].relative_path = path.into();
                }
                let original = serde_json::to_vec(&manifest).unwrap();
                assert!(validate_windows_restore_names(&manifest).is_err(), "{path}");
                assert_eq!(serde_json::to_vec(&manifest).unwrap(), original);
            }
        }
        for (name, target) in [
            (r"link\literal", "safe"),
            ("link:literal", "safe"),
            ("link", "stream:ads"),
            ("dir/link", r"../a\b"),
            ("link", r"\\server\share"),
            ("dir/link", "child/../escape"),
        ] {
            let mut manifest = base.clone();
            manifest.files[1].file_type = "symlink".into();
            manifest.files[1].relative_path = name.into();
            manifest.files[1].symlink_target = Some(target.into());
            assert!(
                validate_windows_restore_names(&manifest).is_err(),
                "{name} -> {target}"
            );
        }
    }

    #[test]
    fn native_selection_projects_only_validated_root_rows_and_legacy_remains_files_only() {
        let mut manifest = manifest();
        native_root_layouts(&manifest).unwrap();
        let destination = std::env::temp_dir().join("layout-selection-only");
        let before = native_restore_layout(&manifest, &destination).unwrap();
        manifest
            .files
            .retain(|file| file.logical_root == token("installation"));
        project_native_root_layouts(&mut manifest).unwrap();
        let selected = native_restore_layout(&manifest, &destination).unwrap();
        assert_eq!(selected.roots.len(), 1);
        assert_eq!(
            selected.roots[&token("installation")],
            before.roots[&token("installation")]
        );
        manifest
            .environment
            .as_object_mut()
            .unwrap()
            .remove(NATIVE_ROOT_LAYOUTS_KEY);
        let legacy = native_restore_layout(&manifest, &destination).unwrap();
        assert!(legacy.metadata.is_none());
        assert!(legacy.roots[&token("installation")]
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("root-"));
    }
}
