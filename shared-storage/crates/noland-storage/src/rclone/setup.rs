// SPDX-License-Identifier: GPL-3.0-only
use super::{
    parse_listing, ControlOutput, ListedObject, RcloneFailure, RcloneStorage, RemoteErrorClass,
    RemoteKey,
};
use noland_rclone_adapter::ProviderKind;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
pub struct DestinationSetupOptions<'a> {
    /// Explicitly saved, consent-bound fields, not defaults inferred from the transfer config.
    pub region: Option<&'a str>,
    pub gcs_project_number: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationSetupError {
    InvalidScope,
    Revoked,
    Listing(RemoteErrorClass),
    Unverified,
    RegionRequired,
    ProjectNumberRequired,
    UnsupportedCreation,
    Mkdir,
}

use DestinationSetupError as Setup;
type Result<T> = std::result::Result<T, Setup>;
type Authority<'a> = &'a (dyn Fn() -> bool + Sync);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Destination<'a> {
    Folder { path: &'a str, absolute: bool },
    ObjectStore { base: &'a str },
}

#[derive(Clone, Copy)]
pub(super) enum RootListing {
    DirectoryNames,
    ConnectionInventory,
}

impl<'a> Destination<'a> {
    fn parse(kind: ProviderKind, root: &'a str) -> Result<Self> {
        let absolute = kind == ProviderKind::Sftp && root.starts_with('/');
        let path = if absolute { &root[1..] } else { root };
        if kind == ProviderKind::Local
            || path.len() > 4096
            || path.split('/').count() > 32
            || path.split('/').any(|part| {
                part.trim().is_empty()
                    || matches!(part, "." | "..")
                    || part.contains('\\')
                    || part.chars().any(char::is_control)
            })
        {
            return Err(Setup::InvalidScope);
        }
        if kind.uses_bucket_root() {
            let base = path.split('/').next().ok_or(Setup::InvalidScope)?;
            if !base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            {
                return Err(Setup::InvalidScope);
            }
            return Ok(Self::ObjectStore { base });
        }
        Ok(Self::Folder { path, absolute })
    }
}

impl RcloneStorage {
    fn guarded_destination(&self, authorized: Authority<'_>) -> Result<Destination<'_>> {
        require_authority(authorized)?;
        if self.credential_handoff.is_none()
            || self.renewable_r2()
            || !crate::native_runtime::enabled()
            || self.backend_type != self.provider_kind.backend_type()
            || self.remote.is_empty()
            || !self
                .remote
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(Setup::InvalidScope);
        }
        if self.verified_drive_root
            && self.provider_kind == ProviderKind::GoogleDrive
            && self.root.is_empty()
        {
            return Ok(Destination::Folder {
                path: "",
                absolute: false,
            });
        }
        Destination::parse(self.provider_kind, &self.root)
    }

    /// Verify the real destination, or create only the missing components of the exact
    /// approved folder path, or the exact bucket/container. Never mkdir an object prefix.
    pub async fn ensure_approved_destination(
        &self,
        options: DestinationSetupOptions<'_>,
        authorized: Authority<'_>,
    ) -> Result<()> {
        let destination = self.guarded_destination(authorized)?;
        self.ensure_setup_destination(destination, options, authorized)
            .await
    }

    async fn ensure_setup_destination(
        &self,
        destination: Destination<'_>,
        options: DestinationSetupOptions<'_>,
        authorized: Authority<'_>,
    ) -> Result<()> {
        match destination {
            Destination::Folder { path, absolute } => {
                self.ensure_setup_folder(path, absolute, authorized).await
            }
            Destination::ObjectStore { base } => {
                // No Land probes the saved prefix first; restricted credentials
                // need not list the bucket root when that prefix is accessible.
                if self.root != base {
                    match self
                        .setup_inventory(self.root_remote(), false, authorized)
                        .await
                    {
                        Ok(_) => return Ok(()),
                        Err(Setup::Listing(RemoteErrorClass::NotFound)) => {}
                        Err(error) => return Err(error),
                    }
                }
                if self.object_store_present(base, authorized).await? {
                    return Ok(());
                }
                let overrides = object_creation_overrides(self.provider_kind, options)?;
                self.mkdir_setup(format!("{}{overrides}:{base}", self.remote), authorized)
                    .await?;
                // Some backends turn a denied or already-existing create into success.
                // Read back with the original no-create configuration.
                if !self.object_store_present(base, authorized).await? {
                    return Err(Setup::Mkdir);
                }
                Ok(())
            }
        }
    }

    async fn ensure_setup_folder(
        &self,
        path: &str,
        absolute: bool,
        authorized: Authority<'_>,
    ) -> Result<()> {
        // Native adaptation of No Land's prepare_shared_storage_destination.sh
        // (cc405b1b8cb5b40e6bc18337f446015ba2d02624): test the full
        // destination, create it on typed absence, then list it once.
        let target = format!("{}:{}{path}", self.remote, if absolute { "/" } else { "" });
        match self
            .setup_inventory(target.clone(), false, authorized)
            .await
        {
            Ok(_) => Ok(()),
            Err(Setup::Listing(RemoteErrorClass::NotFound)) => {
                self.mkdir_setup(target.clone(), authorized).await?;
                self.setup_inventory(target, false, authorized)
                    .await
                    .map(|_| ())
            }
            Err(error) => Err(error),
        }
    }

    async fn object_store_present(&self, base: &str, authorized: Authority<'_>) -> Result<bool> {
        // ListObjects on exactly the bucket/container (never on the prefix)
        // distinguishes rclone's DirNotFound from an empty virtual prefix.
        match self
            .setup_inventory(format!("{}:{base}", self.remote), false, authorized)
            .await
        {
            Ok(_) => Ok(true),
            Err(Setup::Listing(RemoteErrorClass::NotFound)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// `None` is a typed directory absence at the exact virtual prefix, corroborated
    /// by a successful listing of the exact bucket/container in the same session.
    /// It is not repository or object-write evidence: callers must still authenticate
    /// any existing catalog and perform their normal inventory/admission checks.
    pub(super) async fn list_configured_root(
        &self,
        listing: RootListing,
        deadline: Option<Duration>,
    ) -> std::result::Result<Option<String>, RcloneFailure> {
        let virtual_base = match Destination::parse(self.provider_kind, &self.root) {
            Ok(Destination::ObjectStore { base }) if base != self.root => Some(base),
            _ => None,
        };
        let args = match listing {
            RootListing::DirectoryNames => vec!["lsd".into(), self.root_remote()],
            RootListing::ConnectionInventory => inventory_args(self.root_remote(), false, false),
        };
        let output_mode = match listing {
            RootListing::ConnectionInventory => ControlOutput::ExactInventory,
            RootListing::DirectoryNames if !self.provider_kind.uses_bucket_root() => {
                ControlOutput::General
            }
            _ => ControlOutput::Directory,
        };
        match self
            .run_classified_with_deadline(args, deadline, None, output_mode)
            .await
        {
            Ok((output, _)) => Ok(Some(output)),
            // A FastStore grant cannot corroborate absence outside its prefix.
            Err(err) if self.renewable_r2() => Err(err),
            Err(err) => {
                let Some(base) = virtual_base.filter(|_| err.class == RemoteErrorClass::NotFound)
                else {
                    return Err(err);
                };
                // No creation overrides here. A failed bucket listing cannot turn a
                // missing, denied, or indeterminate bucket into an empty prefix.
                let (output, _) = self
                    .run_classified_with_deadline(
                        inventory_args(format!("{}:{base}", self.remote), false, false),
                        Some(self.control_timeout),
                        None,
                        if matches!(output_mode, ControlOutput::ExactInventory) {
                            output_mode
                        } else {
                            ControlOutput::Directory
                        },
                    )
                    .await?;
                let malformed_base = || RcloneFailure {
                    class: RemoteErrorClass::Permanent,
                    message: "exact bucket or container inventory is malformed or inconsistent"
                        .into(),
                };
                if matches!(output_mode, ControlOutput::ExactInventory) {
                    let entries = parse_listing(&RemoteKey::new(""), &output)
                        .map_err(|_| malformed_base())?;
                    let suffix = &self.root[base.len() + 1..];
                    let (first, deeper) = suffix.split_once('/').unwrap_or((suffix, ""));
                    if entries.iter().any(|entry| {
                        let path = entry.key.as_str();
                        // A nonrecursive base listing cannot prove absence of a
                        // deeper suffix, but must not contradict the typed miss.
                        path.contains('/')
                            || (path.eq_ignore_ascii_case(first)
                                && (deeper.is_empty() || !entry.is_prefix))
                    }) {
                        return Err(malformed_base());
                    }
                } else {
                    serde_json::from_str::<Vec<ListedObject>>(&output)
                        .map_err(|_| malformed_base())?;
                }
                Ok(None)
            }
        }
    }

    async fn setup_inventory(
        &self,
        path: String,
        recursive: bool,
        authorized: Authority<'_>,
    ) -> Result<Vec<ListedObject>> {
        self.setup_inventory_with_options(path, recursive, false, authorized)
            .await
    }

    async fn setup_inventory_with_options(
        &self,
        path: String,
        recursive: bool,
        sftp_parent: bool,
        authorized: Authority<'_>,
    ) -> Result<Vec<ListedObject>> {
        require_authority(authorized)?;
        let inventory = self
            .run_classified_with_deadline(
                inventory_args(path, recursive, sftp_parent),
                Some(self.control_timeout),
                None,
                ControlOutput::Directory,
            )
            .await;
        require_authority(authorized)?;
        let (output, _) = inventory.map_err(|err| Setup::Listing(err.class))?;
        serde_json::from_str(&output).map_err(|_| Setup::Unverified)
    }

    async fn mkdir_setup(&self, destination: String, authorized: Authority<'_>) -> Result<()> {
        require_authority(authorized)?;
        let args = vec![
            "mkdir".into(),
            "--retries=1".into(),
            "--low-level-retries=1".into(),
            "--".into(),
            destination,
        ];
        let result = self
            .run_classified_with_deadline(
                args,
                Some(self.control_timeout),
                Some(authorized),
                ControlOutput::General,
            )
            .await;
        require_authority(authorized)?;
        result.map(|_| ()).map_err(|_| Setup::Mkdir)
    }
}

fn inventory_args(path: String, recursive: bool, sftp_parent: bool) -> Vec<String> {
    let mut args = vec![
        "lsjson".into(),
        "--no-modtime".into(),
        "--no-mimetype".into(),
    ];
    if recursive {
        args.push("-R".into());
    }
    if sftp_parent {
        // A symlink must never establish a safe ancestor. The separate exact
        // listing still has to report DirNotFound for creation of the leaf.
        args.push("--sftp-skip-links".into());
    }
    args.extend(["--".into(), path]);
    args
}

fn require_authority(check: Authority<'_>) -> Result<()> {
    if check() {
        Ok(())
    } else {
        Err(Setup::Revoked)
    }
}

fn object_creation_overrides(
    kind: ProviderKind,
    options: DestinationSetupOptions<'_>,
) -> Result<String> {
    let region = || {
        options
            .region
            .filter(|region| {
                !region.is_empty()
                    && region.len() <= 63
                    && !region.starts_with('-')
                    && !region.ends_with('-')
                    && region
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .ok_or(Setup::RegionRequired)
    };
    // The inline config is accepted only by this mkdir command for remote:base.
    // Unlike global backend flags it takes precedence over the named config section.
    // No credentials are moved into argv, and no read/upload session is rewritten.
    let s3 = ",no_check_bucket=false,directory_markers=false,use_already_exists=true";
    match kind {
        ProviderKind::AmazonS3 => {
            let region = region()?;
            if region == "us-east-1" {
                // The S3 API there can reset an existing bucket's ACL on CreateBucket.
                // rclone mkdir cannot atomically assert absence against a concurrent creator.
                return Err(Setup::UnsupportedCreation);
            }
            Ok(format!("{s3},location_constraint={region}"))
        }
        ProviderKind::Wasabi => Ok(format!("{s3},location_constraint={}", region()?)),
        // Spaces uses its region-specific endpoint; R2 uses the approved account endpoint and auto.
        ProviderKind::DigitalOceanSpaces | ProviderKind::GenericS3 => {
            region()?;
            Ok(s3.into())
        }
        ProviderKind::CloudflareR2 => Ok(s3.into()),
        ProviderKind::BackblazeB2 => Ok(String::new()),
        ProviderKind::GoogleCloudStorage => {
            let project = options
                .gcs_project_number
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 32
                        && value.bytes().all(|b| b.is_ascii_digit())
                })
                .ok_or(Setup::ProjectNumberRequired)?;
            Ok(format!(
                ",no_check_bucket=false,directory_markers=false,project_number={project}"
            ))
        }
        ProviderKind::AzureBlob => Ok(",no_check_container=false".into()),
        _ => Err(Setup::UnsupportedCreation),
    }
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod setup_tests;
