// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use ProviderKind::*;

const FOLDERS: [ProviderKind; 6] = [GoogleDrive, MicrosoftOneDrive, Dropbox, Box, Sftp, Webdav];
const OBJECT_STORES: [ProviderKind; 8] = [
    AmazonS3,
    CloudflareR2,
    Wasabi,
    DigitalOceanSpaces,
    GenericS3,
    BackblazeB2,
    GoogleCloudStorage,
    AzureBlob,
];
const OPTIONS: DestinationSetupOptions<'static> = DestinationSetupOptions {
    region: Some("eu-west-1"),
    gcs_project_number: Some("12345678"),
};

#[test]
fn every_provider_has_one_exact_destination_and_backend_creation_policy() {
    for kind in FOLDERS {
        assert_eq!(
            Destination::parse(kind, "parent/QuickSave").unwrap(),
            Destination::Folder {
                path: "parent/QuickSave",
                absolute: false
            }
        );
        assert_eq!(
            object_creation_overrides(kind, OPTIONS),
            Err(Setup::UnsupportedCreation)
        );
    }
    assert_eq!(
        Destination::parse(Sftp, "/parent/QuickSave").unwrap(),
        Destination::Folder {
            path: "parent/QuickSave",
            absolute: true
        }
    );
    for kind in OBJECT_STORES {
        for root in ["bucket", "bucket/only/this/prefix"] {
            assert_eq!(
                Destination::parse(kind, root).unwrap(),
                Destination::ObjectStore { base: "bucket" }
            );
        }
        let overrides = object_creation_overrides(kind, OPTIONS).unwrap();
        match kind {
            AmazonS3 | Wasabi => assert!(overrides.ends_with(",location_constraint=eu-west-1")),
            CloudflareR2 | DigitalOceanSpaces | GenericS3 => {
                assert!(overrides.starts_with(",no_check_bucket=false,"))
            }
            GoogleCloudStorage => assert_eq!(
                overrides,
                ",no_check_bucket=false,directory_markers=false,project_number=12345678"
            ),
            AzureBlob => assert_eq!(overrides, ",no_check_container=false"),
            BackblazeB2 => assert!(overrides.is_empty()),
            _ => unreachable!(),
        }
    }
    for root in [
        "",
        "/",
        "parent//child",
        "a/../b",
        "folder/.",
        "a\\b",
        "foo/ ",
        "has\nline",
    ] {
        for kind in FOLDERS.into_iter().chain(OBJECT_STORES) {
            assert_eq!(Destination::parse(kind, root), Err(Setup::InvalidScope));
        }
    }
    assert_eq!(
        Destination::parse(Local, "fixture"),
        Err(Setup::InvalidScope)
    );
    for kind in [AmazonS3, Wasabi, DigitalOceanSpaces, GenericS3] {
        assert_eq!(
            object_creation_overrides(kind, DestinationSetupOptions::default()),
            Err(Setup::RegionRequired)
        );
    }
    assert_eq!(
        object_creation_overrides(
            AmazonS3,
            DestinationSetupOptions {
                region: Some("us-east-1"),
                ..OPTIONS
            }
        ),
        Err(Setup::UnsupportedCreation)
    );
    for project in [
        None,
        Some(""),
        Some("project-id"),
        Some("12,anonymous=true"),
    ] {
        assert_eq!(
            object_creation_overrides(
                GoogleCloudStorage,
                DestinationSetupOptions {
                    gcs_project_number: project,
                    ..OPTIONS
                }
            ),
            Err(Setup::ProjectNumberRequired)
        );
    }
}

#[test]
fn setup_fixed_directory_parser_rejects_files_foreign_entries_and_duplicates() {
    let dir = |name: &str| ListedObject {
        path: name.into(),
        size: -1,
        is_dir: true,
    };
    let file = |name: &str| ListedObject {
        path: name.into(),
        size: 0,
        is_dir: false,
    };
    assert_eq!(exact_folder(&[], "QuickSave"), Ok(false));
    assert_eq!(exact_folder(&[dir("QuickSave")], "QuickSave"), Ok(true));
    for inventory in [
        vec![dir("QUICKSAVE")],
        vec![file("QuickSave")],
        vec![dir("QuickSave"), dir("QuickSave")],
    ] {
        assert_eq!(
            exact_folder(&inventory, "QuickSave"),
            Err(Setup::Unverified)
        );
    }
    assert_eq!(
        empty_setup_directories(&[dir("packs")], false).unwrap(),
        ["catalog", "bundles", "checkpoints", "instances"]
    );
    assert_eq!(
        empty_setup_directories(&[], true).unwrap(),
        Vec::<&str>::new()
    );
    for inventory in [
        vec![dir("packs"), dir("packs")],
        vec![file("packs")],
        vec![dir("unrelated")],
        vec![dir("packs"), file("packs/foreign")],
        vec![file("not-a-repository-object")],
    ] {
        for is_object in [false, true] {
            assert_eq!(
                empty_setup_directories(&inventory, is_object),
                Err(Setup::Nonempty)
            );
        }
    }
}

#[cfg(unix)]
mod commands {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("quicksave-setup-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&dir).unwrap();
            let helper = dir.join("fake-rclone");
            fs::write(&helper, r#"#!/bin/sh
base=${0%/*}
if [ "$1" = --config ]; then
  saved_flag=''
  while IFS= read -r line; do
    case "$line" in 'no_check_container = true') saved_flag=yes;; esac
  done < "$2"
  [ "$saved_flag" = yes ] || exit 99
  shift 2
fi
verb=$1
last=''
for arg do last=$arg; done
printf '%s %s\n' "$verb" "$last" >> "$base/calls"
IFS= read -r mode < "$base/mode"
case "$mode" in
  connect_*)
    [ "$verb" = lsjson ] || exit 99
    case "$*" in
      'lsjson --no-modtime --no-mimetype -R -- fixture:bucket'|'lsjson --no-modtime --no-mimetype -R -- fixture:bucket/virtual/prefix'|'lsjson --no-modtime --no-mimetype -- fixture:bucket') ;;
      *) printf 'unexpected fixture arguments\n' >&2; exit 1;;
    esac;;
esac
case "$verb:$mode" in
  mkdir:cannot_create) exit 1;;
  mkdir:no_effect) exit 0;;
  mkdir:scaffold) : > "$base/${last##*/}.dir"; exit 0;;
  mkdir:nested)
    case "$last" in
      fixture:parent|fixture:/parent) : > "$base/parent.dir";;
      fixture:parent/QuickSave|fixture:/parent/QuickSave)
        [ -f "$base/parent.dir" ] || exit 99
        : > "$base/QuickSave.dir";;
      *) exit 99;;
    esac
    exit 0;;
  mkdir:*) : > "$base/created"; exit 0;;
esac
case "$verb" in lsjson|lsd) ;; *) exit 99;; esac
case "$mode:$last" in
  connect_empty:fixture:bucket) printf '[]\n'; exit 0;;
  connect_payload:fixture:bucket)
    printf '[{"Path":"packs","Size":-1,"IsDir":true},{"Path":"packs/orphan.pack","Size":1,"IsDir":false},{"Path":"foreign","Size":8,"IsDir":false}]\n'; exit 0;;
  connect_ambiguous:fixture:bucket/virtual/prefix) printf 'HTTP 404 not found\n' >&2; exit 1;;
  connect_partial:fixture:bucket/virtual/prefix)
    printf '[{"Path":"packs/orphan","Size":1,"IsDir":false}\n'; exit 3;;
  connect_base_conflict:fixture:bucket) printf '[{"Path":"virtual","Size":0,"IsDir":false}]\n'; exit 0;;
  connect_base_conflict:fixture:bucket/virtual/prefix) printf '[\n'; exit 3;;
  connect_success_denied:fixture:bucket) printf '[]\n'; printf 'permission denied\n' >&2; exit 0;;
  connect_invalid_utf8:fixture:bucket) printf '[{"Path":"\377","Size":1,"IsDir":false}]\n'; exit 0;;
  connect_duplicate:fixture:bucket) printf '[{"Path":"packs","Size":-1,"IsDir":true},{"Path":"packs","Size":-1,"IsDir":true}]\n'; exit 0;;
  connect_unsafe:fixture:bucket) printf '[{"Path":"packs/../foreign","Size":1,"IsDir":false}]\n'; exit 0;;
  connect_stdout_limit:fixture:bucket) exec dd if=/dev/zero bs=1048576 count=65 2>/dev/null;;
  connect_stderr_limit:fixture:bucket/virtual/prefix)
    printf 'permission denied\n' >&2
    dd if=/dev/zero bs=1024 count=17 1>&2 2>/dev/null
    exit 3;;
  connect_timeout:fixture:bucket) exec sleep 30;;
  virtual_absent:fixture:bucket|virtual_prefix_denied:fixture:bucket|virtual_prefix_unknown:fixture:bucket|virtual_missing_file:fixture:bucket)
    printf '[{"Path":"other-prefix","Size":-1,"IsDir":true}]\n'; exit 0;;
  virtual_base_denied:fixture:bucket) printf 'permission denied\n' >&2; exit 3;;
  virtual_base_unknown:fixture:bucket) printf 'unknown provider error\n' >&2; exit 1;;
  virtual_base_malformed:fixture:bucket) printf '{}\n'; exit 0;;
  virtual_prefix_denied:fixture:bucket/virtual/prefix) printf 'permission denied\n' >&2; exit 3;;
  virtual_prefix_unknown:fixture:bucket/virtual/prefix) printf 'unknown provider error\n' >&2; exit 1;;
  virtual_missing_file:fixture:bucket/virtual/prefix) printf 'object not found\n' >&2; exit 4;;
  virtual_payload:fixture:bucket/virtual/prefix)
    if [ "$verb" = lsjson ]; then printf '[{"Path":"foreign","Size":7,"IsDir":false}]\n'; fi
    exit 0;;
esac
if [ "$last" = 'fixture:' ] || [ "$last" = 'fixture:/' ]; then
  case "$mode" in
    ambiguous) printf '[{"Path":"QuickSave","Size":-1,"IsDir":true},{"Path":"QuickSave","Size":-1,"IsDir":true}]\n';;
    denied_account) printf 'permission denied\n' >&2; exit 1;;
    nested) if [ -f "$base/parent.dir" ]; then printf '[{"Path":"parent","Size":-1,"IsDir":true}]\n'; else printf '[]\n'; fi;;
    folder|no_effect) if [ -f "$base/created" ]; then printf '[{"Path":"QuickSave","Size":-1,"IsDir":true}]\n'; else printf '[]\n'; fi;;
    *) printf '[]\n';;
  esac
  exit 0
fi
case "$mode:$last" in
  nested:fixture:parent|nested:fixture:/parent)
    if [ -f "$base/parent.dir" ]; then
      if [ -f "$base/QuickSave.dir" ]; then printf '[{"Path":"QuickSave","Size":-1,"IsDir":true}]\n'; else printf '[]\n'; fi
      exit 0
    fi;;
  nested:fixture:parent/QuickSave|nested:fixture:/parent/QuickSave)
    if [ -f "$base/QuickSave.dir" ]; then printf '[]\n'; exit 0; fi;;
  nested_denied:fixture:parent/QuickSave) printf 'permission denied\n' >&2; exit 1;;
  nested_hidden:fixture:parent/QuickSave) printf '[]\n'; exit 0;;
esac
case "$mode" in
  scaffold)
    printf '['
    comma=''
    for dir in packs catalog bundles checkpoints instances; do
      if [ "$dir" = packs ] || [ -f "$base/$dir.dir" ]; then
        printf '%s{"Path":"%s","Size":-1,"IsDir":true}' "$comma" "$dir"
        comma=','
      fi
    done
    printf ']\n'; exit 0;;
  foreign) printf '[{"Path":"not-a-repository-object","Size":0,"IsDir":false}]\n'; exit 0;;
  unknown) printf 'HTTP 404 not found\n' >&2; exit 1;;
  denied) printf 'permission denied\n' >&2; exit 3;;
  missing_file) printf 'object not found\n' >&2; exit 4;;
  malformed) printf 'not JSON\n'; exit 0;;
  exists) printf '[]\n'; exit 0;;
esac
if [ -f "$base/created" ]; then printf '[]\n'; exit 0; fi
printf 'Failed to lsjson: directory not found\n' >&2
exit 3
"#).unwrap();
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn reset(&self, mode: &str) {
            fs::write(self.0.join("mode"), format!("{mode}\n")).unwrap();
            for name in ["calls", "created", "parent.dir", "QuickSave.dir"] {
                let _ = fs::remove_file(self.0.join(name));
            }
        }

        fn guarded_azure(
            &self,
            root: &str,
            mode: &str,
        ) -> (RcloneStorage, crate::EphemeralSessionGuard) {
            self.reset(mode);
            let session = crate::EphemeralRcloneSession {
                operation_id: "fixture-prefix-setup".into(),
                provider: "azure_blob".into(),
                backend_type: "azureblob".into(),
                remote_name: "fixture".into(),
                root: root.into(),
                config_ini: "[fixture]\ntype = azureblob\naccount = fixture\nkey = synthetic\nno_check_container = true\n".into(),
                expires_at_unix: 0,
                upload_concurrency: None,
            };
            let (config, guard) =
                crate::write_guarded_ephemeral_session(&self.0.join("run"), &session).unwrap();
            let mut storage = RcloneStorage::try_from_session(&session, &config).unwrap();
            storage.native_scratch = Some(config.parent().unwrap().to_path_buf());
            storage.control_executable = Some(self.0.join("fake-rclone"));
            (storage, guard)
        }

        fn setup(&self, kind: ProviderKind, root: &str, mode: &str) -> RcloneStorage {
            self.reset(mode);
            let mut storage = RcloneStorage::new("fixture", root);
            storage.provider_kind = kind;
            storage.control_executable = Some(self.0.join("fake-rclone"));
            storage
        }

        fn calls(&self) -> String {
            fs::read_to_string(self.0.join("calls")).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn applies_scoped_mkdir_for_all_kinds_and_rechecks_afterward() {
        let fixture = Fixture::new();
        for kind in FOLDERS.into_iter().chain(OBJECT_STORES) {
            let root = if kind.uses_bucket_root() {
                "bucket/virtual/prefix"
            } else {
                "QuickSave"
            };
            let storage = fixture.setup(
                kind,
                root,
                if kind.uses_bucket_root() {
                    "bucket"
                } else {
                    "folder"
                },
            );
            let destination = Destination::parse(kind, root).unwrap();
            storage
                .ensure_setup_destination(destination, OPTIONS, &|| true)
                .await
                .unwrap();
            let calls = fixture.calls();
            let writes = calls
                .lines()
                .filter(|line| line.starts_with("mkdir "))
                .collect::<Vec<_>>();
            if kind.uses_bucket_root() {
                let inline = object_creation_overrides(kind, OPTIONS).unwrap();
                let expected = format!("mkdir fixture{inline}:bucket");
                assert_eq!(writes, [expected.as_str()]);
                assert!(calls.starts_with("lsjson fixture:bucket\n"));
                assert!(calls.ends_with("lsjson fixture:bucket\n"));
                assert!(!calls.contains("virtual/prefix"));
            } else {
                assert_eq!(writes, ["mkdir fixture:QuickSave"]);
                assert!(calls.starts_with("lsjson fixture:\nlsjson fixture:QuickSave\n"));
                assert!(calls.ends_with("lsjson fixture:\nlsjson fixture:QuickSave\n"));
            }
        }
    }

    #[tokio::test]
    async fn unknown_denied_ambiguous_or_missing_file_are_not_absence() {
        let fixture = Fixture::new();
        for (kind, root, mode, expected) in [
            (GoogleDrive, "QuickSave", "ambiguous", Setup::Unverified),
            (
                GoogleDrive,
                "parent/QuickSave",
                "nested_denied",
                Setup::Listing(RemoteErrorClass::Authentication),
            ),
            (
                GoogleDrive,
                "parent/QuickSave",
                "nested_hidden",
                Setup::Unverified,
            ),
            (
                Webdav,
                "QuickSave",
                "unknown",
                Setup::Listing(RemoteErrorClass::Permanent),
            ),
            (
                Box,
                "QuickSave",
                "denied",
                Setup::Listing(RemoteErrorClass::Authentication),
            ),
            (
                Dropbox,
                "QuickSave",
                "missing_file",
                Setup::Listing(RemoteErrorClass::Permanent),
            ),
            (Sftp, "/QuickSave", "malformed", Setup::Unverified),
            (
                BackblazeB2,
                "bucket/virtual",
                "denied_account",
                Setup::Listing(RemoteErrorClass::Authentication),
            ),
            (
                GenericS3,
                "bucket/virtual",
                "denied_account",
                Setup::Listing(RemoteErrorClass::Authentication),
            ),
            (
                GoogleCloudStorage,
                "bucket/prefix",
                "bucket",
                Setup::ProjectNumberRequired,
            ),
        ] {
            let storage = fixture.setup(kind, root, mode);
            assert_eq!(
                storage
                    .ensure_setup_destination(
                        Destination::parse(kind, root).unwrap(),
                        DestinationSetupOptions::default(),
                        &|| true
                    )
                    .await,
                Err(expected)
            );
            assert!(!fixture.calls().contains("mkdir "));
        }
    }

    #[tokio::test]
    async fn exact_nested_folder_creates_and_rechecks_only_approved_missing_components() {
        let fixture = Fixture::new();
        for kind in FOLDERS {
            let (root, parent) = if kind == Sftp {
                ("/parent/QuickSave", "/parent")
            } else {
                ("parent/QuickSave", "parent")
            };
            let storage = fixture.setup(kind, root, "nested");
            let destination = Destination::parse(kind, root).unwrap();
            storage
                .ensure_setup_destination(destination, OPTIONS, &|| true)
                .await
                .unwrap();
            let calls = fixture.calls();
            let expected = [
                format!("mkdir fixture:{parent}"),
                format!("mkdir fixture:{root}"),
            ];
            assert_eq!(
                calls
                    .lines()
                    .filter(|line| line.starts_with("mkdir "))
                    .collect::<Vec<_>>(),
                expected.each_ref().map(String::as_str)
            );
            assert!(calls.find(&format!("lsjson fixture:{root}\n")) < calls.find(&expected[0]));
            assert!(calls.ends_with(&format!("lsjson fixture:{parent}\nlsjson fixture:{root}\n")));
            storage
                .ensure_setup_destination(destination, OPTIONS, &|| true)
                .await
                .unwrap();
            assert_eq!(
                fixture
                    .calls()
                    .lines()
                    .filter(|line| line.starts_with("mkdir "))
                    .count(),
                2
            );
        }
    }

    #[tokio::test]
    async fn scaffold_creates_only_missing_fixed_children_and_will_not_touch_foreign_entries() {
        let fixture = Fixture::new();
        let root = "QuickSave";
        let destination = Destination::parse(GoogleDrive, root).unwrap();
        let storage = fixture.setup(GoogleDrive, root, "scaffold");
        assert!(storage
            .prepare_empty_destination(destination, &|| true)
            .await
            .unwrap());
        let calls = fixture.calls();
        assert_eq!(
            calls
                .lines()
                .filter(|line| line.starts_with("mkdir "))
                .collect::<Vec<_>>(),
            [
                "mkdir fixture:QuickSave/catalog",
                "mkdir fixture:QuickSave/bundles",
                "mkdir fixture:QuickSave/checkpoints",
                "mkdir fixture:QuickSave/instances"
            ],
        );
        assert!(!storage
            .prepare_empty_destination(destination, &|| true)
            .await
            .unwrap());
        let storage = fixture.setup(GoogleDrive, root, "foreign");
        assert_eq!(
            storage
                .prepare_empty_destination(destination, &|| true)
                .await,
            Err(Setup::Nonempty)
        );
        assert_eq!(fixture.calls(), "lsjson fixture:QuickSave\n");
    }

    #[tokio::test]
    async fn typed_virtual_prefix_absence_requires_a_readable_exact_base_without_mkdir() {
        use crate::SharedStorageProvider;
        use noland_state_core::StateError;

        let fixture = Fixture::new();
        let root = "bucket/virtual/prefix";
        let destination = Destination::parse(AzureBlob, root).unwrap();
        for (mode, expected, base_checked) in [
            ("virtual_absent", None, true),
            (
                "virtual_base_missing",
                Some(RemoteErrorClass::NotFound),
                true,
            ),
            (
                "virtual_base_denied",
                Some(RemoteErrorClass::Authentication),
                true,
            ),
            (
                "virtual_base_unknown",
                Some(RemoteErrorClass::Permanent),
                true,
            ),
            (
                "virtual_base_malformed",
                Some(RemoteErrorClass::Permanent),
                true,
            ),
            (
                "virtual_prefix_denied",
                Some(RemoteErrorClass::Authentication),
                false,
            ),
            (
                "virtual_prefix_unknown",
                Some(RemoteErrorClass::Permanent),
                false,
            ),
            (
                "virtual_missing_file",
                Some(RemoteErrorClass::Permanent),
                false,
            ),
        ] {
            let (storage, guard) = fixture.guarded_azure(root, mode);
            let health = storage.health_check().await.unwrap();
            let admission = storage.ensure_root().await;
            let setup = storage
                .prepare_empty_destination(destination, &|| true)
                .await;
            if let Some(class) = expected {
                assert!(!health.ok, "{mode}");
                assert!(health.detail.contains(&format!("({class:?})")), "{mode}");
                if class == RemoteErrorClass::NotFound {
                    assert!(matches!(admission, Err(StateError::NotFound(_))), "{mode}");
                } else {
                    assert!(
                        admission
                            .unwrap_err()
                            .to_string()
                            .contains(&format!("({class:?})")),
                        "{mode}"
                    );
                }
                assert_eq!(setup, Err(Setup::Listing(class)), "{mode}");
            } else {
                assert!(health.ok);
                assert!(admission.is_ok());
                assert_eq!(setup, Ok(false));
            }
            let base = if base_checked {
                "lsjson fixture:bucket\n"
            } else {
                ""
            };
            assert_eq!(fixture.calls(), format!("lsd fixture:{root}\n{base}lsd fixture:{root}\n{base}lsjson fixture:{root}\n{base}"), "{mode}");
            assert_eq!(storage.operation_metrics().remote_mkdir_calls, 0);
            guard.finish().unwrap();
        }
    }

    #[tokio::test]
    async fn present_prefix_inventory_is_not_replaced_and_base_only_absence_has_no_fallback() {
        use crate::SharedStorageProvider;

        let fixture = Fixture::new();
        let root = "bucket/virtual/prefix";
        let (storage, guard) = fixture.guarded_azure(root, "virtual_payload");
        assert!(storage.health_check().await.unwrap().ok);
        assert_eq!(
            storage
                .prepare_empty_destination(Destination::parse(AzureBlob, root).unwrap(), &|| true)
                .await,
            Err(Setup::Nonempty)
        );
        assert_eq!(
            fixture.calls(),
            format!("lsd fixture:{root}\nlsjson fixture:{root}\n")
        );
        guard.finish().unwrap();

        let (storage, guard) = fixture.guarded_azure("bucket", "virtual_base_missing");
        assert!(!storage.health_check().await.unwrap().ok);
        assert!(storage.ensure_root().await.is_err());
        assert_eq!(fixture.calls(), "lsd fixture:bucket\nlsd fixture:bucket\n");
        guard.finish().unwrap();
    }

    #[tokio::test]
    async fn connect_inventory_lists_the_exact_backblaze_root_once() {
        use crate::SharedStorageProvider;

        let fixture = Fixture::new();
        for (mode, expected) in [
            ("connect_empty", vec![]),
            (
                "connect_payload",
                vec![("packs", true), ("packs/orphan.pack", false), ("foreign", false)],
            ),
        ] {
            let storage = fixture.setup(BackblazeB2, "bucket", mode);
            let entries = storage.list_prefix(&RemoteKey::new("")).await.unwrap();
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| (entry.key.as_str(), entry.is_prefix))
                    .collect::<Vec<_>>(),
                expected,
            );
            assert_eq!(fixture.calls(), "lsjson fixture:bucket\n");
            let metrics = storage.operation_metrics();
            assert_eq!(metrics.rclone_invocations, 1);
            assert_eq!(metrics.remote_mkdir_calls, 0);
        }
    }

    #[tokio::test]
    async fn connect_inventory_corroborates_only_typed_absence_at_the_exact_base() {
        use crate::SharedStorageProvider;

        let fixture = Fixture::new();
        let prefix = "bucket/virtual/prefix";
        for (mode, expected, checked_base) in [
            ("virtual_absent", None, true),
            ("virtual_base_missing", Some(RemoteErrorClass::NotFound), true),
            ("virtual_base_denied", Some(RemoteErrorClass::Authentication), true),
            ("virtual_base_malformed", Some(RemoteErrorClass::Permanent), true),
            ("connect_base_conflict", Some(RemoteErrorClass::Permanent), true),
            ("virtual_prefix_denied", Some(RemoteErrorClass::Authentication), false),
            ("virtual_missing_file", Some(RemoteErrorClass::Permanent), false),
            ("connect_ambiguous", Some(RemoteErrorClass::Permanent), false),
            ("connect_partial", Some(RemoteErrorClass::Permanent), false),
            ("connect_stderr_limit", Some(RemoteErrorClass::Permanent), false),
        ] {
            let (storage, guard) = fixture.guarded_azure(prefix, mode);
            let result = storage.list_prefix(&RemoteKey::new("")).await;
            if let Some(class) = expected {
                assert!(
                    result.unwrap_err().to_string().contains(&format!("({class:?})")),
                    "{mode}",
                );
            } else {
                assert!(result.unwrap().is_empty(), "{mode}");
            }
            let base_call = if checked_base { "lsjson fixture:bucket\n" } else { "" };
            assert_eq!(
                fixture.calls(),
                format!("lsjson fixture:{prefix}\n{base_call}"),
                "{mode}",
            );
            guard.finish().unwrap();
        }

        let storage = fixture.setup(BackblazeB2, "bucket", "virtual_base_missing");
        assert!(storage
            .list_prefix(&RemoteKey::new(""))
            .await
            .unwrap_err()
            .to_string()
            .contains("(NotFound)"));
        assert_eq!(fixture.calls(), "lsjson fixture:bucket\n");
    }

    #[tokio::test]
    async fn connect_inventory_fails_closed_on_invalid_output_and_timeout() {
        use crate::SharedStorageProvider;

        let fixture = Fixture::new();
        for mode in [
            "malformed",
            "connect_duplicate",
            "connect_unsafe",
            "connect_invalid_utf8",
            "connect_success_denied",
            "connect_stdout_limit",
            "connect_timeout",
        ] {
            let mut storage = fixture.setup(BackblazeB2, "bucket", mode);
            if mode == "connect_timeout" {
                storage.control_timeout = Duration::from_secs(2);
            }
            let error = storage.list_prefix(&RemoteKey::new("")).await.unwrap_err();
            if mode == "connect_timeout" {
                assert!(error.to_string().contains("(Retryable)"));
            } else if mode == "connect_success_denied" {
                assert!(error.to_string().contains("(Authentication)"));
            }
            assert_eq!(fixture.calls(), "lsjson fixture:bucket\n", "{mode}");
        }
    }

    #[tokio::test]
    async fn empty_object_prefix_never_writes_and_mkdir_exit_zero_is_not_proof() {
        let fixture = Fixture::new();
        for kind in OBJECT_STORES {
            let root = "bucket/virtual/prefix";
            let storage = fixture.setup(kind, root, "exists");
            let destination = Destination::parse(kind, root).unwrap();
            storage
                .ensure_setup_destination(destination, DestinationSetupOptions::default(), &|| true)
                .await
                .unwrap();
            assert!(!storage
                .prepare_empty_destination(destination, &|| true)
                .await
                .unwrap());
            assert_eq!(
                fixture.calls(),
                "lsjson fixture:bucket\nlsjson fixture:bucket/virtual/prefix\n"
            );
        }
        for mode in ["cannot_create", "no_effect"] {
            let storage = fixture.setup(AzureBlob, "bucket/prefix", mode);
            assert_eq!(
                storage
                    .ensure_setup_destination(
                        Destination::parse(AzureBlob, "bucket/prefix").unwrap(),
                        OPTIONS,
                        &|| true
                    )
                    .await,
                Err(Setup::Mkdir)
            );
            assert_eq!(
                fixture
                    .calls()
                    .lines()
                    .filter(|line| line.starts_with("mkdir "))
                    .count(),
                1
            );
        }
    }
}
