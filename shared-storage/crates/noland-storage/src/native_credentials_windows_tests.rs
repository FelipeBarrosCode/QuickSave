// SPDX-License-Identifier: GPL-3.0-only
//! Windows handoff with synthetic Drive tokens and a fixture-local CAS.

use crate::{
    native_credentials::NativeConfigHandoff, native_fs, native_session_token_fingerprint,
    register_native_private_credential_sink, write_guarded_ephemeral_session,
    EphemeralRcloneSession, EphemeralSessionGuard, NativeCredentialRotation,
    NativeCredentialSinkRegistration, NativePrivateCredentialSink, ProviderKind,
};
use noland_rclone_adapter::{session_from_input, AdapterCredential, AdapterInput, TokenMode};
use noland_snapshot::SourcePath;
use noland_state_core::{Result, StateError};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const INITIAL_GENERATION: u64 = 41;
const NEW_ACCESS: &str = "SYNTHETIC-DRIVE-NEW-ACCESS";
const NEW_REFRESH: &str = "SYNTHETIC-DRIVE-NEW-REFRESH";
const NEW_EXPIRY: i64 = 2_000_000_000;

struct SyntheticCas {
    generation: u64,
    fingerprint: [u8; 32],
    calls: usize,
    committed: Option<NativeCredentialRotation>,
}

impl SyntheticCas {
    fn commit(
        &mut self,
        expected_generation: u64,
        rotation: &NativeCredentialRotation,
    ) -> Result<()> {
        self.calls += 1;
        if self.generation != expected_generation
            || self.fingerprint != rotation.expected_token_fingerprint
        {
            return Err(StateError::Conflict(
                "synthetic stale credential rotation".into(),
            ));
        }
        self.generation += 1;
        self.fingerprint = rotation.token_fingerprint;
        self.committed = Some(NativeCredentialRotation {
            operation_id: rotation.operation_id.clone(),
            provider: rotation.provider.clone(),
            remote_name: rotation.remote_name.clone(),
            root: rotation.root.clone(),
            access_token: rotation.access_token.clone(),
            refresh_token: rotation.refresh_token.clone(),
            expires_at_unix: rotation.expires_at_unix,
            expected_token_fingerprint: rotation.expected_token_fingerprint,
            token_fingerprint: rotation.token_fingerprint,
        });
        Ok(())
    }
}

fn drive_session(
    operation: &str,
    access: &str,
    refresh: &str,
    expiry: i64,
) -> EphemeralRcloneSession {
    session_from_input(
        &AdapterInput {
            provider: ProviderKind::GoogleDrive,
            remote_name: "synthetic_drive".into(),
            credentials: AdapterCredential::OAuth2 {
                access_token: access.into(),
                refresh_token: Some(refresh.into()),
                expires_at: expiry,
            },
            fields: BTreeMap::from([("client_id".into(), "synthetic-client".into())]),
            bucket: None,
            prefix: Some("synthetic-approved-root".into()),
        },
        operation,
        TokenMode::Operation,
    )
    .unwrap()
}

struct PrivateRoot(PathBuf);
impl Drop for PrivateRoot {
    fn drop(&mut self) {
        // Failed handoffs deliberately retain files; this tree is fixture-owned.
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    registration: NativeCredentialSinkRegistration,
    session: EphemeralRcloneSession,
    rotated: EphemeralRcloneSession,
    cas: Arc<Mutex<SyntheticCas>>,
    root: PrivateRoot,
}

impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("quicksave-drive-cas-{}", uuid::Uuid::new_v4()));
        native_fs::create_private_directory(&root).expect("create isolated Windows private root");
        let root = PrivateRoot(root);
        let operation = uuid::Uuid::new_v4().to_string();
        let session = drive_session(
            &operation,
            "SYNTHETIC-DRIVE-OLD-ACCESS",
            "SYNTHETIC-DRIVE-OLD-REFRESH",
            1_900_000_000,
        );
        let rotated = drive_session(&operation, NEW_ACCESS, NEW_REFRESH, NEW_EXPIRY);
        let cas = Arc::new(Mutex::new(SyntheticCas {
            generation: INITIAL_GENERATION,
            fingerprint: native_session_token_fingerprint(&session).unwrap(),
            calls: 0,
            committed: None,
        }));
        let observed = Arc::clone(&cas);
        let sink: NativePrivateCredentialSink = Arc::new(move |rotation| {
            observed
                .lock()
                .unwrap()
                .commit(INITIAL_GENERATION, rotation)
        });
        let registration = register_native_private_credential_sink(&session, sink).unwrap();
        Self {
            registration,
            session,
            rotated,
            cas,
            root,
        }
    }

    fn start(&self) -> (PathBuf, EphemeralSessionGuard) {
        write_guarded_ephemeral_session(&self.root.0, &self.session).unwrap()
    }

    fn handoff(&self, config: &Path) -> Arc<NativeConfigHandoff> {
        NativeConfigHandoff::for_storage(&self.session, config)
            .unwrap()
            .unwrap()
    }

    fn simulate_rotation(&self, config: &Path, extra: &str) {
        // Exercise content readback without relying on the packaged helper or
        // modifying the DACL. Helper replacement is a separate regression test.
        let mut file = SourcePath::new(config)
            .unwrap()
            .open_partial_private(false)
            .unwrap();
        file.set_len(0).unwrap();
        file.write_all(self.rotated.config_ini.as_bytes()).unwrap();
        file.write_all(extra.as_bytes()).unwrap();
        file.sync_all().unwrap();
    }

    fn assert_untouched(&self) {
        let cas = self.cas.lock().unwrap();
        assert_eq!(cas.calls, 0);
        assert_eq!(cas.generation, INITIAL_GENERATION);
        assert_eq!(
            cas.fingerprint,
            native_session_token_fingerprint(&self.session).unwrap()
        );
        assert!(cas.committed.is_none());
    }

    fn assert_committed_once(&self) {
        let cas = self.cas.lock().unwrap();
        let old = native_session_token_fingerprint(&self.session).unwrap();
        let new = native_session_token_fingerprint(&self.rotated).unwrap();
        assert_ne!(old, new);
        assert_eq!(cas.calls, 1);
        assert_eq!(cas.generation, INITIAL_GENERATION + 1);
        assert_eq!(cas.fingerprint, new);
        let received = cas.committed.as_ref().unwrap();
        assert_eq!(received.expected_token_fingerprint, old);
        assert_eq!(received.token_fingerprint, new);
        assert_eq!(received.operation_id, self.session.operation_id);
        assert_eq!(received.provider, self.session.provider);
        assert_eq!(received.remote_name, self.session.remote_name);
        assert_eq!(received.root, self.session.root);
        assert_eq!(received.access_token, NEW_ACCESS);
        assert_eq!(received.refresh_token.as_deref(), Some(NEW_REFRESH));
        assert_eq!(received.expires_at_unix, NEW_EXPIRY);
    }
}

fn token(ini: &str) -> Value {
    let json = ini
        .lines()
        .find_map(|line| line.strip_prefix("token = "))
        .unwrap();
    serde_json::from_str(json).unwrap()
}

fn read_config(config: &Path) -> String {
    let mut file = SourcePath::new(config).unwrap().open_regular().unwrap();
    native_fs::verify_private_file(&file).unwrap();
    let mut ini = String::new();
    file.read_to_string(&mut ini).unwrap();
    ini
}

#[tokio::test]
#[ignore = "requires a local NTFS/ReFS temp directory and native volume-flush permission"]
async fn drive_rotation_commits_exact_token_and_reuses_it_without_reauth() {
    let fixture = Fixture::new();
    let (config, guard) = fixture.start();
    let (nested, nested_guard) = fixture.start();
    assert_eq!(
        token(&read_config(&nested)),
        token(&fixture.session.config_ini)
    );

    let attempt = fixture.handoff(&config).attempt().await.unwrap();
    fixture.simulate_rotation(&config, "");
    fixture.assert_untouched();
    attempt.finish().unwrap();
    fixture.assert_committed_once();
    guard.finish().unwrap();

    // Both sessions reuse the original operation registration: no second sink
    // call or newly authorized session supplies the committed rotation.
    let expected = token(&fixture.rotated.config_ini);
    let nested_attempt = fixture.handoff(&nested).attempt().await.unwrap();
    assert_eq!(token(&read_config(&nested)), expected);
    nested_attempt.finish().unwrap();
    nested_guard.finish().unwrap();

    let (retry, retry_guard) = fixture.start();
    assert_eq!(token(&read_config(&retry)), expected);
    fixture
        .handoff(&retry)
        .attempt()
        .await
        .unwrap()
        .finish()
        .unwrap();
    retry_guard.finish().unwrap();
    fixture.assert_committed_once();
}

#[tokio::test]
#[ignore = "requires packaged Windows rclone and native volume-flush permission"]
async fn drive_rotation_after_the_packaged_config_rewrite_is_committed_once() -> Result<()> {
    use std::process::{Command, Stdio};
    let exe = PathBuf::from(
        std::env::var_os("QUICKSAVE_TEST_RCLONE_EXE")
            .expect("set an absolute path to the verified packaged helper"),
    );
    assert!(exe.is_absolute() && exe.is_file());
    let fixture = Fixture::new();
    let (config, guard) = fixture.start();
    let attempt = fixture.handoff(&config).attempt().await?;
    fixture.simulate_rotation(&config, "\n[throwaway_fixture]\ntype = local\n");
    // This removes only a synthetic INI section and exercises the packaged
    // helper's actual replacement path. It doesn't initialize a cloud remote.
    let status = Command::new(exe)
        .env_clear()
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").expect("Windows system root"),
        )
        .args(["config", "delete", "throwaway_fixture", "--config"])
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success(), "offline config rewrite failed");
    fixture.assert_untouched();
    attempt.finish()?;
    noland_snapshot::native_metadata::verify_private_file(
        &SourcePath::new(&config)?.open_regular()?,
    )?;
    fixture.assert_committed_once();
    guard.finish()?;
    let (retry, retry_guard) = fixture.start();
    assert_eq!(
        token(&read_config(&retry)),
        token(&fixture.rotated.config_ini)
    );
    retry_guard.finish()?;
    fixture.assert_committed_once();
    Ok(())
}

#[test]
#[ignore = "requires a local NTFS/ReFS temp directory and native volume-flush permission"]
fn invalid_config_and_revoked_binding_never_reach_the_sink() {
    for (extra, revoke) in [("\n[foreign_remote]\ntype = local\n", false), ("", true)] {
        let fixture = Fixture::new();
        let (config, guard) = fixture.start();
        fixture.simulate_rotation(&config, extra);
        if revoke {
            fixture.registration.invalidate().unwrap();
        }
        assert!(
            guard.finish().is_err(),
            "accepted rotation with revoke={revoke}"
        );
        fixture.assert_untouched();
        assert!(config.is_file());
    }
}
