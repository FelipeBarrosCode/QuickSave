// SPDX-License-Identifier: GPL-3.0-only
// Native restore fixture pattern derived from noland-testkit/native_optimized_pipeline.rs.
//! Opt-in measurement of the current production capture authority and native
//! restore/deletion against local storage. No desktop IPC or live network claims.
use super::*;
use noland_restore::{
    NativeConflictMode, NativeRecoveryAuthority, NativeRestoreControl, NativeRestorePreview,
    PipelineOptions,
};
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

struct Recovery(MasterKey);
impl NativeRecoveryAuthority for Recovery {
    fn mac(&self, bytes: &[u8]) -> SourceResult<[u8; 32]> {
        Ok(noland_crypto::pack_key(
            &self.0,
            &format!("mock-speed:{}", blake3::hash(bytes)),
        ))
    }
}

fn load_mock_sources() -> Result<BTreeMap<String, Vec<u8>>> {
    let raw = PathBuf::from(
        std::env::var_os("QUICKSAVE_MOCK_SPEED_SOURCES")
            .context("set QUICKSAVE_MOCK_SPEED_SOURCES to the generated fixture sources")?,
    );
    let root = raw.canonicalize()?;
    let temp = std::env::temp_dir().canonicalize()?;
    ensure!(
        raw == root && root.starts_with(&temp) && root != temp,
        "benchmark input must be a canonical isolated temporary path"
    );
    let mut files = BTreeMap::new();
    let mut pending = vec![root.clone()];
    let mut total = 0usize;
    let mut directories = 0;
    while let Some(directory) = pending.pop() {
        directories += 1;
        ensure!(directories <= 512, "fixture directory ceiling");
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(
                !metadata.file_type().is_symlink(),
                "fixture symlink refused"
            );
            if metadata.is_dir() {
                pending.push(path);
                continue;
            }
            ensure!(
                metadata.is_file() && metadata.len() <= 2 * 1024 * 1024,
                "fixture file type/size ceiling"
            );
            ensure!(files.len() < 500, "fixture file count ceiling");
            let mut file = SourcePath::new(&path)?.open_regular()?;
            let mut bytes = Vec::new();
            (&mut file)
                .take(2 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 == metadata.len(),
                "fixture changed during import"
            );
            total += bytes.len();
            ensure!(total <= 72 * 1024 * 1024, "fixture aggregate byte ceiling");
            files.insert(
                format!(
                    "mock/{}",
                    path.strip_prefix(&root)?
                        .to_str()
                        .context("UTF-8 fixture")?
                ),
                bytes,
            );
        }
    }
    ensure!(!files.is_empty(), "empty benchmark fixture");
    Ok(files)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated timing run; requires QUICKSAVE_MOCK_SPEED_SOURCES"]
async fn mock_upload_restore_delete_speed() -> Result<()> {
    let fixture =
        Fixture::create_with_extra_files(FixtureSource::DiscoveredSteam, load_mock_sources()?)?;
    upload_restore_delete(fixture).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovered_installation_restores_original_bytes_and_preserves_local_files() -> Result<()> {
    upload_restore_delete(Fixture::create_with_source(FixtureSource::DiscoveredSteam)?).await
}

async fn upload_restore_delete(fixture: Fixture) -> Result<()> {
    let prepare_start = Instant::now();
    let prepared = fixture.prepare(None)?;
    fixture
        .agent
        .native_clear_retry_authority(prepared.operation);
    let prepare_seconds = prepare_start.elapsed().as_secs_f64();
    // Capture the existing final diagnostics immediately before publication.
    // Completion clears the transient progress row, so reading it afterward
    // loses the checkpoint counters that this investigation needs.
    let (at_marker, release_marker) = fixture.storage.pause_next_bundle_marker();
    let upload_start = Instant::now();
    let (manifest, publication_progress) = tokio::try_join!(fixture.execute(&prepared), async {
        at_marker.await.context("publication diagnostic boundary")?;
        let progress = fixture
            .agent
            .db
            .get_operation_progress(prepared.operation)?;
        release_marker
            .send(())
            .map_err(|_| anyhow::anyhow!("publication worker stopped"))?;
        Ok::<_, anyhow::Error>(progress)
    },)?;
    ensure!(prepared.retry_attempt.stop(), "joined capture lease");
    ensure!(
        fixture.complete(&prepared)?["sourceConfirmed"] == true,
        "tracker completion"
    );
    let upload_seconds = upload_start.elapsed().as_secs_f64();
    let operation = fixture
        .agent
        .db
        .get_operation(prepared.operation)?
        .context("operation")?;
    let metrics = operation.detail_json["metrics"].clone();

    let restore_start = Instant::now();
    let destination = fixture._temporary.path().join("benchmark-restore");
    fs::create_dir(&destination)?;
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
    let plan = noland_restore::prepare_restore(
        &fixture.storage,
        &fixture.master,
        &fixture.agent.config.paths,
        &fixture.app,
        manifest.bundle_id,
        noland_state_core::RestoreMode::CompleteApplication,
    )
    .await?;
    let index = noland_storage::read_pack_index(
        &fixture.storage,
        &fixture.master,
        &fixture.app,
        manifest.bundle_id,
    )
    .await?;
    let roots =
        noland_state_agent::native_host::native_restore_roots(&destination, &plan.manifest)?;
    let held = Arc::new(SourcePath::new(&destination)?.open_directory()?);
    let stamp = held.metadata()?;
    let identity = (stamp.dev(), stamp.ino());
    let preview = NativeRestorePreview::prepare(
        plan.restore_id,
        &plan.manifest,
        &roots,
        &destination,
        identity,
        NativeConflictMode::CreateOnly,
    )?;
    ensure!(!preview.has_conflicts(), "fresh restore destination");
    let target = destination.clone();
    let control = NativeRestoreControl::approve(
        preview,
        Arc::new(Recovery(MasterKey::generate())),
        Arc::new(move || {
            let current = SourcePath::new(&target)?.metadata()?;
            let pinned = held.metadata()?;
            if current.is_dir()
                && !current.is_symlink()
                && (current.dev(), current.ino()) == identity
                && (pinned.dev(), pinned.ino()) == identity
            {
                Ok(())
            } else {
                Err(StateError::Conflict(
                    "benchmark restore root changed".into(),
                ))
            }
        }),
    )?;
    let plan = plan.into_shared().with_native_control(Arc::new(control));
    let restored = noland_restore::restore_pipelined(
        &fixture.storage,
        &fixture.master,
        &plan,
        &index,
        &roots,
        None,
        None,
        PipelineOptions::default(),
        |_| Ok(()),
    )
    .await?;
    ensure!(
        plan.verify_native_completion()?.is_clean_committed(),
        "authenticated restore completion"
    );
    let restore_seconds = restore_start.elapsed().as_secs_f64();
    ensure!(
        restored.io.unfinished_files == 0 && restored.io.unfinished_bytes == 0,
        "restore must finish all bytes"
    );
    assert_eq!(
        manifest
            .files
            .iter()
            .filter(|file| file.file_type == "file")
            .count(),
        fixture.initial_files.len()
    );
    // Verification is separate from the reported restore interval.
    for file in manifest
        .files
        .iter()
        .filter(|file| file.file_type == "file")
    {
        let root = roots
            .resolve(&file.logical_root_parsed().context("logical root")?)
            .context("restored logical root")?;
        let actual = fs::read(root.join(&file.relative_path))?;
        ensure!(
            Some(&actual) == fixture.initial_files.get(&file.relative_path),
            "restored bytes differ"
        );
    }
    let delete_start = Instant::now();
    let target = noland_storage::BundleDeletion {
        app_id: manifest.app.app_id.clone(),
        bundle_id: manifest.bundle_id,
        commit_id: manifest.commit_id,
    };
    // The capture-observer adapter deliberately forbids destructive operations.
    // Explicit deletion uses the same isolated LocalStorage repository directly.
    noland_storage::delete_bundle(&fixture.storage.inner, &fixture.master, &target).await?;
    let delete_seconds = delete_start.elapsed().as_secs_f64();
    for entry in &index {
        ensure!(
            !fixture
                .storage
                .inner
                .root
                .join(pack_key(&entry.pack_id))
                .exists(),
            "remote fixture payload remains after delete"
        );
    }
    ensure!(
        noland_storage::read_committed_manifest(
            &fixture.storage,
            &fixture.master,
            &fixture.app,
            manifest.bundle_id,
        )
        .await
        .is_err(),
        "deleted backup remains readable"
    );
    for (relative, expected) in &fixture.initial_files {
        ensure!(
            fs::read(fixture.source.join(relative))? == *expected,
            "deletion changed local original"
        );
    }
    println!(
        "QUICKSAVE_MOCK_SPEED {}",
        json!({
            "scope":"native service capture + native restore + full deletion; isolated LocalStorage, not desktop IPC or cloud network",
            "regularFiles":fixture.initial_files.len(),
            "logicalBytes":fixture.initial_files.values().map(Vec::len).sum::<usize>(),
            "prepareSeconds":prepare_seconds,"uploadSeconds":upload_seconds,
            "restoreSeconds":restore_seconds,"deleteSeconds":delete_seconds,
            "metrics":metrics,"progressBeforePublication":publication_progress,
            "restoredBytesVerified":true,"remotePayloadsRemoved":true,"localOriginalsPreserved":true,
        })
    );
    Ok(())
}
