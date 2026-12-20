// SPDX-License-Identifier: GPL-3.0-only
//! Display-only pages of one authenticated No Land manifest. Never used by
//! restore, mutation or confirmation. First pages always check publication.
use anyhow::{ensure, Context, Result};
use noland_state_core::BundleManifest;
use serde_json::{json, Value};
use std::{future::Future, time::Instant};
use uuid::Uuid;

struct Row {
    root: String,
    path: String,
    kind: String,
    size: u64,
}

struct Snapshot {
    scope: String,
    app: String,
    bundle: Uuid,
    commit: Uuid,
    observed: Instant,
    rows: Vec<Row>,
}

#[derive(Default)]
pub(crate) struct FilePages(tokio::sync::Mutex<Option<Snapshot>>);

impl FilePages {
    pub(crate) async fn page(
        &self,
        scope: String,
        params: &Value,
        load: impl Future<Output = Result<BundleManifest>>,
        item: impl Fn(&str, &str, &str, u64) -> Result<Value>,
    ) -> Result<Value> {
        let app = params["appId"].as_str().context("Missing application")?;
        let bundle = Uuid::parse_str(params["bundleId"].as_str().context("Missing backup")?)?;
        let limit = params
            .get("limit")
            .map(|v| v.as_u64().context("Invalid page size"))
            .transpose()?
            .unwrap_or(200)
            .min(1000) as usize;
        ensure!(limit > 0, "Invalid page size");
        let (revision, start) = if params["cursor"].is_null() {
            (None, 0)
        } else {
            let (commit, offset) = params["cursor"]
                .as_str()
                .filter(|v| v.len() <= 64)
                .and_then(|v| v.split_once(':'))
                .context("Invalid backup file cursor")?;
            (Some(Uuid::parse_str(commit)?), offset.parse::<usize>()?)
        };
        let requested = Instant::now();
        let mut resident = self.0.lock().await;
        let hit = resident.as_ref().is_some_and(|s| {
            s.scope == scope
                && s.app == app
                && s.bundle == bundle
                && revision.map_or(s.observed >= requested, |commit| s.commit == commit)
                && s.observed.elapsed().as_secs() < 30
        });
        if !hit {
            *resident = None;
            let manifest = load.await?;
            ensure!(
                manifest.bundle_id == bundle
                    && manifest.app.app_id.as_str() == app
                    && revision.is_none_or(|r| r == manifest.commit_id),
                "Backup changed; reload its files"
            );
            // Move only display fields out of the manifest; discard chunk lists.
            let mut rows: Vec<_> = manifest
                .files
                .into_iter()
                .map(|f| Row {
                    root: f.logical_root,
                    path: f.relative_path,
                    kind: f.file_type,
                    size: f.size,
                })
                .collect();
            #[cfg(unix)]
            rows.sort_by(|a, b| (&a.root, &a.path).cmp(&(&b.root, &b.path)));
            #[cfg(windows)]
            rows.sort_by_cached_key(|r| {
                noland_state_agent::native_host::native_file_id(&r.root, &r.path)
            });
            *resident = Some(Snapshot {
                scope,
                app: app.to_owned(),
                bundle,
                commit: manifest.commit_id,
                observed: Instant::now(),
                rows,
            });
        }
        let snapshot = resident.as_ref().context("Missing file inventory")?;
        let rows = &snapshot.rows;
        let keep = hit
            || rows.iter().fold(
                rows.capacity() * std::mem::size_of::<Row>(),
                |total, row| {
                    total
                        .saturating_add(row.root.capacity())
                        .saturating_add(row.path.capacity())
                        .saturating_add(row.kind.capacity())
                },
            ) <= 32 * 1024 * 1024;
        let result = (|| {
            ensure!(start <= rows.len(), "File cursor outside backup");
            let end = start.saturating_add(limit).min(rows.len());
            let files = rows[start..end]
                .iter()
                .map(|r| item(&r.root, &r.path, &r.kind, r.size))
                .collect::<Result<Vec<_>>>()?;
            Ok(
                json!({"files":files,"nextCursor":(end < rows.len()).then(|| format!("{}:{end}", snapshot.commit))}),
            )
        })();
        if !keep || result.is_err() {
            *resident = None;
        }
        result
    }
}
