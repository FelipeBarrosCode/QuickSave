// SPDX-License-Identifier: GPL-3.0-only
//! Native source-operation observation and exact frozen-selection helpers.
//!
//! # Parent integration API
//!
//! `SourceOperationShadow::from_agent(Arc<StateAgent>, authenticator)` reads the ACTUAL source
//! DB and running-worker owner; it never creates a shadow DB or trusts UI status.
//! `observe(binding)` / `binding(binding)` expose bounded, non-secret projections only.
//! `SourceFrozenSelection::known_paths(&[SourceDeletionSelection])` produces
//! exact safe catalog paths; `pending_deletion(id)` retains the source plan ID.
//! Source admission, provider reattachment and guards belong to the native parent
//! adapter. This helper never enables unsafe native `*` batch RPCs.
//!
//! Provenance: inspected pinned No Land e81238a7536aae201540956ce76981364fd36595
//! `state-agent/crates/noland-state-core/src/operations.rs` and active-fork
//! `noland-state-agent/src/{native_host,operation_manager,rpc_handler/submission}.rs`.
//! New code is GPL-3.0-only. Actual source HMAC admission/replay remains mandatory:
//! the authenticator must call/verify that code using native reacquired provider
//! access, not bless an unsigned operation JSON or a matching display label.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use crate::catalog_control::DeletionSelection as SourceDeletionSelection;

// Diagnostics are fixed numeric and literal projections, never a serialized source document.
// Reject values that JavaScript cannot represent exactly rather than rounding them.
macro_rules! diagnostic_counters {
    ($name:ident { $($field:ident),* $(,)? }) => {
        #[derive(Debug, Default, Serialize)]
        pub(crate) struct $name {
            $(#[serde(skip_serializing_if = "Option::is_none")]
            $field: Option<u64>,)*
        }
        impl $name {
            fn project(source: &serde_json::Value) -> Option<Self> {
                let result = Self {
                    $($field: source.get(stringify!($field)).and_then(serde_json::Value::as_u64)
                        .filter(|value| *value <= 9_007_199_254_740_991),)*
                };
                if false $(|| result.$field.is_some())* { Some(result) } else { None }
            }
        }
    };
}

diagnostic_counters!(CaptureDiagnostics {
    read_bytes,
    retained_bytes,
    inherited_chunk_bytes,
    completed_receipt_bytes,
    hash_reuse_bytes,
    replay_read_bytes,
    durable_bytes,
    active_readers,
    reader_limit,
    active_codecs,
    codec_limit,
    ready_packs,
    inflight_uploads,
    upload_limit,
    reserved_bytes,
    reserved_byte_limit,
});
diagnostic_counters!(RestoreDiagnostics {
    effective_parallel_packs,
    verification_pool_workers,
    durability_pool_workers,
    peak_decode_workers,
    peak_verification_workers,
    peak_durability_workers,
    effective_buffered_chunks,
    estimated_working_set_bytes,
    queued_chunk_memory_bytes,
    assembly_queue_wait_us,
    verification_queue_wait_us,
    durability_queue_wait_us,
    file_syncs,
    directory_syncs,
    file_sync_syscall_us,
    file_sync_max_us,
    directory_sync_us,
    publication_batches,
    readback_bytes,
    readback_out_of_order_bytes,
    readback_hash_eviction_bytes,
    readback_missing_hash_bytes,
});

diagnostic_counters!(RetryStorageCounters {
    fresh_source_bytes,
    replay_remote_bytes,
    replay_local_bytes,
    cache_hits,
    downloads,
    retained_disk_bytes,
    retained_disk_peak,
    disk_charged_bytes,
    disk_peak_bytes,
    disk_reserved_unwritten_bytes,
    remote_reserved_bytes,
    peak_uploads,
    chunks_during_upload,
    pack_target_requested,
    pack_target_admitted,
    disk_limit_bytes,
    replay_headroom_bytes,
    working_disk_limit_bytes,
    working_disk_reserved_bytes,
    cache_limit_bytes,
    cache_pack_limit,
    remote_limit_bytes,
    core_memory_limit_bytes,
    replay_worker_limit,
    replay_queue_limit,
    remote_reserved,
    retained_disk_allocated_bytes,
    reserved_unwritten_bytes,
    retained_objects,
    retained_payload_objects,
    retained_pack_objects,
    cache_objects,
    cache_reservation_bytes,
    selected_files,
    source_total_bytes,
    completed_files,
    durable_prefix_bytes,
    download_bytes,
    download_reservations,
    active_downloads,
    active_readers,
    reader_limit,
    peak_readers,
    active_codecs,
    codec_limit,
    inflight_uploads,
    active_upload_bytes,
    upload_limit,
    upload_byte_limit,
    pending_payload_bytes,
    retained_payload_bytes,
    queued_messages,
    capture_queue_limit,
    elapsed_ms,
});
// Windows serializes the frozen rs::Limits object. Never copy it wholesale or
// replace absent fields with current defaults, which may differ from a pending job.
diagnostic_counters!(RetryStorageLimits {
    disk_bytes,
    memory_bytes,
    cache_bytes,
    cache_packs,
    workers,
    queued_requests,
    max_references,
    max_artifacts,
    remote_bytes,
});

#[derive(Debug, Serialize)]
struct RetryStorageDiagnostics {
    #[serde(flatten)]
    counters: RetryStorageCounters,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_policy: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<RetryStorageLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_waiting: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    waiting_on: Option<&'static str>,
}
impl RetryStorageDiagnostics {
    fn project(source: &serde_json::Value) -> Option<Self> {
        fn policy(value: &serde_json::Value) -> Option<&'static str> {
            match value.as_str() {
                Some("verified_remote_prefix") => Some("verified_remote_prefix"),
                _ => None,
            }
        }
        let counters = RetryStorageCounters::project(source);
        // These are producer literals, not arbitrary descriptions or identifiers.
        // A format alone must never imply a replay policy for legacy operations.
        let format = match source["format"].as_str() {
            Some("quicksave-unix-capture-v4") => Some("quicksave-unix-capture-v4"),
            Some("retry_storage_v4") => Some("retry_storage_v4"),
            Some("retry_storage_v5") => Some("retry_storage_v5"),
            _ => None,
        };
        let policy_value = policy(&source["policy"]);
        let replay_policy = policy(&source["replay_policy"]);
        let limits = RetryStorageLimits::project(&source["limits"]);
        let resource_waiting = source["resource_waiting"].as_bool();
        let capture_complete = source["capture_complete"].as_bool();
        let checkpoint_healthy = source["checkpoint_healthy"].as_bool();
        let waiting_on = match source["waiting_on"].as_str() {
            Some("upload_capacity") => Some("upload_capacity"),
            Some("retained_disk") => Some("retained_disk"),
            Some("pack_capacity") => Some("pack_capacity"),
            Some("retry_recovery") => Some("retry_recovery"),
            Some("capture") => Some("capture"),
            Some("remote_replay") => Some("remote_replay"),
            Some("compression") => Some("compression"),
            Some("provider_completion") => Some("provider_completion"),
            Some("publication_verification") => Some("publication_verification"),
            Some("manifest_commit") => Some("manifest_commit"),
            _ => None,
        };
        if counters.is_none()
            && format.is_none()
            && policy_value.is_none()
            && replay_policy.is_none()
            && limits.is_none()
            && resource_waiting.is_none()
            && capture_complete.is_none()
            && checkpoint_healthy.is_none()
            && waiting_on.is_none()
        {
            return None;
        }
        Some(Self {
            counters: counters.unwrap_or_default(),
            policy: policy_value,
            replay_policy,
            format,
            limits,
            resource_waiting,
            capture_complete,
            checkpoint_healthy,
            waiting_on,
        })
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct OperationDiagnostics {
    #[serde(skip_serializing_if = "Option::is_none")]
    capture: Option<CaptureDiagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore: Option<RestoreDiagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_storage: Option<RetryStorageDiagnostics>,
}

/// Extract private engine progress only. Never use this on service/webview input.
pub(crate) fn operation_diagnostics(detail: &serde_json::Value) -> Option<OperationDiagnostics> {
    // Select one producer document, never merge snapshots or alias unlike counters.
    // An explicit Windows object wins even if empty or all of its values are invalid.
    let capture_source = if detail["local_capture"].is_object() {
        &detail["local_capture"]
    } else {
        &detail["streaming_pipeline"]
    };
    let capture = CaptureDiagnostics::project(capture_source);
    let restore = RestoreDiagnostics::project(&detail["pipeline"]["io"]);
    let retry_storage = RetryStorageDiagnostics::project(&detail["retry_storage"]);
    (capture.is_some() || restore.is_some() || retry_storage.is_some()).then_some(
        OperationDiagnostics {
            capture,
            restore,
            retry_storage,
        },
    )
}

/// Re-sanitize an already-projected `{capture, restore, retry_storage}` diagnostics envelope.
/// Service callers pass activity["diagnostics"], NOT the activity or raw detail_json.
/// Unknown fields and invalid numbers are omitted; repeated projection is idempotent.
pub fn sanitize_operation_diagnostics(value: &serde_json::Value) -> Option<serde_json::Value> {
    let capture = CaptureDiagnostics::project(&value["capture"]);
    let restore = RestoreDiagnostics::project(&value["restore"]);
    let retry_storage = RetryStorageDiagnostics::project(&value["retry_storage"]);
    if capture.is_none() && restore.is_none() && retry_storage.is_none() {
        return None;
    }
    serde_json::to_value(OperationDiagnostics {
        capture,
        restore,
        retry_storage,
    })
    .ok()
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unix_streaming_counters_are_exact_and_windows_object_takes_precedence() {
        let streaming = json!({"read_bytes":1024,"replay_read_bytes":256,
            "completed_receipt_bytes":512,"durable_bytes":768,
            "active_readers":1,"reader_limit":4,"active_codecs":2,"codec_limit":3,
            "ready_packs":5,"inflight_uploads":2,"upload_limit":6,
            "reserved_bytes":2048,"reserved_byte_limit":4096});
        let mut source = json!({"streaming_pipeline":streaming});
        let projected = serde_json::to_value(operation_diagnostics(&source)).unwrap();
        assert_eq!(projected, json!({"capture":streaming}));
        assert_eq!(
            sanitize_operation_diagnostics(&projected),
            Some(projected.clone())
        );
        assert!(sanitize_operation_diagnostics(&source).is_none());
        assert!(operation_diagnostics(&projected).is_none());
        source["local_capture"] = json!({"read_bytes":0});
        assert_eq!(
            serde_json::to_value(operation_diagnostics(&source)).unwrap(),
            json!({"capture":{"read_bytes":0}})
        );
        for local in [json!({}), json!({"read_bytes":"private"})] {
            source["local_capture"] = local;
            assert!(operation_diagnostics(&source).is_none());
        }
        source["local_capture"] = json!(null);
        assert_eq!(
            serde_json::to_value(operation_diagnostics(&source)).unwrap(),
            projected
        );
    }

    #[test]
    fn public_sanitizer_is_bounded_idempotent_and_does_not_extract_private_source() {
        let input = json!({"capture":{"replay_read_bytes":0,"durable_bytes":42,
            "reader_limit":9007199254740991u64,"active_readers":-1,"codec_limit":1.5,
            "ready_packs":true,"upload_limit":"8","reserved_bytes":9007199254740992u64,
            "private_path":"secret"}, "restore":{"file_syncs":2,"error":"private"},
            "streaming_pipeline":{"read_bytes":100},"detail_json":{"local_capture":{"read_bytes":99}}});
        let expected = json!({"capture":{"replay_read_bytes":0,"durable_bytes":42,
            "reader_limit":9007199254740991u64},"restore":{"file_syncs":2}});
        assert_eq!(
            sanitize_operation_diagnostics(&input),
            Some(expected.clone())
        );
        assert_eq!(sanitize_operation_diagnostics(&expected), Some(expected));
        for absent in [
            json!(null),
            json!([]),
            json!({"capture":{}}),
            json!({"capture":{"durable_bytes":-1},"restore":[]}),
            json!({"local_capture":{"read_bytes":1},"pipeline":{"io":{"file_syncs":1}}}),
        ] {
            assert!(sanitize_operation_diagnostics(&absent).is_none());
        }
    }

    #[test]
    fn retry_storage_projects_actual_unix_and_windows_documents_without_inference() {
        for retry in [
            json!({"format":"quicksave-unix-capture-v4", "policy":"verified_remote_prefix",
                "fresh_source_bytes":1024,"replay_remote_bytes":0,"replay_local_bytes":256,
                "cache_hits":2,"retained_disk_bytes":512,"retained_disk_peak":2048,
                "peak_uploads":2,"chunks_during_upload":3,
                "pack_target_requested":4096,"pack_target_admitted":2048}),
            json!({"format":"retry_storage_v4","replay_policy":"verified_remote_prefix",
                "replay_remote_bytes":512,"replay_local_bytes":0,"cache_hits":0,"downloads":1,
                "disk_charged_bytes":1024,"disk_peak_bytes":2048,
                "disk_reserved_unwritten_bytes":0,"remote_reserved_bytes":4096}),
            json!({"format":"retry_storage_v5","replay_policy":"verified_remote_prefix"}),
            json!({"format":"retry_storage_v5"}),
            json!({"replay_remote_bytes":0}),
        ] {
            let mut raw = retry.clone();
            raw["path"] = json!("/private/source");
            raw["error"] = json!("private credential");
            raw["operation_id"] = json!("private operation");
            raw["capture_complete"] = json!("true");
            raw["waiting_on"] = json!("private stage");
            raw["quota_blocked"] = json!(true);
            let expected = json!({"retry_storage":retry});
            let projected =
                serde_json::to_value(operation_diagnostics(&json!({"retry_storage":raw.clone()})))
                    .unwrap();
            assert_eq!(projected, expected);
            assert_eq!(
                sanitize_operation_diagnostics(&json!({"retry_storage":raw})),
                Some(expected.clone())
            );
            assert_eq!(sanitize_operation_diagnostics(&expected), Some(expected));
        }
        for legacy in [json!({}), json!({"local_capture":{"read_bytes":0}})] {
            let projected = serde_json::to_value(operation_diagnostics(&legacy)).unwrap();
            assert!(projected.get("retry_storage").is_none());
        }
    }

    #[test]
    fn retry_storage_rejects_unbounded_numbers_literals_and_nested_private_documents() {
        let keys = [
            "fresh_source_bytes",
            "replay_remote_bytes",
            "replay_local_bytes",
            "cache_hits",
            "downloads",
            "retained_disk_bytes",
            "retained_disk_peak",
            "disk_charged_bytes",
            "disk_peak_bytes",
            "disk_reserved_unwritten_bytes",
            "remote_reserved_bytes",
            "peak_uploads",
            "chunks_during_upload",
            "pack_target_requested",
            "pack_target_admitted",
            "disk_limit_bytes",
            "replay_headroom_bytes",
            "working_disk_limit_bytes",
            "working_disk_reserved_bytes",
            "cache_limit_bytes",
            "cache_pack_limit",
            "remote_limit_bytes",
            "core_memory_limit_bytes",
            "replay_worker_limit",
            "replay_queue_limit",
            "remote_reserved",
            "retained_disk_allocated_bytes",
            "reserved_unwritten_bytes",
            "retained_objects",
            "retained_payload_objects",
            "retained_pack_objects",
            "cache_objects",
            "cache_reservation_bytes",
            "selected_files",
            "source_total_bytes",
            "completed_files",
            "durable_prefix_bytes",
            "download_bytes",
            "download_reservations",
            "active_downloads",
            "active_readers",
            "reader_limit",
            "peak_readers",
            "active_codecs",
            "codec_limit",
            "inflight_uploads",
            "active_upload_bytes",
            "upload_limit",
            "upload_byte_limit",
            "pending_payload_bytes",
            "retained_payload_bytes",
            "queued_messages",
            "capture_queue_limit",
            "elapsed_ms",
        ];
        for key in keys {
            for valid in [json!(0), json!(9007199254740991u64)] {
                let input = json!({"retry_storage":{key:valid}});
                assert_eq!(sanitize_operation_diagnostics(&input), Some(input));
            }
            for invalid in [
                json!(-1),
                json!(1.5),
                json!(9007199254740992u64),
                json!("3"),
                json!(true),
                json!(false),
                json!(null),
                json!([]),
                json!({"path":"private"}),
            ] {
                assert!(
                    sanitize_operation_diagnostics(&json!({"retry_storage":{key:invalid}}))
                        .is_none()
                );
            }
        }
        for invalid in [
            json!(null),
            json!([]),
            json!({}),
            json!(true),
            json!(1),
            json!("verified_remote_prefix/private"),
            json!("legacy_fixed_v1"),
            json!("retry_storage_v6"),
        ] {
            assert!(sanitize_operation_diagnostics(&json!({"retry_storage":{
                "policy":invalid,"replay_policy":invalid,"format":invalid,
                "error":"private", "disk_limit":42, "quota_blocked":true,
            }}))
            .is_none());
        }
        for input in [
            json!({"detail_json":{"retry_storage":{"replay_local_bytes":1}}}),
            json!({"retry_storage":{"detail_json":{"replay_remote_bytes":1}}}),
            json!({"retry_storage":[]}),
        ] {
            assert!(sanitize_operation_diagnostics(&input).is_none());
        }
    }

    #[test]
    fn periodic_retry_schemas_preserve_reported_limits_and_states_only() {
        for retry in [
            json!({"policy":"verified_remote_prefix", "disk_limit_bytes":4096,
                "replay_headroom_bytes":1024, "working_disk_limit_bytes":3072, "working_disk_reserved_bytes":512,
                "cache_limit_bytes":1024, "cache_pack_limit":2, "remote_limit_bytes":8192,
                "core_memory_limit_bytes":2048, "replay_worker_limit":1, "replay_queue_limit":1,
                "remote_reserved":0, "reserved_unwritten_bytes":0, "retained_disk_allocated_bytes":512,
                "download_bytes":64, "download_reservations":2, "resource_waiting":false,
                "capture_complete":false, "checkpoint_healthy":true, "waiting_on":"remote_replay"}),
            json!({"format":"retry_storage_v5", "replay_policy":"verified_remote_prefix",
                "fresh_source_bytes":100, "remote_reserved_bytes":0,
                "limits":{"disk_bytes":4096,"memory_bytes":2048,"cache_bytes":1024,"cache_packs":2,
                    "workers":1,"queued_requests":1,"max_references":256,"max_artifacts":32,"remote_bytes":8192}}),
        ] {
            let mut dirty = retry.clone();
            dirty["error"] = json!("private error");
            dirty["path"] = json!("/private/path");
            dirty["provider_id"] = json!("private id");
            dirty["quota_blocked"] = json!(true);
            if dirty["limits"].is_object() {
                dirty["limits"]["path"] = json!("private path");
                dirty["limits"]["header"] = json!({"secret":"private"});
                dirty["limits"]["resource_waiting"] = json!(true);
                dirty["limits"]["disk_limit_bytes"] = json!(99);
            }
            let expected = json!({"retry_storage":retry});
            let input = json!({"retry_storage":dirty});
            assert_eq!(
                serde_json::to_value(operation_diagnostics(&input)).unwrap(),
                expected
            );
            assert_eq!(
                sanitize_operation_diagnostics(&input),
                Some(expected.clone())
            );
            assert_eq!(sanitize_operation_diagnostics(&expected), Some(expected));
        }
        assert_eq!(
            sanitize_operation_diagnostics(&json!({"retry_storage":{
                "remote_reserved":null, "checkpoint_healthy":false, "resource_waiting":null, "limits":{}
            }})),
            Some(json!({"retry_storage":{"checkpoint_healthy":false}}))
        );
    }

    #[test]
    fn retry_nested_limits_are_bounded_and_never_coerce_booleans() {
        for key in [
            "disk_bytes",
            "memory_bytes",
            "cache_bytes",
            "cache_packs",
            "workers",
            "queued_requests",
            "max_references",
            "max_artifacts",
            "remote_bytes",
        ] {
            for valid in [json!(0), json!(9007199254740991u64)] {
                let input = json!({"retry_storage":{"limits":{key:valid}}});
                assert_eq!(sanitize_operation_diagnostics(&input), Some(input));
            }
            for invalid in [
                json!(-1),
                json!(1.5),
                json!(9007199254740992u64),
                json!("3"),
                json!(true),
                json!(false),
                json!(null),
                json!([]),
                json!({"path":"private"}),
            ] {
                assert!(sanitize_operation_diagnostics(
                    &json!({"retry_storage":{"limits":{key:invalid}}})
                )
                .is_none());
            }
        }
        for limits in [
            json!(null),
            json!([]),
            json!({}),
            json!(true),
            json!(0),
            json!("private"),
            json!({"header":{"disk_bytes":1}}),
        ] {
            assert!(
                sanitize_operation_diagnostics(&json!({"retry_storage":{"limits":limits}}))
                    .is_none()
            );
        }
    }

    #[test]
    fn retry_states_accept_only_boolean_tokens_and_exact_waiting_stages() {
        for key in ["resource_waiting", "capture_complete", "checkpoint_healthy"] {
            for value in [json!(false), json!(true)] {
                let input = json!({"retry_storage":{key:value}});
                assert_eq!(sanitize_operation_diagnostics(&input), Some(input));
            }
            for value in [
                json!(0),
                json!(1),
                json!(-1),
                json!(1.5),
                json!("true"),
                json!("false"),
                json!(null),
                json!([]),
                json!({}),
            ] {
                assert!(
                    sanitize_operation_diagnostics(&json!({"retry_storage":{key:value}})).is_none()
                );
            }
        }
        for stage in [
            "upload_capacity",
            "retained_disk",
            "pack_capacity",
            "retry_recovery",
            "capture",
            "remote_replay",
            "compression",
            "provider_completion",
            "publication_verification",
            "manifest_commit",
        ] {
            let input = json!({"retry_storage":{"waiting_on":stage}});
            assert_eq!(sanitize_operation_diagnostics(&input), Some(input));
        }
        for value in [
            json!(true),
            json!(false),
            json!(0),
            json!(1),
            json!(null),
            json!([]),
            json!({}),
            json!("disk_full"),
            json!("network_starved"),
            json!("provider_revoked"),
            json!("retained_disk/private"),
            json!(" upload_capacity"),
            json!("UPLOAD_CAPACITY"),
        ] {
            assert!(
                sanitize_operation_diagnostics(&json!({"retry_storage":{"waiting_on":value}}))
                    .is_none()
            );
        }
    }

    #[test]
    fn diagnostics_allowlist_preserves_zero_and_omits_missing_invalid_and_private_values() {
        let source = json!({
            "path":"/private/source", "error":"secret",
            "local_capture": {"read_bytes":0,"retained_bytes":12,"hash_reuse_bytes":-1,
                "completed_receipt_bytes":"12", "inherited_chunk_bytes":9007199254740992u64,
                "secret":"credential"},
            "pipeline":{"io":{"file_syncs":3,"readback_bytes":7,
                "verification_pool_workers":2,"workload":"private/path", "file_sync_max_us":1.5}}
        });
        assert_eq!(
            serde_json::to_value(operation_diagnostics(&source)).unwrap(),
            json!({
                "capture":{"read_bytes":0,"retained_bytes":12},
                "restore":{"file_syncs":3,"readback_bytes":7,"verification_pool_workers":2}
            })
        );
        for absent in [
            json!(null),
            json!({}),
            json!({"local_capture":[]}),
            json!({"pipeline":{"io":{"readback_bytes":true}}}),
        ] {
            assert!(operation_diagnostics(&absent).is_none());
        }
    }
}

pub const MAX_CHILDREN_PER_JOB: usize = 128;
pub const MAX_SELECTED_APPS: usize = 4096;
pub const MAX_NATIVE_SELECTION_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceFrozenSelection {
    selected_paths: Vec<String>,
}

impl SourceFrozenSelection {
    /// The result is passed only to source `PrepareDeletion`; source inventory,
    /// dependency expansion, repository ownership and authentication still run.
    pub fn known_paths(selected: &[SourceDeletionSelection]) -> Result<Self> {
        ensure!(
            !selected.is_empty() && selected.len() <= 1000,
            "Select 1–1000 exact source backups per deletion preview"
        );
        let mut paths = BTreeSet::new();
        let mut bundle_ids = BTreeSet::new();
        for item in selected {
            crate::catalog_control::safe_app_id(&item.app_id)?;
            canonical_uuid(&item.bundle_id)?;
            ensure!(
                bundle_ids.insert(&item.bundle_id),
                "A bundle identity occurs more than once in the deletion selection"
            );
            paths.insert(format!("/catalog/{}/{}", item.app_id, item.bundle_id));
        }
        Ok(Self {
            selected_paths: paths.into_iter().collect(),
        })
    }

    /// Resume exactly this authenticated pending source FullDeletionPlan. It is
    /// never translated back into "all current backups for these apps".
    pub fn pending_deletion(plan_id: &str) -> Result<Self> {
        canonical_uuid(plan_id)?;
        Ok(Self {
            selected_paths: vec![format!("/pending-deletions/{plan_id}")],
        })
    }

    pub fn paths(&self) -> &[String] {
        &self.selected_paths
    }

    pub fn prepare_params(&self) -> serde_json::Value {
        serde_json::json!({"target":"cloud","selected_paths":self.selected_paths})
    }
}

fn canonical_uuid(value: &str) -> Result<()> {
    ensure!(
        value.len() == 36
            && value.bytes().enumerate().all(|(i, byte)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
                }
            }),
        "Expected a canonical source operation/bundle identity"
    );
    Ok(())
}

#[cfg(unix)]
mod source {
    use super::*;
    use noland_state_agent::{native_host::NativeSelection, StateAgent};
    use noland_state_core::{OperationMetrics, OperationRecord};
    use serde_json::{json, Value};
    use std::{sync::Arc, time::Duration};
    use uuid::Uuid;

    #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SourceOperationKind {
        Backup,
        Restore,
        DeleteCloud,
    }

    impl SourceOperationKind {
        pub fn source_kind(self) -> &'static str {
            match self {
                Self::Backup => "backup",
                Self::Restore => "restore",
                Self::DeleteCloud => "delete",
            }
        }
    }

    /// Native-private fixed binding. Never deserialize this from JS as authority.
    /// `native_selection_digest` is the canonical typed NativeSelection digest,
    /// not a hash of a UI file list. For deletion it is the FullDeletionPlan
    /// digest, verified by the mandatory authenticator.
    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ParentNativeBinding {
        pub parent_id: Uuid,
        pub job_id: Uuid,
        pub source_operation_id: Uuid,
        pub native_plan_id: Uuid,
        pub provider_id: String,
        pub provider_scope: String,
        pub app_id: String,
        pub kind: SourceOperationKind,
        pub native_selection_digest: String,
        pub roots_fingerprint: String,
        pub source_revision: String,
        pub mode: Option<String>,
        pub bundle_id: Option<Uuid>,
    }

    impl ParentNativeBinding {
        pub fn validate(&self) -> Result<()> {
            crate::catalog_control::safe_app_id(&self.app_id)?;
            ensure!(
                !self.provider_id.is_empty()
                    && self.provider_id.len() <= 128
                    && !self.provider_id.chars().any(char::is_control)
                    && !self.source_revision.is_empty()
                    && self.source_revision.len() <= 512
                    && !self.source_revision.chars().any(char::is_control),
                "Invalid parent native provider/revision binding"
            );
            for digest in [
                &self.provider_scope,
                &self.native_selection_digest,
                &self.roots_fingerprint,
            ] {
                ensure!(
                    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "Invalid parent native scope digest"
                );
            }
            ensure!(
                self.kind != SourceOperationKind::Restore || self.bundle_id.is_some(),
                "Restore binding lacks its frozen bundle ID"
            );
            ensure!(
                self.kind == SourceOperationKind::DeleteCloud && self.mode.is_none()
                    || self.kind != SourceOperationKind::DeleteCloud
                        && matches!(
                            self.mode.as_deref(),
                            Some("complete_application" | "personal_state" | "custom")
                        ),
                "Parent binding lacks an exact source operation mode"
            );
            Ok(())
        }
    }

    /// No default/unsigned implementation exists. `verify_record` must verify the
    /// actual source's authenticated idempotent submission (or loaded deletion
    /// plan), in addition to the parent's signed fixed plan. `verify_observation`
    /// may reuse that pinned native authentication, never a DB JSON claim alone.
    /// It must check that the parent/provider/root authority remains valid.
    pub trait SourceBindingAuthenticator: Send + Sync + 'static {
        fn verify_record(
            &self,
            expected: &ParentNativeBinding,
            actual: &OperationRecord,
        ) -> Result<()>;
        fn verify_observation(
            &self,
            expected: &ParentNativeBinding,
            actual: &SourceRecordIdentity,
        ) -> Result<()>;
        fn verify_absence(&self, expected: &ParentNativeBinding) -> Result<()>;
        /// Validate the retained native exact-ID cancellation capability, not
        /// current provider write/root authority. Revocation must stop writes,
        /// not prevent us from draining the already-owned source worker.
        fn verify_cancellation(&self, expected: &ParentNativeBinding) -> Result<()>;
    }

    /// No detail_json, keys, token, source path list, hashes or provider session.
    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SourceRecordIdentity {
        pub source_operation_id: Uuid,
        pub kind: String,
        pub app_id: Option<String>,
        pub state: String,
        pub updated_at: String,
    }

    #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SourceLifecycle {
        Queued,
        Running,
        Completed,
        Failed,
        Cancelled,
        Interrupted,
        Unknown,
    }

    impl SourceLifecycle {
        pub fn from_source(state: &str) -> Self {
            match state {
                "QUEUED" | "REQUESTED" => Self::Queued,
                "DISCOVERING"
                | "RECONCILING"
                | "SNAPSHOTTING"
                | "HASHING"
                | "CAPTURING_AND_UPLOADING"
                | "PACKING"
                | "UPLOADING"
                | "COMMITTING"
                | "CHECKPOINTING"
                | "FETCHING_MANIFEST"
                | "CHECKING_PREREQUISITES"
                | "DOWNLOADING"
                | "VERIFYING"
                | "MATERIALIZING"
                | "WAITING_FOR_QUIESCE"
                | "CREATING_ROLLBACK_POINT"
                | "APPLYING"
                | "VALIDATING"
                | "ROLLING_BACK"
                | "RUNNING"
                | "BACKING_UP_DIRTY_APPS"
                | "UPLOADING_SEAL"
                | "COMMITTING_SEAL" => Self::Running,
                "COMPLETED" | "SEALED" => Self::Completed,
                "FAILED" | "ROLLED_BACK" => Self::Failed,
                "CANCELLED" => Self::Cancelled,
                "INTERRUPTED" => Self::Interrupted,
                _ => Self::Unknown,
            }
        }
        pub fn terminal(self) -> bool {
            matches!(
                self,
                Self::Completed | Self::Failed | Self::Cancelled | Self::Interrupted
            )
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SourceProgress {
        pub phase: String,
        pub completed_units: u64,
        pub total_units: Option<u64>,
        pub unit: Option<String>,
        /// Exact source metrics, not progress-derived percentages.
        pub metrics: Option<OperationMetrics>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SourceOperationStatus {
        pub identity: SourceRecordIdentity,
        pub lifecycle: SourceLifecycle,
        pub worker_running: bool,
        pub cancel_requested: bool,
        pub progress: Option<SourceProgress>,
    }

    impl SourceOperationStatus {
        pub fn terminal_and_drained(&self) -> bool {
            self.lifecycle.terminal() && !self.worker_running
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(tag = "presence", rename_all = "snake_case")]
    pub enum SourceObservation {
        Absent { source_operation_id: Uuid },
        Present { status: Box<SourceOperationStatus> },
    }

    /// Borrowing the actual agent keeps its actual StateDb/worker owner alive.
    /// No separate SQLite file is opened and no production state is searched.
    pub struct SourceOperationShadow {
        agent: Arc<StateAgent>,
        authenticator: Arc<dyn SourceBindingAuthenticator>,
    }

    impl SourceOperationShadow {
        pub fn from_agent(
            agent: Arc<StateAgent>,
            authenticator: Arc<dyn SourceBindingAuthenticator>,
        ) -> Result<Self> {
            ensure!(
                agent.config.native_host && !agent.config.converge_complete_backups,
                "Operation control requires an additive-history native source agent"
            );
            Ok(Self {
                agent,
                authenticator,
            })
        }

        /// Explicit reattachment read only: full native selection stays native.
        /// Polling uses `projected_operation(false)` instead of loading 250k keys.
        pub fn binding(&self, expected: &ParentNativeBinding) -> Result<Value> {
            expected.validate()?;
            let record = self
                .agent
                .db
                .get_operation(expected.source_operation_id)?
                .context("Original source operation is unavailable")?;
            check_record(expected, &record)?;
            self.authenticator.verify_record(expected, &record)?;
            if expected.kind != SourceOperationKind::DeleteCloud {
                ensure!(
                    record.detail_json["mode"].as_str() == expected.mode.as_deref(),
                    "Original source mode is missing or differs from its frozen parent"
                );
                let selection = NativeSelection::parse(&record.detail_json["native_selection"])?;
                let bytes = selection_bytes(&selection)?;
                ensure!(
                    blake3::hash(&bytes).to_hex().as_str() == expected.native_selection_digest
                        && selection.roots_fingerprint == expected.roots_fingerprint,
                    "Source operation differs from the parent's frozen native selection"
                );
                if expected.kind == SourceOperationKind::Backup {
                    ensure!(
                        selection.snapshot_identity.as_deref()
                            == Some(expected.source_revision.as_str()),
                        "Source capture revision differs from the approved parent plan"
                    );
                }
            } else {
                ensure!(
                    record.detail_json["target"] == "cloud",
                    "Native cloud deletion cannot reattach local source deletion"
                );
            }
            // Allowlist only; never copy source detail_json/session/results.
            Ok(json!({
                "sourceOperationId":expected.source_operation_id,
                "parentId":expected.parent_id, "jobId":expected.job_id,
                "nativePlanId":expected.native_plan_id, "providerId":expected.provider_id,
                "appId":expected.app_id, "kind":expected.kind,
                "sourceRevision":expected.source_revision,
                "mode":expected.mode,
                "bundleId":expected.bundle_id,
            }))
        }

        pub fn observe(&self, expected: &ParentNativeBinding) -> Result<SourceObservation> {
            self.observe_inner(expected, false)
        }

        fn observe_inner(
            &self,
            expected: &ParentNativeBinding,
            cancellation_capability: bool,
        ) -> Result<SourceObservation> {
            expected.validate()?;
            let Some(record) = self
                .agent
                .db
                .projected_operation(expected.source_operation_id, false)?
            else {
                if cancellation_capability {
                    self.authenticator.verify_cancellation(expected)?;
                } else {
                    self.authenticator.verify_absence(expected)?;
                }
                ensure!(
                    !self
                        .agent
                        .operations
                        .is_running(expected.source_operation_id),
                    "Source worker exists without its durable operation row"
                );
                return Ok(SourceObservation::Absent {
                    source_operation_id: expected.source_operation_id,
                });
            };
            check_record(expected, &record)?;
            ensure!(
                record.state.len() <= 128 && !record.state.chars().any(char::is_control),
                "Invalid source operation lifecycle"
            );
            let identity = SourceRecordIdentity {
                source_operation_id: record.operation_id,
                kind: record.kind,
                app_id: record.app_id.map(|app| app.to_string()),
                state: record.state,
                updated_at: record.updated_at.to_rfc3339(),
            };
            if cancellation_capability {
                self.authenticator.verify_cancellation(expected)?;
            } else {
                self.authenticator.verify_observation(expected, &identity)?;
            }
            let progress = self
                .agent
                .db
                .get_operation_progress(expected.source_operation_id)?
                .map(|progress| {
                    ensure!(
                        progress.phase.len() <= 128
                            && !progress.phase.chars().any(char::is_control)
                            && progress.unit.as_ref().is_none_or(|unit| {
                                unit.len() <= 64 && !unit.chars().any(char::is_control)
                            }),
                        "Source progress is outside its non-secret bounds"
                    );
                    Ok::<_, anyhow::Error>(SourceProgress {
                        phase: progress.phase,
                        completed_units: progress.completed_units,
                        total_units: progress.total_units,
                        unit: progress.unit,
                        metrics: self
                            .agent
                            .db
                            .get_operation_metrics(expected.source_operation_id)?,
                    })
                })
                .transpose()?;
            Ok(SourceObservation::Present {
                status: Box::new(SourceOperationStatus {
                    lifecycle: SourceLifecycle::from_source(&identity.state),
                    worker_running: self
                        .agent
                        .operations
                        .is_running(expected.source_operation_id),
                    cancel_requested: self
                        .agent
                        .operations
                        .cancel_requested(expected.source_operation_id),
                    identity,
                    progress,
                }),
            })
        }

        pub fn observe_page(
            &self,
            expected: &[ParentNativeBinding],
        ) -> Result<Vec<SourceObservation>> {
            ensure!(
                !expected.is_empty() && expected.len() <= MAX_CHILDREN_PER_JOB,
                "Source operation observation page must contain 1–128 fixed children"
            );
            let mut ids = BTreeSet::new();
            for child in expected {
                ensure!(
                    ids.insert(child.source_operation_id),
                    "Duplicate source child ID"
                );
            }
            expected
                .iter()
                .map(|binding| self.observe(binding))
                .collect()
        }

        /// Sends cancellation to the ACTUAL source manager and waits for its
        /// joined worker/finalizer lease to disappear. Timeout is an error, never
        /// a terminal status or permission to release source handles.
        pub async fn cancel_and_drain(
            &self,
            expected: &ParentNativeBinding,
            timeout: Duration,
        ) -> Result<SourceObservation> {
            ensure!(
                !timeout.is_zero() && timeout <= Duration::from_secs(120),
                "Source drain timeout must be 1ns–120s"
            );
            expected.validate()?;
            self.authenticator.verify_cancellation(expected)?;
            let before = self.observe_inner(expected, true)?;
            if matches!(&before, SourceObservation::Absent { .. }) {
                return Ok(before);
            }
            self.agent.operations.cancel(expected.source_operation_id);
            tokio::time::timeout(timeout, async {
                while self
                    .agent
                    .operations
                    .is_running(expected.source_operation_id)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .context("Source cancellation is still draining; retain native ownership")?;
            self.observe_inner(expected, true)
        }
    }

    fn check_record(expected: &ParentNativeBinding, record: &OperationRecord) -> Result<()> {
        ensure!(
            record.operation_id == expected.source_operation_id
                && record.kind == expected.kind.source_kind()
                && (expected.kind == SourceOperationKind::DeleteCloud
                    || record.app_id.as_ref().map(|app| app.as_str())
                        == Some(expected.app_id.as_str())),
            "Actual source record belongs to another native parent/child selection"
        );
        if expected.kind == SourceOperationKind::Restore
            && !record.detail_json.is_null()
            && record.detail_json.get("bundle_id").is_some()
        {
            ensure!(
                record.detail_json["bundle_id"]
                    .as_str()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    == expected.bundle_id,
                "Actual restore record belongs to another frozen bundle"
            );
        }
        if expected.kind != SourceOperationKind::DeleteCloud
            && record.detail_json.get("mode").is_some()
        {
            ensure!(
                record.detail_json["mode"].as_str() == expected.mode.as_deref(),
                "Actual source operation mode differs from the frozen parent plan"
            );
        }
        Ok(())
    }

    fn selection_bytes(selection: &NativeSelection) -> Result<Vec<u8>> {
        // Source NativeSelection parsing already bounds file count; count the
        // serialized document before allocating another native-private buffer.
        struct Count(usize);
        impl std::io::Write for Count {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0 = self
                    .0
                    .checked_add(bytes.len())
                    .ok_or_else(|| std::io::Error::other("Native selection size overflow"))?;
                if self.0 > MAX_NATIVE_SELECTION_BYTES {
                    return Err(std::io::Error::other(
                        "Native selection exceeds its private bound",
                    ));
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        serde_json::to_writer(&mut Count(0), selection)?;
        Ok(serde_json::to_vec(selection)?)
    }

    pub fn native_selection_digest(selection: &NativeSelection) -> Result<String> {
        let bytes = selection_bytes(selection)?;
        let value = serde_json::from_slice(&bytes)?;
        let validated = NativeSelection::parse(&value)?;
        Ok(blake3::hash(&selection_bytes(&validated)?)
            .to_hex()
            .to_string())
    }
}

#[cfg(unix)]
pub use source::*;

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn multi_bundle_paths_keep_original_app_and_exact_bundle_ids() {
        let selected = vec![
            SourceDeletionSelection {
                app_id: "desktop:one".into(),
                bundle_id: "00000000-0000-0000-0000-000000000001".into(),
            },
            SourceDeletionSelection {
                app_id: "steam:22".into(),
                bundle_id: "00000000-0000-0000-0000-000000000002".into(),
            },
        ];
        let frozen = SourceFrozenSelection::known_paths(&selected).unwrap();
        assert_eq!(frozen.paths().len(), 2);
        assert!(frozen.paths().contains(&format!(
            "/catalog/{}/{}",
            selected[0].app_id, selected[0].bundle_id
        )));
        assert_eq!(frozen.prepare_params()["target"], "cloud");
        let resume = SourceFrozenSelection::pending_deletion(&selected[0].bundle_id).unwrap();
        assert_eq!(
            resume.paths(),
            &[format!("/pending-deletions/{}", selected[0].bundle_id)]
        );
    }

    #[test]
    fn exact_selection_helper_never_enables_globs_traversal_or_duplicate_bundle_ids() {
        for app in ["*", "_all", "../escape", "game/*", "game\\child", "game?"] {
            assert!(
                SourceFrozenSelection::known_paths(&[SourceDeletionSelection {
                    app_id: app.into(),
                    bundle_id: "00000000-0000-0000-0000-000000000001".into(),
                }])
                .is_err()
            );
        }
        let item = SourceDeletionSelection {
            app_id: "desktop:one".into(),
            bundle_id: "00000000-0000-0000-0000-000000000001".into(),
        };
        assert!(SourceFrozenSelection::known_paths(&[item.clone(), item]).is_err());
        assert!(SourceFrozenSelection::pending_deletion("../other").is_err());
    }
}

#[cfg(all(test, unix))]
mod source_tests {
    use super::*;
    use chrono::Utc;
    use noland_state_agent::{
        native_host::{native_file_id, NativeSelection},
        AgentConfig, StateAgent,
    };
    use noland_state_core::{AppId, OperationProgress, OperationRecord};
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use uuid::Uuid;

    struct FixtureAuthenticator {
        allow: AtomicBool,
        expected: ParentNativeBinding,
    }
    impl FixtureAuthenticator {
        fn check(&self, binding: &ParentNativeBinding) -> Result<()> {
            ensure!(
                self.allow.load(Ordering::SeqCst) && binding == &self.expected,
                "Fixture native authentication rejected this exact binding"
            );
            Ok(())
        }
    }
    impl SourceBindingAuthenticator for FixtureAuthenticator {
        fn verify_record(
            &self,
            expected: &ParentNativeBinding,
            actual: &OperationRecord,
        ) -> Result<()> {
            self.check(expected)?;
            ensure!(
                actual.detail_json["submission_binding"] == "fixture-source-MAC",
                "Fixture source submission authentication is missing"
            );
            Ok(())
        }
        fn verify_observation(
            &self,
            expected: &ParentNativeBinding,
            _: &SourceRecordIdentity,
        ) -> Result<()> {
            self.check(expected)
        }
        fn verify_absence(&self, expected: &ParentNativeBinding) -> Result<()> {
            self.check(expected)
        }
        fn verify_cancellation(&self, expected: &ParentNativeBinding) -> Result<()> {
            ensure!(
                expected == &self.expected,
                "Fixture cancellation scope changed"
            );
            Ok(())
        }
    }

    fn fixture() -> (
        tempfile::TempDir,
        Arc<StateAgent>,
        ParentNativeBinding,
        NativeSelection,
        Arc<FixtureAuthenticator>,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(temp.path()).unwrap();
        let mut config = AgentConfig::isolated(path);
        config.native_host = true;
        config.converge_complete_backups = false;
        // Match native-host initialization: AgentPaths::ensure_dirs alone uses
        // ordinary directory modes, which the native SQLite privacy gate must
        // reject. Create private fixture directories before boot, never relax
        // the database policy or repair permissions after opening it.
        for directory in [
            &config.paths.state_root,
            &config.paths.run_root,
            &config.paths.staging,
            &config.paths.snapshots,
            &config.paths.packs,
            &config.paths.restore,
            &config.paths.checkpoints,
            &config.paths.cache,
        ] {
            quicksave_platform::ensure_private_directory(directory).unwrap();
        }
        let agent = Arc::new(StateAgent::boot(config).unwrap());
        // Deliberately exercise a legacy selection with absent optional coverage;
        // source format extensions must not silently invent whole-app coverage.
        let selection: NativeSelection = serde_json::from_value(json!({
            "version":1, "file_keys":[{"logical_root":"$HOME","relative_path":"save.dat"}],
            "roots_fingerprint":"e".repeat(64),"destination":null,"destination_identity":null,
            "snapshot_identity":"fixture-index-revision-1",
            "expected_files":[{
                "id":native_file_id("$HOME","save.dat"),"size":3,
                "fileHash":format!("blake3:{}","a".repeat(64)),
            }],
            "capture_scope":null,
        }))
        .unwrap();
        let binding = ParentNativeBinding {
            parent_id: Uuid::new_v4(),
            job_id: Uuid::new_v4(),
            source_operation_id: Uuid::new_v4(),
            native_plan_id: Uuid::new_v4(),
            provider_id: "fixture-provider".into(),
            provider_scope: "b".repeat(64),
            app_id: "desktop:fixture".into(),
            kind: SourceOperationKind::Backup,
            native_selection_digest: native_selection_digest(&selection).unwrap(),
            roots_fingerprint: selection.roots_fingerprint.clone(),
            source_revision: selection.snapshot_identity.clone().unwrap(),
            mode: Some("complete_application".into()),
            bundle_id: None,
        };
        let auth = Arc::new(FixtureAuthenticator {
            allow: AtomicBool::new(true),
            expected: binding.clone(),
        });
        (temp, agent, binding, selection, auth)
    }

    fn persist(
        agent: &StateAgent,
        binding: &ParentNativeBinding,
        selection: &NativeSelection,
        state: &str,
    ) {
        agent
            .db
            .upsert_operation(&OperationRecord {
                operation_id: binding.source_operation_id,
                kind: "backup".into(),
                app_id: Some(AppId(binding.app_id.clone())),
                state: state.into(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                last_error: None,
                detail_json: json!({
                    "app_id":binding.app_id,"mode":"complete_application",
                    "native_selection":selection,"submission_binding":"fixture-source-MAC",
                    "private_provider_output":"never-project-this",
                }),
            })
            .unwrap();
    }

    #[test]
    fn actual_source_db_projection_preserves_unknown_and_does_not_emit_private_details() {
        let (_temp, agent, binding, selection, auth) = fixture();
        persist(&agent, &binding, &selection, "FUTURE_SOURCE_STATE");
        let shadow = SourceOperationShadow::from_agent(Arc::clone(&agent), auth).unwrap();
        let SourceObservation::Present { status } = shadow.observe(&binding).unwrap() else {
            panic!("present source row");
        };
        assert_eq!(status.lifecycle, SourceLifecycle::Unknown);
        assert!(!status.terminal_and_drained());
        let json = serde_json::to_string(&status).unwrap();
        assert!(!json.contains("native_selection"));
        assert!(!json.contains("never-project-this"));
        let attached = shadow.binding(&binding).unwrap();
        assert!(!attached.to_string().contains("submission_binding"));
        assert!(!attached.to_string().contains("save.dat"));
    }

    #[test]
    fn source_binding_and_authenticator_both_reject_changed_plans() {
        let (_temp, agent, binding, mut selection, auth) = fixture();
        persist(&agent, &binding, &selection, "INTERRUPTED");
        let shadow = SourceOperationShadow::from_agent(Arc::clone(&agent), auth.clone()).unwrap();
        shadow.binding(&binding).unwrap();
        selection.snapshot_identity = Some("late-added-index-generation".into());
        persist(&agent, &binding, &selection, "INTERRUPTED");
        assert!(shadow.binding(&binding).is_err());
        auth.allow.store(false, Ordering::SeqCst);
        assert!(shadow.observe(&binding).is_err());
    }

    #[test]
    fn native_observation_uses_real_source_progress_without_synthetic_percentages() {
        let (_temp, agent, binding, selection, auth) = fixture();
        persist(&agent, &binding, &selection, "UPLOADING");
        let mut progress = OperationProgress::new("uploading", 17);
        progress.unit = Some("bytes".into());
        progress.total_units = Some(33);
        progress.detail_json = json!({"private_secret":"fixture-only-never-project"});
        agent
            .db
            .set_operation_progress(binding.source_operation_id, Some(&progress))
            .unwrap();
        let shadow = SourceOperationShadow::from_agent(agent, auth).unwrap();
        let SourceObservation::Present { status } = shadow.observe(&binding).unwrap() else {
            panic!("present row");
        };
        let actual = status.progress.unwrap();
        assert_eq!(actual.completed_units, 17);
        assert_eq!(actual.total_units, Some(33));
        let text = serde_json::to_string(&actual).unwrap();
        assert!(!text.contains("percent"));
        assert!(!text.contains("private_secret"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_drains_the_actual_source_manager_even_after_write_authority_revocation() {
        use noland_state_agent::operation_manager::OperationLane;
        use std::time::Duration;
        let (_temp, agent, binding, selection, auth) = fixture();
        persist(&agent, &binding, &selection, "RUNNING");
        let cancelled = Arc::clone(&agent);
        let failed = Arc::clone(&agent);
        let id = binding.source_operation_id;
        assert!(agent.operations.spawn_cancellable_on_lane(
            id,
            OperationLane::Transfer,
            async { std::future::pending::<()>().await },
            move || {
                let mut row = cancelled.db.get_operation(id).unwrap().unwrap();
                row.state = "CANCELLED".into();
                cancelled.db.upsert_operation(&row).unwrap();
            },
            move |_| {
                let mut row = failed.db.get_operation(id).unwrap().unwrap();
                row.state = "FAILED".into();
                failed.db.upsert_operation(&row).unwrap();
            },
        ));
        let shadow = SourceOperationShadow::from_agent(Arc::clone(&agent), auth.clone()).unwrap();
        let SourceObservation::Present { status } = shadow.observe(&binding).unwrap() else {
            panic!("actual row");
        };
        assert!(status.worker_running);
        auth.allow.store(false, Ordering::SeqCst);
        assert!(
            shadow.observe(&binding).is_err(),
            "revoked write authority cannot authorize new work"
        );
        let SourceObservation::Present { status } = shadow
            .cancel_and_drain(&binding, Duration::from_secs(5))
            .await
            .unwrap()
        else {
            panic!("cancelled actual source row");
        };
        assert_eq!(status.lifecycle, SourceLifecycle::Cancelled);
        assert!(status.terminal_and_drained());
        assert!(!agent.operations.is_running(id));
    }
}
