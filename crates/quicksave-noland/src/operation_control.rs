// SPDX-License-Identifier: GPL-3.0-only
//! Desktop projection of No Land operation diagnostics.

use serde::Serialize;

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
    pack_file_switches,
    records_during_plan_sync,
    first_upload_ms,
    capture_wait_us,
    capture_durability_us,
    plan_persist_duration_ms,
    ready_wait_us,
    codec_admission_backpressure_us,
    upload_backpressure_us,
    upload_slot_starvation_ms,
    dedicated_file_records,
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
    assembly_input_wait_us,
    assembly_write_wait_us,
    assembly_deferrals,
    assembly_bypasses,
    overlapped_publications,
    pipeline_setup_us,
    pipeline_transfer_us,
    pipeline_finalize_us,
    write_us,
    inline_hash_us,
    pack_decode_us,
    publication_capacity_wait_us,
    publication_drain_wait_us,
    publication_join_us,
    commit_database_us,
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
    inline_verified_bytes,
    reorder_budget_bytes,
    reorder_peak_bytes,
    reorder_peak_chunks,
    reorder_recovered_bytes,
    reorder_budget_exhaustions,
    reorder_gap_us,
    reorder_file_limit_hits,
    reorder_pool_limit_hits,
    reorder_current_bytes,
    sequential_bytes,
    gap_closures,
    packs_started,
    packs_decoded,
    packs_assembled,
    max_stream_us,
    max_assembly_tail_us,
    stream_idle_us,
    post_delivery_us,
    scheduling_peak_active_files,
    scheduling_peak_blocked_files,
    scheduling_redirects,
    scheduling_speculative,
    scheduling_gap_dispatches,
    scheduling_pressure_events,
    scheduling_decision_us,
    scheduling_feedback_us,
    scheduling_build_us,
    first_byte_us,
    last_byte_us,
    delivery_span_us,
    stream_active_us,
    stream_worker_us,
    delivered_bytes,
    stream_restarts,
    initial_download_limit,
    adaptive_download_limit,
    download_limit_reductions,
    download_limit_increases,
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
    captured_prefix_bytes,
    checkpoint_saves,
    checkpoint_deferred,
    checkpoint_size_walks,
    checkpoint_serialized_bytes,
    checkpoint_serialize_us,
    checkpoint_store_us,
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
    restart_only: Option<bool>,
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
        let restart_only = source["restart_only"].as_bool();
        let waiting_on = match source["waiting_on"].as_str() {
            Some("upload_capacity") => Some("upload_capacity"),
            Some("retained_disk") => Some("retained_disk"),
            Some("pack_capacity") => Some("pack_capacity"),
            Some("retry_recovery") => Some("retry_recovery"),
            Some("capture") => Some("capture"),
            Some("checkpoint") => Some("checkpoint"),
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
            && restart_only.is_none()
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
            restart_only,
            waiting_on,
        })
    }
}

diagnostic_counters!(DeletionDiagnostics {
    validated_packs,
    completed_objects,
    total_objects,
    verified_objects,
    completed_packs,
    total_packs,
    verified_absent_bytes,
    total_bytes,
    elapsed_ms,
});

#[derive(Debug, Serialize)]
pub(crate) struct OperationDiagnostics {
    #[serde(skip_serializing_if = "Option::is_none")]
    readiness: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deletion: Option<DeletionDiagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture: Option<CaptureDiagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore: Option<RestoreDiagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_storage: Option<RetryStorageDiagnostics>,
}

fn restore_readiness(value: &serde_json::Value) -> Option<&'static str> {
    match value.as_str()? {
        "files_only" => Some("files_only"),
        "reconstruction_unverified" => Some("reconstruction_unverified"),
        _ => None,
    }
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
    let io = &detail["pipeline"]["io"];
    let mut restore = RestoreDiagnostics::project(io);
    if let Some(database) = io["commit"]["database_us"]
        .as_u64()
        .filter(|&n| n <= 9_007_199_254_740_991)
    {
        restore
            .get_or_insert_with(Default::default)
            .commit_database_us = Some(database);
    }
    let retry_storage = RetryStorageDiagnostics::project(&detail["retry_storage"]);
    let deletion = DeletionDiagnostics::project(&detail["deletion"]);
    let readiness = restore_readiness(&detail["native_restore_readiness"]);
    (capture.is_some()
        || restore.is_some()
        || retry_storage.is_some()
        || deletion.is_some()
        || readiness.is_some())
    .then_some(OperationDiagnostics {
        readiness,
        deletion,
        capture,
        restore,
        retry_storage,
    })
}

/// Re-sanitize an already-projected diagnostics envelope.
/// Service callers pass activity["diagnostics"], NOT the activity or raw detail_json.
/// Unknown fields and invalid numbers are omitted; repeated projection is idempotent.
pub fn sanitize_operation_diagnostics(value: &serde_json::Value) -> Option<serde_json::Value> {
    let capture = CaptureDiagnostics::project(&value["capture"]);
    let restore = RestoreDiagnostics::project(&value["restore"]);
    let retry_storage = RetryStorageDiagnostics::project(&value["retry_storage"]);
    let deletion = DeletionDiagnostics::project(&value["deletion"]);
    let readiness = restore_readiness(&value["readiness"]);
    if capture.is_none()
        && restore.is_none()
        && retry_storage.is_none()
        && deletion.is_none()
        && readiness.is_none()
    {
        return None;
    }
    serde_json::to_value(OperationDiagnostics {
        readiness,
        deletion,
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
            "reserved_bytes":2048,"reserved_byte_limit":4096,
            "pack_file_switches":3,"dedicated_file_records":17,
            "records_during_plan_sync":12,"first_upload_ms":35,"ready_wait_us":0});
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
            "captured_prefix_bytes",
            "checkpoint_saves",
            "checkpoint_deferred",
            "checkpoint_size_walks",
            "checkpoint_serialized_bytes",
            "checkpoint_serialize_us",
            "checkpoint_store_us",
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
        for key in [
            "resource_waiting",
            "capture_complete",
            "checkpoint_healthy",
            "restart_only",
        ] {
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
                "commit":{"database_us":13,"private":"secret"},"assembly_bypasses":1,"pipeline_finalize_us":42,
                "reorder_recovered_bytes":8,"delivery_span_us":0,"stream_restarts":"private",
                "verification_pool_workers":2,"workload":"private/path", "file_sync_max_us":1.5}}
        });
        assert_eq!(
            serde_json::to_value(operation_diagnostics(&source)).unwrap(),
            json!({
                "capture":{"read_bytes":0,"retained_bytes":12},
                "restore":{"file_syncs":3,"readback_bytes":7,"verification_pool_workers":2,
                    "commit_database_us":13,"assembly_bypasses":1,"pipeline_finalize_us":42,
                    "reorder_recovered_bytes":8,"delivery_span_us":0}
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
