//! SQLite `EXPLAIN QUERY PLAN` and index verification tests before and after `ANALYZE` across a
//! populated synthetic schema (`api_keys`, `list_groups`, `list_sources`, `source_snapshots`,
//! `export_endpoints`, `sync_logs`, `audit_logs`).

use std::collections::BTreeSet;

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection,
    DbBackend, EntityTrait, PaginatorTrait as _, QueryFilter, QueryOrder, QuerySelect, QueryTrait,
};
use uuid::Uuid;

use simply_dns_list::api::logs_settings::{AuditLogQuery, audit_log_select};
use simply_dns_list::crypto::sha256_hex;
use simply_dns_list::decompress::compress_snapshot_gzip;
use simply_dns_list::entities::{
    api_key, audit_log, exclusion_group, exclusion_source, exclusion_source_snapshot,
    export_endpoint, list_group, list_source,
    prelude::{
        ApiKey, AuditLog, ExclusionSource, ExclusionSourceSnapshot, ExportEndpoint, ListGroup,
        ListSource, SourceSnapshot, SyncLog,
    },
    source_snapshot, sync_log,
};
use simply_dns_list::{db, timestamps};

struct SeededIds {
    target_group_id: Uuid,
    target_source_id: Uuid,
    target_exclusion_group_id: Uuid,
    target_exclusion_source_id: Uuid,
    base_time: time::PrimitiveDateTime,
}

async fn seed_keys(conn: &DatabaseConnection, base_time: time::PrimitiveDateTime) -> Uuid {
    let master_id = Uuid::new_v4();
    api_key::ActiveModel {
        id: Set(master_id),
        name: Set("System Master".to_owned()),
        prefix: Set("mstr0000".to_owned()),
        key_hash: Set(sha256_hex(b"master_seed_key")),
        signing_secret_encrypted: Set("v1.plain.aa".to_owned()),
        bound_ips: Set(None),
        is_master: Set(true),
        is_active: Set(true),
        parent_key_id: Set(None),
        created_at: Set(base_time),
        updated_at: Set(base_time),
    }
    .insert(conn)
    .await
    .expect("insert master");

    for idx in 0..120u32 {
        api_key::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(format!("Daughter Key {idx}")),
            prefix: Set(format!("dk{idx:06}")),
            key_hash: Set(sha256_hex(format!("key_{idx:04}").as_bytes())),
            signing_secret_encrypted: Set("v1.plain.bb".to_owned()),
            bound_ips: Set(None),
            is_master: Set(false),
            is_active: Set(true),
            parent_key_id: Set(Some(master_id)),
            created_at: Set(base_time),
            updated_at: Set(base_time),
        }
        .insert(conn)
        .await
        .expect("insert daughter key");
    }
    master_id
}

async fn seed_exclusion_groups(
    conn: &DatabaseConnection,
    base_time: time::PrimitiveDateTime,
    sample_gz: &[u8],
    sample_sha: &str,
) -> (Uuid, Uuid) {
    let mut target_exclusion_group_id = None;
    let mut target_exclusion_source_id = None;
    for g_idx in 0..3_usize {
        let eg_id = Uuid::new_v4();
        if g_idx == 1 {
            target_exclusion_group_id = Some(eg_id);
        }
        exclusion_group::ActiveModel {
            id: Set(eg_id),
            name: Set(format!("Exclusion Group {g_idx}")),
            description: Set(Some("Synthetic allowlist".to_owned())),
            is_global: Set(g_idx == 0),
            is_active: Set(true),
            source_url: Set(None),
            allow_empty: Set(false),
            refresh_interval_seconds: Set(Some(3600)),
            etag: Set(None),
            last_modified: Set(None),
            last_status: Set(Some("SUCCESS".to_owned())),
            last_error: Set(None),
            cached_count: Set(10),
            last_synced_at: Set(Some(base_time)),
            next_refresh_at: Set(Some(base_time)),
            created_at: Set(base_time),
            updated_at: Set(base_time),
        }
        .insert(conn)
        .await
        .expect("insert exclusion group");

        for s_idx in 0..5_usize {
            let excl_source_id = Uuid::new_v4();
            if g_idx == 1 && s_idx == 2 {
                target_exclusion_source_id = Some(excl_source_id);
            }
            exclusion_source::ActiveModel {
                id: Set(excl_source_id),
                exclusion_group_id: Set(eg_id),
                name: Set(format!("Allow Source {s_idx}")),
                source_url: Set(format!(
                    "https://allow.example.com/allow-{g_idx}-{s_idx}.txt"
                )),
                parser_mode: Set("AUTO".to_owned()),
                parser_config_json: Set(None),
                auth_header_name: Set(None),
                auth_header_value_encrypted: Set(None),
                is_active: Set(true),
                allow_empty: Set(false),
                etag: Set(None),
                last_modified: Set(None),
                last_status: Set(Some("SUCCESS".to_owned())),
                last_error: Set(None),
                cached_count: Set(2),
                last_synced_at: Set(Some(base_time)),
                created_at: Set(base_time),
                updated_at: Set(base_time),
            }
            .insert(conn)
            .await
            .expect("insert exclusion source");

            exclusion_source_snapshot::ActiveModel {
                exclusion_source_id: Set(excl_source_id),
                snapshot_gzip: Set(sample_gz.to_vec()),
                content_sha256: Set(sample_sha.to_owned()),
                domains_count: Set(2),
                updated_at: Set(base_time),
            }
            .insert(conn)
            .await
            .expect("insert exclusion source snapshot");
        }
    }

    (
        target_exclusion_group_id.expect("target exclusion group"),
        target_exclusion_source_id.expect("target exclusion source"),
    )
}

async fn seed_synthetic_dataset(conn: &DatabaseConnection) -> SeededIds {
    let base_time = timestamps::now_utc();
    let master_id = seed_keys(conn, base_time).await;

    let (sample_gz, sample_sha) = compress_snapshot_gzip(
        &BTreeSet::from(["ads.example.com".to_owned()]),
        &BTreeSet::from(["wild.example.org".to_owned()]),
    )
    .expect("compress snapshot");

    let mut target_group_id = Uuid::nil();
    let mut target_source_id = Uuid::nil();

    for g_idx in 0..40u32 {
        let gid = Uuid::new_v4();
        if g_idx == 10 {
            target_group_id = gid;
        }
        let next_ref = base_time - time::Duration::seconds(i64::from(g_idx) * 30);
        list_group::ActiveModel {
            id: Set(gid),
            name: Set(format!("group_{g_idx:03}")),
            description: Set(None),
            refresh_interval_seconds: Set(3600),
            is_active: Set(g_idx % 2 == 0),
            last_refreshed_at: Set(Some(base_time)),
            next_refresh_at: Set(Some(next_ref)),
            cached_exact_count: Set(1),
            cached_wildcard_count: Set(1),
            created_at: Set(base_time),
            updated_at: Set(base_time),
        }
        .insert(conn)
        .await
        .expect("insert group");

        for s_idx in 0..3u32 {
            let sid = Uuid::new_v4();
            if g_idx == 10 && s_idx == 1 {
                target_source_id = sid;
            }
            list_source::ActiveModel {
                id: Set(sid),
                group_id: Set(gid),
                name: Set(format!("src_{s_idx}")),
                source_kind: Set("MANUAL".to_owned()),
                source_url: Set(None),
                manual_content: Set(Some("ads.example.com\n".to_owned())),
                parser_mode: Set("AUTO".to_owned()),
                parser_config_json: Set(None),
                outbound_origin_digest: Set(None),
                outbound_headers_sealed: Set(None),
                user_agent: Set(None),
                is_active: Set(true),
                etag: Set(None),
                last_modified: Set(None),
                last_status: Set(Some("SUCCESS".to_owned())),
                last_error: Set(None),
                last_detected_format: Set(Some("DOMAINS".to_owned())),
                last_exact_count: Set(1),
                last_wildcard_count: Set(1),
                last_skipped_count: Set(0),
                last_synced_at: Set(Some(base_time)),
                created_at: Set(base_time),
                updated_at: Set(base_time),
            }
            .insert(conn)
            .await
            .expect("insert source");

            source_snapshot::ActiveModel {
                source_id: Set(sid),
                exact_count: Set(1),
                wildcard_count: Set(1),
                snapshot_gzip: Set(sample_gz.clone()),
                content_sha256: Set(sample_sha.clone()),
                captured_at: Set(base_time),
            }
            .insert(conn)
            .await
            .expect("insert snapshot");
        }
    }

    seed_endpoints_and_logs(
        conn,
        master_id,
        target_group_id,
        target_source_id,
        base_time,
    )
    .await;

    let (target_exclusion_group_id, target_exclusion_source_id) =
        seed_exclusion_groups(conn, base_time, &sample_gz, &sample_sha).await;

    SeededIds {
        target_group_id,
        target_source_id,
        target_exclusion_group_id,
        target_exclusion_source_id,
        base_time,
    }
}

async fn seed_endpoints_and_logs(
    conn: &DatabaseConnection,
    master_id: Uuid,
    target_group_id: Uuid,
    target_source_id: Uuid,
    base_time: time::PrimitiveDateTime,
) {
    for ep_idx in 0..120u32 {
        export_endpoint::ActiveModel {
            id: Set(Uuid::new_v4()),
            owner_key_id: Set(master_id),
            name: Set(format!("ep_{ep_idx:04}")),
            description: Set(None),
            token_digest: Set(format!("tok_{ep_idx:04}")),
            token_sealed: Set(None),
            default_format: Set("onlydomains".to_owned()),
            dedupe_subdomains_on_plain: Set(false),
            include_header_comments: Set(true),
            bound_ips: Set(None),
            is_active: Set(true),
            created_at: Set(base_time),
            updated_at: Set(base_time),
        }
        .insert(conn)
        .await
        .expect("insert endpoint");
    }

    for l_idx in 0..300u32 {
        let ts = base_time - time::Duration::seconds(i64::from(l_idx) * 15);
        sync_log::ActiveModel {
            id: Set(Uuid::new_v4()),
            group_id: Set(Some(target_group_id)),
            source_id: Set(Some(target_source_id)),
            exclusion_group_id: Set(None),
            trigger_type: Set("SCHEDULER".to_owned()),
            target_name: Set("src_1".to_owned()),
            status: Set(if l_idx % 5 == 0 {
                "DEGRADED"
            } else {
                "SUCCESS"
            }
            .to_owned()),
            detected_format: Set(Some("DOMAINS".to_owned())),
            exact_domains_count: Set(10),
            wildcard_domains_count: Set(5),
            total_domains_count: Set(15),
            skipped_lines_count: Set(0),
            duration_ms: Set(12),
            error_message: Set(None),
            created_at: Set(ts),
        }
        .insert(conn)
        .await
        .expect("insert sync log");

        let action = match l_idx % 3 {
            0 => "GROUP_REFRESH",
            1 => "SOURCE_UPDATE",
            _ => "ENDPOINT_CREATE",
        };
        audit_log::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_id: Set(Some(master_id)),
            api_key_name: Set("System Master".to_owned()),
            api_key_prefix: Set("mstr0000".to_owned()),
            client_ip: Set("127.0.0.1".to_owned()),
            action: Set(action.to_owned()),
            target_resource: Set("list_group:group_010".to_owned()),
            details: Set(None),
            created_at: Set(ts),
        }
        .insert(conn)
        .await
        .expect("insert audit log");
    }
}

async fn explain_select<E: EntityTrait>(
    conn: &DatabaseConnection,
    select: sea_orm::Select<E>,
) -> Vec<String> {
    let mut built = select.build(DbBackend::Sqlite);
    built.sql = format!("EXPLAIN QUERY PLAN {}", built.sql);
    let rows = conn.query_all_raw(built).await.expect("explain query plan");
    rows.into_iter()
        .map(|row| row.try_get::<String>("", "detail").expect("detail col"))
        .collect()
}

fn assert_indexed_plan(phase: &str, label: &str, plan_lines: &[String], expected_idx: &str) {
    let joined = plan_lines.join(" | ");
    eprintln!("[EXPLAIN QUERY PLAN ({phase})] {label}: {joined}");
    assert!(
        joined.contains("SEARCH") && joined.contains("INDEX") && joined.contains(expected_idx),
        "({phase}) expected indexed SEARCH using {expected_idx} for {label}, got: {joined}"
    );
    assert!(
        !joined.contains("USE TEMP B-TREE"),
        "({phase}) unexpected temporary B-tree sort for {label}: {joined}"
    );
}

async fn verify_lookup_plans(conn: &DatabaseConnection, seeded: &SeededIds, phase: &str) {
    let ep_plan = explain_select(
        conn,
        ExportEndpoint::find().filter(export_endpoint::Column::TokenDigest.eq("tok_0042")),
    )
    .await;
    assert_indexed_plan(
        phase,
        "export_endpoints by token_secret",
        &ep_plan,
        "sqlite_autoindex_export_endpoints_",
    );

    let key_plan = explain_select(
        conn,
        ApiKey::find().filter(api_key::Column::KeyHash.eq(sha256_hex(b"key_0042"))),
    )
    .await;
    assert_indexed_plan(
        phase,
        "api_keys by key_hash",
        &key_plan,
        "sqlite_autoindex_api_keys_",
    );

    let src_plan = explain_select(
        conn,
        ListSource::find()
            .filter(list_source::Column::GroupId.eq(seeded.target_group_id))
            .filter(list_source::Column::Name.eq("src_1")),
    )
    .await;
    assert_indexed_plan(
        phase,
        "list_sources by (group_id, name)",
        &src_plan,
        "idx_list_sources_group_name",
    );

    let snap_plan = explain_select(
        conn,
        SourceSnapshot::find()
            .filter(source_snapshot::Column::SourceId.eq(seeded.target_source_id)),
    )
    .await;
    assert_indexed_plan(
        phase,
        "source_snapshots by source_id",
        &snap_plan,
        "sqlite_autoindex_source_snapshots_",
    );
}

async fn verify_log_and_scheduler_plans(
    conn: &DatabaseConnection,
    seeded: &SeededIds,
    phase: &str,
) {
    let upper = db::timestamp_bound(DbBackend::Sqlite, seeded.base_time, true).expect("upper");
    let lower = db::timestamp_bound(
        DbBackend::Sqlite,
        seeded.base_time - time::Duration::hours(1),
        false,
    )
    .expect("lower");

    let sync_group_plan = explain_select(
        conn,
        SyncLog::find()
            .filter(sync_log::Column::GroupId.eq(seeded.target_group_id))
            .order_by_desc(sync_log::Column::CreatedAt)
            .limit(50),
    )
    .await;
    assert_indexed_plan(
        phase,
        "sync_logs by group_id + created_at DESC",
        &sync_group_plan,
        "idx_sync_logs_group_created_at",
    );

    let sync_source_plan = explain_select(
        conn,
        SyncLog::find()
            .filter(sync_log::Column::SourceId.eq(seeded.target_source_id))
            .order_by_desc(sync_log::Column::CreatedAt)
            .limit(50),
    )
    .await;
    assert_indexed_plan(
        phase,
        "sync_logs by source_id + created_at DESC",
        &sync_source_plan,
        "idx_sync_logs_source_created_at",
    );

    let audit_action_plan = explain_select(
        conn,
        audit_log_select(
            DbBackend::Sqlite,
            &AuditLogQuery {
                action_exact: Some("GROUP_REFRESH".to_owned()),
                until: Some(timestamps::format_rfc3339(seeded.base_time).expect("upper timestamp")),
                ..Default::default()
            },
        )
        .expect("audit handler select"),
    )
    .await;
    assert_indexed_plan(
        phase,
        "audit_logs by action + created_at DESC",
        &audit_action_plan,
        "idx_audit_logs_action_created_at",
    );

    let audit_range_plan = explain_select(
        conn,
        AuditLog::find()
            .filter(audit_log::Column::CreatedAt.gte(lower))
            .filter(audit_log::Column::CreatedAt.lte(upper))
            .order_by_desc(audit_log::Column::CreatedAt)
            .limit(50),
    )
    .await;
    assert_indexed_plan(
        phase,
        "audit_logs by created_at range DESC",
        &audit_range_plan,
        "idx_audit_logs_created_at",
    );

    let sched_plan = explain_select(
        conn,
        ListGroup::find()
            .filter(list_group::Column::IsActive.eq(true))
            .filter(list_group::Column::NextRefreshAt.lte(seeded.base_time)),
    )
    .await;
    assert_indexed_plan(
        phase,
        "scheduler list_groups active + next_refresh_at",
        &sched_plan,
        "idx_list_groups_active_next_refresh",
    );

    let sched_covering_plan = explain_select(
        conn,
        ListGroup::find()
            .select_only()
            .column(list_group::Column::Id)
            .filter(list_group::Column::IsActive.eq(true))
            .filter(list_group::Column::NextRefreshAt.lte(seeded.base_time)),
    )
    .await;
    assert_indexed_plan(
        phase,
        "scheduler covering due-group ids poll",
        &sched_covering_plan,
        "idx_list_groups_active_next_refresh",
    );
}

async fn verify_query_plans(conn: &DatabaseConnection, seeded: &SeededIds, phase: &str) {
    verify_lookup_plans(conn, seeded, phase).await;
    verify_log_and_scheduler_plans(conn, seeded, phase).await;

    let plan = explain_select(
        conn,
        ExclusionSource::find().filter(
            exclusion_source::Column::ExclusionGroupId.eq(seeded.target_exclusion_group_id),
        ),
    )
    .await;
    assert_indexed_plan(
        phase,
        "exclusion_sources by group",
        &plan,
        "idx_exclusion_sources_group",
    );

    let plan = explain_select(
        conn,
        ExclusionSource::find()
            .filter(exclusion_source::Column::ExclusionGroupId.eq(seeded.target_exclusion_group_id))
            .filter(exclusion_source::Column::Name.eq("Allow Source 2")),
    )
    .await;
    assert_indexed_plan(
        phase,
        "exclusion_sources by group+name",
        &plan,
        "idx_exclusion_sources_group_name",
    );

    let plan = explain_select(
        conn,
        ExclusionSourceSnapshot::find_by_id(seeded.target_exclusion_source_id),
    )
    .await;
    assert!(
        plan.iter()
            .any(|line| line.contains("SEARCH") && line.contains("exclusion_source_snapshots")),
        "{phase} exclusion_source_snapshots by pk: expected indexed SEARCH, got: {plan:?}"
    );
}

#[tokio::test]
async fn verifies_schema_indexes_and_explain_query_plan_before_and_after_analyze() {
    let conn = db::connect("sqlite::memory:").await.expect("connect");
    db::run_migrations(&conn).await.expect("migrate");

    for (table, index) in [
        ("api_keys", "idx_api_keys_master_marker"),
        ("list_groups", "idx_list_groups_active_next_refresh"),
        ("api_key_permissions", "idx_api_key_permissions_unique"),
        ("list_sources", "idx_list_sources_group_name"),
        ("exclusion_entries", "idx_exclusion_entries_group_domain"),
        ("exclusion_sources", "idx_exclusion_sources_group"),
        ("exclusion_sources", "idx_exclusion_sources_group_name"),
        ("export_endpoints", "idx_export_endpoints_owner"),
        ("sync_logs", "idx_sync_logs_group_created_at"),
        ("sync_logs", "idx_sync_logs_source_created_at"),
        ("sync_logs", "idx_sync_logs_created_at"),
        ("audit_logs", "idx_audit_logs_created_at"),
        ("audit_logs", "idx_audit_logs_action_created_at"),
    ] {
        assert!(
            db::has_index(&conn, table, index)
                .await
                .expect("has_index check"),
            "missing required index {index} on {table}"
        );
    }

    let seeded = seed_synthetic_dataset(&conn).await;
    verify_query_plans(&conn, &seeded, "before_analyze").await;

    conn.execute_unprepared("ANALYZE")
        .await
        .expect("run ANALYZE");

    verify_query_plans(&conn, &seeded, "after_analyze").await;
}

#[tokio::test]
async fn retention_uses_bounded_indexed_batches_for_independent_windows() {
    use simply_dns_list::retention::{purge_expired_audit_logs, purge_expired_sync_logs};

    let conn = db::connect("sqlite::memory:").await.expect("connect");
    db::run_migrations(&conn).await.expect("migrate");
    let now = timestamps::now_utc();
    seed_retention_logs(&conn, now).await;
    assert_retention_query_plans(&conn, now).await;

    assert!(purge_expired_sync_logs(&conn, i64::MAX).await.is_err());
    assert_eq!(
        purge_expired_audit_logs(&conn, 0).await.expect("disabled"),
        0
    );
    assert_eq!(
        purge_expired_sync_logs(&conn, 30)
            .await
            .expect("sync purge"),
        1_201
    );
    assert_eq!(
        purge_expired_audit_logs(&conn, 90)
            .await
            .expect("longer window"),
        0
    );
    assert_eq!(
        purge_expired_audit_logs(&conn, 30)
            .await
            .expect("audit purge"),
        1_201
    );
    assert_eq!(
        SyncLog::find().count(&conn).await.expect("remaining sync"),
        1
    );
    assert_eq!(
        AuditLog::find()
            .count(&conn)
            .await
            .expect("remaining audit"),
        1
    );
}

async fn seed_retention_logs(conn: &DatabaseConnection, now: time::PrimitiveDateTime) {
    let old = now - time::Duration::days(60);
    let fresh = now - time::Duration::days(5);
    for created in [old, fresh] {
        let count = if created == old { 1_201 } else { 1 };
        let sync_rows = (0..count).map(|_| sync_log::ActiveModel {
            id: Set(Uuid::new_v4()),
            trigger_type: Set("MANUAL".to_owned()),
            target_name: Set("retention fixture".to_owned()),
            status: Set("SUCCESS".to_owned()),
            created_at: Set(created),
            ..Default::default()
        });
        SyncLog::insert_many(sync_rows)
            .exec_without_returning(conn)
            .await
            .expect("seed sync rows");
        let audit_rows = (0..count).map(|_| audit_log::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_name: Set("retention fixture".to_owned()),
            api_key_prefix: Set("fixture".to_owned()),
            client_ip: Set("192.0.2.1".to_owned()),
            action: Set("FIXTURE".to_owned()),
            target_resource: Set("fixture".to_owned()),
            created_at: Set(created),
            ..Default::default()
        });
        AuditLog::insert_many(audit_rows)
            .exec_without_returning(conn)
            .await
            .expect("seed audit rows");
    }
}

async fn assert_retention_query_plans(conn: &DatabaseConnection, now: time::PrimitiveDateTime) {
    let cutoff = db::timestamp_bound(DbBackend::Sqlite, now - time::Duration::days(30), false)
        .expect("cutoff");
    let plan = explain_select(
        conn,
        SyncLog::find()
            .select_only()
            .column(sync_log::Column::Id)
            .filter(sync_log::Column::CreatedAt.lt(cutoff.clone()))
            .order_by_asc(sync_log::Column::CreatedAt)
            .limit(500),
    )
    .await;
    assert_indexed_plan(
        "retention",
        "sync cutoff",
        &plan,
        "idx_sync_logs_created_at",
    );
    let plan = explain_select(
        conn,
        AuditLog::find()
            .select_only()
            .column(audit_log::Column::Id)
            .filter(audit_log::Column::CreatedAt.lt(cutoff))
            .order_by_asc(audit_log::Column::CreatedAt)
            .limit(500),
    )
    .await;
    assert_indexed_plan(
        "retention",
        "audit cutoff",
        &plan,
        "idx_audit_logs_created_at",
    );
}
