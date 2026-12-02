//! Initial normalized database schema for `simply_dns_list` across SQLite, PostgreSQL, and MySQL.

use sea_orm::{
    ConnectionTrait, DatabaseBackend, DbErr,
    sea_query::{Alias, ColumnDef, Expr, ForeignKey, ForeignKeyAction, Index, IndexOrder, Table},
};

use super::runner::{Migration as MigrationStep, SchemaManager};

const MARKER_COLUMN: &str = "master_marker";
const MARKER_INDEX: &str = "idx_api_keys_master_marker";

pub struct Migration;

fn large_blob_column(name: &'static str, backend: DatabaseBackend) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    if backend == DatabaseBackend::MySql {
        col.custom(Alias::new("LONGBLOB")).not_null();
    } else {
        col.blob().not_null();
    }
    col
}

fn uuid_pk(name: &'static str) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.uuid().not_null().primary_key();
    col
}

fn uuid_nn(name: &'static str) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.uuid().not_null();
    col
}

fn uuid_null(name: &'static str) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.uuid().null();
    col
}

fn dt_nn(name: &'static str) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.date_time().not_null();
    col
}

fn dt_null(name: &'static str) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.date_time().null();
    col
}

fn bigint_zero(name: &'static str) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.big_integer().not_null().default(0);
    col
}

fn bool_default(name: &'static str, default: bool) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    col.boolean().not_null().default(default);
    col
}

async fn create_api_keys<C: ConnectionTrait>(manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("api_keys"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(ColumnDef::new(Alias::new("name")).string().not_null())
                .col(ColumnDef::new(Alias::new("prefix")).string().not_null())
                .col(
                    ColumnDef::new(Alias::new("key_hash"))
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(
                    ColumnDef::new(Alias::new("signing_secret_encrypted"))
                        .text()
                        .not_null(),
                )
                .col(ColumnDef::new(Alias::new("bound_ips")).text().null())
                .col(bool_default("is_master", false))
                .col(bool_default("is_active", true))
                .col(uuid_null("parent_key_id"))
                .col(dt_nn("created_at"))
                .col(dt_nn("updated_at"))
                .to_owned(),
        )
        .await?;

    let backend = manager.get_database_backend();
    if !manager.has_column("api_keys", MARKER_COLUMN).await? {
        manager
            .execute(
                Table::alter()
                    .table(Alias::new("api_keys"))
                    .add_column(
                        ColumnDef::new(Alias::new(MARKER_COLUMN))
                            .integer()
                            .generated(
                                Expr::case(Expr::col(Alias::new("is_master")), 1)
                                    .finally(None::<i32>),
                                backend == DatabaseBackend::Postgres,
                            ),
                    )
                    .to_owned(),
            )
            .await?;
    }

    manager
        .create_index(
            "api_keys",
            Index::create()
                .name(MARKER_INDEX)
                .table(Alias::new("api_keys"))
                .col(Alias::new(MARKER_COLUMN))
                .unique()
                .to_owned(),
        )
        .await
}

async fn create_list_groups<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("list_groups"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(
                    ColumnDef::new(Alias::new("name"))
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(Alias::new("description")).text().null())
                .col(
                    ColumnDef::new(Alias::new("refresh_interval_seconds"))
                        .integer()
                        .not_null()
                        .default(3600),
                )
                .col(bool_default("is_active", true))
                .col(dt_null("last_refreshed_at"))
                .col(dt_null("next_refresh_at"))
                .col(bigint_zero("cached_exact_count"))
                .col(bigint_zero("cached_wildcard_count"))
                .col(dt_nn("created_at"))
                .col(dt_nn("updated_at"))
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "list_groups",
            Index::create()
                .name("idx_list_groups_active_next_refresh")
                .table(Alias::new("list_groups"))
                .col(Alias::new("is_active"))
                .col(Alias::new("next_refresh_at"))
                .to_owned(),
        )
        .await
}

async fn create_api_key_permissions<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("api_key_permissions"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_nn("api_key_id"))
                .col(uuid_nn("list_group_id"))
                .col(bool_default("can_manage_sources", false))
                .col(bool_default("can_export", true))
                .col(dt_nn("created_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_akp_api_key")
                        .from(Alias::new("api_key_permissions"), Alias::new("api_key_id"))
                        .to(Alias::new("api_keys"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_akp_list_group")
                        .from(
                            Alias::new("api_key_permissions"),
                            Alias::new("list_group_id"),
                        )
                        .to(Alias::new("list_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "api_key_permissions",
            Index::create()
                .name("idx_api_key_permissions_unique")
                .table(Alias::new("api_key_permissions"))
                .col(Alias::new("api_key_id"))
                .col(Alias::new("list_group_id"))
                .unique()
                .to_owned(),
        )
        .await
}

async fn create_list_sources<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("list_sources"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_nn("group_id"))
                .col(ColumnDef::new(Alias::new("name")).string().not_null())
                .col(
                    ColumnDef::new(Alias::new("source_kind"))
                        .string()
                        .not_null(),
                )
                .col(ColumnDef::new(Alias::new("source_url")).text().null())
                .col(ColumnDef::new(Alias::new("manual_content")).text().null())
                .col(
                    ColumnDef::new(Alias::new("parser_mode"))
                        .string()
                        .not_null()
                        .default("AUTO"),
                )
                .col(
                    ColumnDef::new(Alias::new("parser_config_json"))
                        .text()
                        .null(),
                )
                .col(ColumnDef::new(Alias::new("user_agent")).text().null())
                .col(bool_default("is_active", true))
                .col(ColumnDef::new(Alias::new("etag")).text().null())
                .col(ColumnDef::new(Alias::new("last_modified")).text().null())
                .col(ColumnDef::new(Alias::new("last_status")).string().null())
                .col(ColumnDef::new(Alias::new("last_error")).text().null())
                .col(
                    ColumnDef::new(Alias::new("last_detected_format"))
                        .string()
                        .null(),
                )
                .col(bigint_zero("last_exact_count"))
                .col(bigint_zero("last_wildcard_count"))
                .col(bigint_zero("last_skipped_count"))
                .col(dt_null("last_synced_at"))
                .col(dt_nn("created_at"))
                .col(dt_nn("updated_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_list_sources_group")
                        .from(Alias::new("list_sources"), Alias::new("group_id"))
                        .to(Alias::new("list_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "list_sources",
            Index::create()
                .name("idx_list_sources_group_name")
                .table(Alias::new("list_sources"))
                .col(Alias::new("group_id"))
                .col(Alias::new("name"))
                .unique()
                .to_owned(),
        )
        .await
}

async fn create_source_snapshots<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    let backend = manager.get_database_backend();
    manager
        .execute(
            Table::create()
                .table(Alias::new("source_snapshots"))
                .if_not_exists()
                .col(uuid_pk("source_id"))
                .col(bigint_zero("exact_count"))
                .col(bigint_zero("wildcard_count"))
                .col(large_blob_column("snapshot_gzip", backend))
                .col(
                    ColumnDef::new(Alias::new("content_sha256"))
                        .text()
                        .not_null(),
                )
                .col(dt_nn("captured_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_source_snapshots_source")
                        .from(Alias::new("source_snapshots"), Alias::new("source_id"))
                        .to(Alias::new("list_sources"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await
}

async fn create_exclusion_groups<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("exclusion_groups"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(
                    ColumnDef::new(Alias::new("name"))
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(Alias::new("description")).text().null())
                .col(bool_default("is_global", false))
                .col(ColumnDef::new(Alias::new("source_url")).text().null())
                .col(
                    ColumnDef::new(Alias::new("refresh_interval_seconds"))
                        .integer()
                        .null(),
                )
                .col(ColumnDef::new(Alias::new("etag")).text().null())
                .col(ColumnDef::new(Alias::new("last_modified")).text().null())
                .col(ColumnDef::new(Alias::new("last_status")).string().null())
                .col(ColumnDef::new(Alias::new("last_error")).text().null())
                .col(bigint_zero("cached_count"))
                .col(dt_null("last_synced_at"))
                .col(dt_nn("created_at"))
                .col(dt_nn("updated_at"))
                .to_owned(),
        )
        .await
}

async fn create_exclusion_children<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    let backend = manager.get_database_backend();
    manager
        .execute(
            Table::create()
                .table(Alias::new("exclusion_snapshots"))
                .if_not_exists()
                .col(uuid_pk("exclusion_group_id"))
                .col(bigint_zero("entry_count"))
                .col(large_blob_column("snapshot_gzip", backend))
                .col(dt_nn("captured_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_exclusion_snapshots_group")
                        .from(
                            Alias::new("exclusion_snapshots"),
                            Alias::new("exclusion_group_id"),
                        )
                        .to(Alias::new("exclusion_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .execute(
            Table::create()
                .table(Alias::new("exclusion_entries"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_nn("exclusion_group_id"))
                .col(ColumnDef::new(Alias::new("domain")).string().not_null())
                .col(bool_default("match_subdomains", true))
                .col(ColumnDef::new(Alias::new("comment")).text().null())
                .col(dt_nn("created_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_exclusion_entries_group")
                        .from(
                            Alias::new("exclusion_entries"),
                            Alias::new("exclusion_group_id"),
                        )
                        .to(Alias::new("exclusion_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "exclusion_entries",
            Index::create()
                .name("idx_exclusion_entries_group_domain")
                .table(Alias::new("exclusion_entries"))
                .col(Alias::new("exclusion_group_id"))
                .col(Alias::new("domain"))
                .unique()
                .to_owned(),
        )
        .await
}

async fn create_export_endpoints_table<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("export_endpoints"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_nn("owner_key_id"))
                .col(
                    ColumnDef::new(Alias::new("name"))
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(Alias::new("description")).text().null())
                .col(
                    ColumnDef::new(Alias::new("token_secret"))
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(
                    ColumnDef::new(Alias::new("default_format"))
                        .string()
                        .not_null()
                        .default("onlydomains"),
                )
                .col(bool_default("dedupe_subdomains_on_plain", false))
                .col(bool_default("include_header_comments", true))
                .col(ColumnDef::new(Alias::new("bound_ips")).text().null())
                .col(bool_default("is_active", true))
                .col(dt_nn("created_at"))
                .col(dt_nn("updated_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_export_endpoints_owner")
                        .from(Alias::new("export_endpoints"), Alias::new("owner_key_id"))
                        .to(Alias::new("api_keys"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "export_endpoints",
            Index::create()
                .name("idx_export_endpoints_owner")
                .table(Alias::new("export_endpoints"))
                .col(Alias::new("owner_key_id"))
                .to_owned(),
        )
        .await
}

async fn create_export_endpoint_joins<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("export_endpoint_groups"))
                .if_not_exists()
                .col(uuid_nn("endpoint_id"))
                .col(uuid_nn("list_group_id"))
                .primary_key(
                    Index::create()
                        .col(Alias::new("endpoint_id"))
                        .col(Alias::new("list_group_id")),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_eeg_endpoint")
                        .from(
                            Alias::new("export_endpoint_groups"),
                            Alias::new("endpoint_id"),
                        )
                        .to(Alias::new("export_endpoints"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_eeg_group")
                        .from(
                            Alias::new("export_endpoint_groups"),
                            Alias::new("list_group_id"),
                        )
                        .to(Alias::new("list_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .execute(
            Table::create()
                .table(Alias::new("export_endpoint_exclusions"))
                .if_not_exists()
                .col(uuid_nn("endpoint_id"))
                .col(uuid_nn("exclusion_group_id"))
                .primary_key(
                    Index::create()
                        .col(Alias::new("endpoint_id"))
                        .col(Alias::new("exclusion_group_id")),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_eee_endpoint")
                        .from(
                            Alias::new("export_endpoint_exclusions"),
                            Alias::new("endpoint_id"),
                        )
                        .to(Alias::new("export_endpoints"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_eee_exclusion")
                        .from(
                            Alias::new("export_endpoint_exclusions"),
                            Alias::new("exclusion_group_id"),
                        )
                        .to(Alias::new("exclusion_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await
}

async fn create_sync_logs<C: ConnectionTrait>(manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("sync_logs"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_null("group_id"))
                .col(uuid_null("source_id"))
                .col(uuid_null("exclusion_group_id"))
                .col(
                    ColumnDef::new(Alias::new("trigger_type"))
                        .string()
                        .not_null(),
                )
                .col(ColumnDef::new(Alias::new("target_name")).text().not_null())
                .col(ColumnDef::new(Alias::new("status")).string().not_null())
                .col(
                    ColumnDef::new(Alias::new("detected_format"))
                        .string()
                        .null(),
                )
                .col(bigint_zero("exact_domains_count"))
                .col(bigint_zero("wildcard_domains_count"))
                .col(bigint_zero("total_domains_count"))
                .col(bigint_zero("skipped_lines_count"))
                .col(bigint_zero("duration_ms"))
                .col(ColumnDef::new(Alias::new("error_message")).text().null())
                .col(dt_nn("created_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_sync_logs_group")
                        .from(Alias::new("sync_logs"), Alias::new("group_id"))
                        .to(Alias::new("list_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_sync_logs_source")
                        .from(Alias::new("sync_logs"), Alias::new("source_id"))
                        .to(Alias::new("list_sources"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_sync_logs_excl")
                        .from(Alias::new("sync_logs"), Alias::new("exclusion_group_id"))
                        .to(Alias::new("exclusion_groups"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .to_owned(),
        )
        .await?;

    for (idx_name, first_col) in [
        ("idx_sync_logs_group_created_at", Some("group_id")),
        ("idx_sync_logs_source_created_at", Some("source_id")),
        ("idx_sync_logs_created_at", None),
    ] {
        let mut idx = Index::create();
        idx.name(idx_name).table(Alias::new("sync_logs"));
        if let Some(col) = first_col {
            idx.col(Alias::new(col));
        }
        idx.col((Alias::new("created_at"), IndexOrder::Desc));
        manager.create_index("sync_logs", idx).await?;
    }
    Ok(())
}

async fn create_audit_logs<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    manager
        .execute(
            Table::create()
                .table(Alias::new("audit_logs"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_null("api_key_id"))
                .col(ColumnDef::new(Alias::new("api_key_name")).text().not_null())
                .col(
                    ColumnDef::new(Alias::new("api_key_prefix"))
                        .string()
                        .not_null(),
                )
                .col(ColumnDef::new(Alias::new("client_ip")).text().not_null())
                .col(ColumnDef::new(Alias::new("action")).string().not_null())
                .col(
                    ColumnDef::new(Alias::new("target_resource"))
                        .text()
                        .not_null(),
                )
                .col(ColumnDef::new(Alias::new("details")).text().null())
                .col(dt_nn("created_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_audit_logs_api_key")
                        .from(Alias::new("audit_logs"), Alias::new("api_key_id"))
                        .to(Alias::new("api_keys"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "audit_logs",
            Index::create()
                .name("idx_audit_logs_created_at")
                .table(Alias::new("audit_logs"))
                .col((Alias::new("created_at"), IndexOrder::Desc))
                .to_owned(),
        )
        .await?;
    manager
        .create_index(
            "audit_logs",
            Index::create()
                .name("idx_audit_logs_action_created_at")
                .table(Alias::new("audit_logs"))
                .col(Alias::new("action"))
                .col((Alias::new("created_at"), IndexOrder::Desc))
                .to_owned(),
        )
        .await
}

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationStep<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        Box::pin(create_api_keys(manager)).await?;
        Box::pin(create_list_groups(manager)).await?;
        Box::pin(create_api_key_permissions(manager)).await?;
        Box::pin(create_list_sources(manager)).await?;
        Box::pin(create_source_snapshots(manager)).await?;
        Box::pin(create_exclusion_groups(manager)).await?;
        Box::pin(create_exclusion_children(manager)).await?;
        Box::pin(create_export_endpoints_table(manager)).await?;
        Box::pin(create_export_endpoint_joins(manager)).await?;
        Box::pin(create_sync_logs(manager)).await?;
        Box::pin(create_audit_logs(manager)).await
    }
}
