//! Add `exclusion_sources` and `exclusion_source_snapshots` tables for multi-source allowlists.

use sea_orm::{
    ConnectionTrait, DatabaseBackend, DbErr,
    sea_query::{Alias, ColumnDef, ForeignKey, ForeignKeyAction, Index, Table},
};

use super::runner::{Migration as MigrationStep, SchemaManager};

pub(super) struct Migration;

fn large_blob_column(name: &'static str, backend: DatabaseBackend) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    if backend == DatabaseBackend::MySql {
        col.custom(Alias::new("LONGBLOB")).not_null();
    } else {
        col.blob().not_null();
    }
    col
}

fn long_text_nn(name: &'static str, backend: DatabaseBackend) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    if backend == DatabaseBackend::MySql {
        col.custom(Alias::new("LONGTEXT")).not_null();
    } else {
        col.text().not_null();
    }
    col
}

fn long_text_null(name: &'static str, backend: DatabaseBackend) -> ColumnDef {
    let mut col = ColumnDef::new(Alias::new(name));
    if backend == DatabaseBackend::MySql {
        col.custom(Alias::new("LONGTEXT")).null();
    } else {
        col.text().null();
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

async fn create_exclusion_sources<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    let backend = manager.get_database_backend();
    manager
        .execute(
            Table::create()
                .table(Alias::new("exclusion_sources"))
                .if_not_exists()
                .col(uuid_pk("id"))
                .col(uuid_nn("exclusion_group_id"))
                .col(ColumnDef::new(Alias::new("name")).string().not_null())
                .col(long_text_nn("source_url", backend))
                .col(
                    ColumnDef::new(Alias::new("parser_mode"))
                        .string()
                        .not_null()
                        .default("AUTO"),
                )
                .col(long_text_null("parser_config_json", backend))
                .col(
                    ColumnDef::new(Alias::new("auth_header_name"))
                        .string()
                        .null(),
                )
                .col(long_text_null("auth_header_value_encrypted", backend))
                .col(bool_default("is_active", true))
                .col(bool_default("allow_empty", false))
                .col(ColumnDef::new(Alias::new("etag")).text().null())
                .col(ColumnDef::new(Alias::new("last_modified")).text().null())
                .col(ColumnDef::new(Alias::new("last_status")).string().null())
                .col(ColumnDef::new(Alias::new("last_error")).text().null())
                .col(bigint_zero("cached_count"))
                .col(dt_null("last_synced_at"))
                .col(dt_nn("created_at"))
                .col(dt_nn("updated_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_exclusion_sources_group")
                        .from(
                            Alias::new("exclusion_sources"),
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
            "exclusion_sources",
            Index::create()
                .name("idx_exclusion_sources_group")
                .table(Alias::new("exclusion_sources"))
                .col(Alias::new("exclusion_group_id"))
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            "exclusion_sources",
            Index::create()
                .name("idx_exclusion_sources_group_name")
                .table(Alias::new("exclusion_sources"))
                .col(Alias::new("exclusion_group_id"))
                .col(Alias::new("name"))
                .unique()
                .to_owned(),
        )
        .await
}

async fn create_exclusion_source_snapshots<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    let backend = manager.get_database_backend();
    manager
        .execute(
            Table::create()
                .table(Alias::new("exclusion_source_snapshots"))
                .if_not_exists()
                .col(uuid_pk("exclusion_source_id"))
                .col(large_blob_column("snapshot_gzip", backend))
                .col(
                    ColumnDef::new(Alias::new("content_sha256"))
                        .string()
                        .not_null(),
                )
                .col(bigint_zero("domains_count"))
                .col(dt_nn("updated_at"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_exclusion_source_snapshots_source")
                        .from(
                            Alias::new("exclusion_source_snapshots"),
                            Alias::new("exclusion_source_id"),
                        )
                        .to(Alias::new("exclusion_sources"), Alias::new("id"))
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await
}

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationStep<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        create_exclusion_sources(manager).await?;
        create_exclusion_source_snapshots(manager).await
    }
}
