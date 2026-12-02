//! Add credential envelopes and widen MySQL storage for signed source payloads.

use sea_orm::{
    ConnectionTrait, DbBackend, DbErr,
    sea_query::{Alias, ColumnDef, Table},
};

use super::runner::{Migration as MigrationStep, SchemaManager};

pub(super) struct Migration;

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationStep<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        let mysql = manager.get_database_backend() == DbBackend::MySql;
        if !manager
            .has_column("export_endpoints", "token_digest")
            .await?
        {
            manager
                .execute(
                    Table::alter()
                        .table(Alias::new("export_endpoints"))
                        .rename_column(Alias::new("token_secret"), Alias::new("token_digest"))
                        .take(),
                )
                .await?;
        }
        for (table, name) in [
            ("export_endpoints", "token_sealed"),
            ("list_sources", "outbound_headers_sealed"),
            ("list_sources", "outbound_origin_digest"),
        ] {
            if !manager.has_column(table, name).await? {
                manager
                    .execute(
                        Table::alter()
                            .table(Alias::new(table))
                            .add_column(credential_column(name, mysql))
                            .take(),
                    )
                    .await?;
            }
        }
        if mysql {
            for (table, names) in [
                (
                    "list_sources",
                    &[
                        "manual_content",
                        "source_url",
                        "user_agent",
                        "parser_config_json",
                    ][..],
                ),
                ("exclusion_groups", &["source_url"][..]),
            ] {
                let mut alter = Table::alter();
                alter.table(Alias::new(table));
                for name in names {
                    alter.modify_column(credential_column(name, true));
                }
                manager.execute(alter).await?;
            }
        }
        Ok(())
    }
}

fn credential_column(name: &str, mysql: bool) -> ColumnDef {
    let mut column = ColumnDef::new(Alias::new(name));
    if mysql {
        column.custom(Alias::new("LONGTEXT"));
    } else {
        column.text();
    }
    column
}
