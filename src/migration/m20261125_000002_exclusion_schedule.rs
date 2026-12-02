use sea_orm::sea_query::{Alias, ColumnDef, Table};
use sea_orm::{ConnectionTrait, DbErr};

use super::runner::{Migration as MigrationTrait, SchemaManager};

pub(super) struct Migration;

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationTrait<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        let table = "exclusion_groups";
        for (name, column) in [
            (
                "is_active",
                ColumnDef::new(Alias::new("is_active"))
                    .boolean()
                    .not_null()
                    .default(true)
                    .take(),
            ),
            (
                "next_refresh_at",
                ColumnDef::new(Alias::new("next_refresh_at"))
                    .date_time()
                    .null()
                    .take(),
            ),
        ] {
            if !manager.has_column(table, name).await? {
                manager
                    .execute(
                        Table::alter()
                            .table(Alias::new(table))
                            .add_column(column)
                            .take(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
