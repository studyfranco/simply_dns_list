use sea_orm::sea_query::{Alias, ColumnDef, Table};
use sea_orm::{ConnectionTrait, DbErr};

use super::runner::{Migration as MigrationTrait, SchemaManager};

pub(super) struct Migration;

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationTrait<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        let table = "exclusion_groups";
        let column = "allow_empty";
        if !manager.has_column(table, column).await? {
            manager
                .execute(
                    Table::alter()
                        .table(Alias::new(table))
                        .add_column(
                            ColumnDef::new(Alias::new(column))
                                .boolean()
                                .not_null()
                                .default(false),
                        )
                        .take(),
                )
                .await?;
        }
        Ok(())
    }
}
