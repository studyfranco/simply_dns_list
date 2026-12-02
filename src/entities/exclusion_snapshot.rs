//! `exclusion_snapshots` entity: 1:1 gzipped Last-Known-Good snapshot for remote allowlists.

use sea_orm::entity::prelude::*;

/// Compressed remote allowlist snapshot for an [`super::exclusion_group::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "exclusion_snapshots")]
pub struct Model {
    /// Exclusion group UUID primary key (`ON DELETE CASCADE` to `exclusion_groups.id`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub exclusion_group_id: Uuid,
    /// Total domains stored in `snapshot_gzip`.
    pub entry_count: i64,
    /// Gzip-compressed canonical newline list.
    #[sea_orm(column_type = "Blob")]
    pub snapshot_gzip: Vec<u8>,
    /// UTC capture timestamp.
    pub captured_at: time::PrimitiveDateTime,
}

/// Entity relations for `exclusion_snapshots`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Owning exclusion group.
    #[sea_orm(
        belongs_to = "super::exclusion_group::Entity",
        from = "Column::ExclusionGroupId",
        to = "super::exclusion_group::Column::Id",
        on_delete = "Cascade"
    )]
    ExclusionGroup,
}

impl Related<super::exclusion_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
