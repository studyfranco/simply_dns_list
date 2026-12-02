//! `exclusion_source_snapshots` entity: isolated 1:1 gzipped Last-Known-Good blobs for `exclusion_sources`.

use sea_orm::entity::prelude::*;

/// Compressed Last-Known-Good allowlist snapshot for an [`super::exclusion_source::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "exclusion_source_snapshots")]
pub struct Model {
    /// Exclusion source UUID primary key (`ON DELETE CASCADE` to `exclusion_sources.id`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub exclusion_source_id: Uuid,
    /// Gzip-compressed canonical newline list preserving exact and wildcard scope.
    #[sea_orm(column_type = "Blob")]
    pub snapshot_gzip: Vec<u8>,
    /// SHA-256 hex digest of the canonical uncompressed snapshot text.
    pub content_sha256: String,
    /// Distinct domain count stored in `snapshot_gzip`.
    pub domains_count: i64,
    /// UTC timestamp when this snapshot was captured or updated.
    pub updated_at: time::PrimitiveDateTime,
}

/// Entity relations for `exclusion_source_snapshots`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Owning exclusion source.
    #[sea_orm(
        belongs_to = "super::exclusion_source::Entity",
        from = "Column::ExclusionSourceId",
        to = "super::exclusion_source::Column::Id",
        on_delete = "Cascade"
    )]
    ExclusionSource,
}

impl Related<super::exclusion_source::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionSource.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
