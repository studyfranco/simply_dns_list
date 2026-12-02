//! `source_snapshots` entity: isolated 1:1 gzipped Last-Known-Good domain blobs.

use sea_orm::entity::prelude::*;

/// Compressed Last-Known-Good domain snapshot for a [`super::list_source::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "source_snapshots")]
pub struct Model {
    /// Source UUID primary key (`ON DELETE CASCADE` to `list_sources.id`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub source_id: Uuid,
    /// Number of exact domains in `snapshot_gzip`.
    pub exact_count: i64,
    /// Number of wildcard domains in `snapshot_gzip`.
    pub wildcard_count: i64,
    /// Gzip-compressed canonical newline list (`*.domain` for wildcards, `domain` for exact).
    #[sea_orm(column_type = "Blob")]
    pub snapshot_gzip: Vec<u8>,
    /// SHA-256 hex digest of the canonical uncompressed snapshot text.
    #[sea_orm(column_type = "Text")]
    pub content_sha256: String,
    /// UTC timestamp when this snapshot was captured.
    pub captured_at: time::PrimitiveDateTime,
}

/// Entity relations for `source_snapshots`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Owning list source.
    #[sea_orm(
        belongs_to = "super::list_source::Entity",
        from = "Column::SourceId",
        to = "super::list_source::Column::Id",
        on_delete = "Cascade"
    )]
    ListSource,
}

impl Related<super::list_source::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListSource.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
