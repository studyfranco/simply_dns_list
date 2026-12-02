//! `exclusion_sources` entity: individual remote allowlist feeds belonging to an `exclusion_groups` row.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Upstream remote allowlist feed belonging to an [`super::exclusion_group::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "exclusion_sources")]
pub struct Model {
    /// Unique exclusion source UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Owning exclusion group UUID (`ON DELETE CASCADE`).
    pub exclusion_group_id: Uuid,
    /// Exclusion source name (unique within `exclusion_group_id`).
    pub name: String,
    /// Sealed remote HTTP/HTTPS URL.
    #[sea_orm(column_type = "Text")]
    pub source_url: String,
    /// Parser mode (`"AUTO"` or explicit parser tag).
    pub parser_mode: String,
    /// Optional JSON parser configuration.
    #[sea_orm(column_type = "Text", nullable)]
    pub parser_config_json: Option<String>,
    /// Optional HTTP authentication header name.
    pub auth_header_name: Option<String>,
    /// Sealed write-only HTTP authentication header value.
    #[sea_orm(column_type = "Text", nullable)]
    pub auth_header_value_encrypted: Option<String>,
    /// Whether this exclusion source is active.
    pub is_active: bool,
    /// Whether a remote refresh can replace the snapshot with zero valid exclusions.
    pub allow_empty: bool,
    /// Upstream `ETag` from the last successful HTTP fetch.
    #[sea_orm(column_type = "Text", nullable)]
    pub etag: Option<String>,
    /// Upstream `Last-Modified` header from the last successful HTTP fetch.
    #[sea_orm(column_type = "Text", nullable)]
    pub last_modified: Option<String>,
    /// Latest sync outcome (`"SUCCESS"`, `"NOT_MODIFIED"`, `"HELD"`, `"DEGRADED"`, `"FAILED"`).
    pub last_status: Option<String>,
    /// Diagnostic message if the most recent sync degraded or failed.
    #[sea_orm(column_type = "Text", nullable)]
    pub last_error: Option<String>,
    /// Distinct domain count stored in the active Last-Known-Good snapshot.
    pub cached_count: i64,
    /// Timestamp of the last sync attempt.
    #[serde(with = "crate::timestamps::option")]
    pub last_synced_at: Option<time::PrimitiveDateTime>,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// UTC last-updated timestamp.
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Entity relations for `exclusion_sources`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Parent exclusion group.
    #[sea_orm(
        belongs_to = "super::exclusion_group::Entity",
        from = "Column::ExclusionGroupId",
        to = "super::exclusion_group::Column::Id",
        on_delete = "Cascade"
    )]
    ExclusionGroup,
    /// Separate 1:1 compressed allowlist snapshot row.
    #[sea_orm(has_one = "super::exclusion_source_snapshot::Entity")]
    ExclusionSourceSnapshot,
}

impl Related<super::exclusion_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionGroup.def()
    }
}

impl Related<super::exclusion_source_snapshot::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionSourceSnapshot.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
