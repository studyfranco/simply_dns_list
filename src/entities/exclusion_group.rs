//! `exclusion_groups` entity: global or per-endpoint DNS allowlists (manual entries + optional remote URL).

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Allowlist / exclusion group preventing critical domains from appearing in compiled blocklists.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "exclusion_groups")]
pub struct Model {
    /// Unique exclusion group UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Unique exclusion group name.
    #[sea_orm(unique)]
    pub name: String,
    /// Optional operator description.
    #[sea_orm(column_type = "Text", nullable)]
    pub description: Option<String>,
    /// When `true`, applied automatically to every export endpoint.
    pub is_global: bool,
    /// Whether this allowlist is applied and eligible for scheduled refresh.
    pub is_active: bool,
    /// Optional remote allowlist feed URL.
    #[sea_orm(column_type = "Text", nullable)]
    pub source_url: Option<String>,
    /// Whether a remote refresh can replace the snapshot with zero valid exclusions.
    pub allow_empty: bool,
    /// Optional scheduled refresh cadence in seconds (`>= 60`) when `source_url` is set.
    pub refresh_interval_seconds: Option<i32>,
    /// Upstream `ETag` for `source_url`.
    #[sea_orm(column_type = "Text", nullable)]
    pub etag: Option<String>,
    /// Upstream `Last-Modified` for `source_url`.
    #[sea_orm(column_type = "Text", nullable)]
    pub last_modified: Option<String>,
    /// Latest remote sync status (`"SUCCESS"`, `"NOT_MODIFIED"`, `"HELD"`, `"DEGRADED"`, `"FAILED"`).
    pub last_status: Option<String>,
    /// Latest remote sync error message, if any.
    #[sea_orm(column_type = "Text", nullable)]
    pub last_error: Option<String>,
    /// Total active exclusions (manual entries + remote snapshot entries).
    pub cached_count: i64,
    /// Timestamp of the last remote sync attempt.
    #[serde(with = "crate::timestamps::option")]
    pub last_synced_at: Option<time::PrimitiveDateTime>,
    /// Earliest scheduled remote refresh, when remote scheduling is enabled.
    #[serde(with = "crate::timestamps::option")]
    pub next_refresh_at: Option<time::PrimitiveDateTime>,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// UTC last-updated timestamp.
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Entity relations for `exclusion_groups`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Manual domain entries belonging to this exclusion group.
    #[sea_orm(has_many = "super::exclusion_entry::Entity")]
    ExclusionEntry,
    /// Optional 1:1 remote allowlist snapshot.
    #[sea_orm(has_one = "super::exclusion_snapshot::Entity")]
    ExclusionSnapshot,
    /// Multi-source remote allowlist definitions belonging to this exclusion group.
    #[sea_orm(has_many = "super::exclusion_source::Entity")]
    ExclusionSource,
    /// Endpoint links referencing this exclusion group.
    #[sea_orm(has_many = "super::export_endpoint_exclusion::Entity")]
    ExportEndpointExclusion,
}

impl Related<super::exclusion_entry::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionEntry.def()
    }
}

impl Related<super::exclusion_snapshot::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionSnapshot.def()
    }
}

impl Related<super::exclusion_source::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionSource.def()
    }
}

impl Related<super::export_endpoint_exclusion::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpointExclusion.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
