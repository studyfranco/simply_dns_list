//! `list_groups` entity: logical DNS blocklist categories with independent refresh intervals.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Logical blocklist group aggregating one or more [`super::list_source::Model`] feeds.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "list_groups")]
pub struct Model {
    /// Unique list group UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Unique group name (e.g. `"ads-trackers"`, `"phishing-malware"`).
    #[sea_orm(unique)]
    pub name: String,
    /// Optional operator description.
    #[sea_orm(column_type = "Text", nullable)]
    pub description: Option<String>,
    /// Scheduled refresh cadence in seconds (`>= 60`, default `3600`).
    pub refresh_interval_seconds: i32,
    /// Whether this group is scheduled and included in endpoint exports.
    pub is_active: bool,
    /// Timestamp of the last completed refresh pass.
    #[serde(with = "crate::timestamps::option")]
    pub last_refreshed_at: Option<time::PrimitiveDateTime>,
    /// Next scheduled refresh timestamp.
    #[serde(with = "crate::timestamps::option")]
    pub next_refresh_at: Option<time::PrimitiveDateTime>,
    /// Cached deduplicated exact-domain count across active sources in this group.
    pub cached_exact_count: i64,
    /// Cached deduplicated wildcard-domain count across active sources in this group.
    pub cached_wildcard_count: i64,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// UTC last-updated timestamp.
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Entity relations for `list_groups`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Child sources belonging to this group.
    #[sea_orm(has_many = "super::list_source::Entity")]
    ListSource,
    /// Key permission rows referencing this group.
    #[sea_orm(has_many = "super::api_key_permission::Entity")]
    ApiKeyPermission,
    /// Endpoint links referencing this group.
    #[sea_orm(has_many = "super::export_endpoint_group::Entity")]
    ExportEndpointGroup,
}

impl Related<super::list_source::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListSource.def()
    }
}

impl Related<super::api_key_permission::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKeyPermission.def()
    }
}

impl Related<super::export_endpoint_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpointGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
