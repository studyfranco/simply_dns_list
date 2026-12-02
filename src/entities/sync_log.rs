//! `sync_logs` entity: operational execution log for scheduled and manual source/exclusion syncs.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Execution telemetry row for a source, group, or remote exclusion sync run.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "sync_logs")]
pub struct Model {
    /// Unique sync log UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Optional list group UUID (`ON DELETE SET NULL`).
    pub group_id: Option<Uuid>,
    /// Optional list source UUID (`ON DELETE SET NULL`).
    pub source_id: Option<Uuid>,
    /// Optional exclusion group UUID (`ON DELETE SET NULL`).
    pub exclusion_group_id: Option<Uuid>,
    /// `"SCHEDULER"`, `"MANUAL"`, or `"EXCLUSION_SYNC"`.
    pub trigger_type: String,
    /// Snapshot of target name at sync time.
    #[sea_orm(column_type = "Text")]
    pub target_name: String,
    /// `"SUCCESS"`, `"DEGRADED"`, `"FAILED"`, or `"NOT_MODIFIED"`.
    pub status: String,
    /// Format detected during parsing, if applicable.
    pub detected_format: Option<String>,
    /// Exact domains extracted or retained.
    pub exact_domains_count: i64,
    /// Wildcard domains extracted or retained.
    pub wildcard_domains_count: i64,
    /// Total domains (`exact_domains_count + wildcard_domains_count`).
    pub total_domains_count: i64,
    /// Skipped non-comment lines during parsing.
    pub skipped_lines_count: i64,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: i64,
    /// Diagnostic error message when `status` is `"DEGRADED"` or `"FAILED"`.
    #[sea_orm(column_type = "Text", nullable)]
    pub error_message: Option<String>,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
}

/// Entity relations for `sync_logs`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Optional parent list group.
    #[sea_orm(
        belongs_to = "super::list_group::Entity",
        from = "Column::GroupId",
        to = "super::list_group::Column::Id",
        on_delete = "SetNull"
    )]
    ListGroup,
    /// Optional parent list source.
    #[sea_orm(
        belongs_to = "super::list_source::Entity",
        from = "Column::SourceId",
        to = "super::list_source::Column::Id",
        on_delete = "SetNull"
    )]
    ListSource,
    /// Optional parent exclusion group.
    #[sea_orm(
        belongs_to = "super::exclusion_group::Entity",
        from = "Column::ExclusionGroupId",
        to = "super::exclusion_group::Column::Id",
        on_delete = "SetNull"
    )]
    ExclusionGroup,
}

impl Related<super::list_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListGroup.def()
    }
}

impl Related<super::list_source::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListSource.def()
    }
}

impl Related<super::exclusion_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
