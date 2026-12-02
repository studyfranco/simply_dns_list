//! `list_sources` entity: individual upstream URL or manual inline blocklist definitions.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Upstream remote feed or manual inline domain list belonging to a [`super::list_group::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "list_sources")]
pub struct Model {
    /// Unique source UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Owning group UUID (`ON DELETE CASCADE`).
    pub group_id: Uuid,
    /// Source name (unique within `group_id`).
    pub name: String,
    /// `"REMOTE_URL"` or `"MANUAL"`.
    pub source_kind: String,
    /// Sealed remote HTTP/HTTPS URL when `source_kind == "REMOTE_URL"`.
    #[sea_orm(column_type = "Text", nullable)]
    pub source_url: Option<String>,
    /// Inline domain/rule text when `source_kind == "MANUAL"`.
    #[sea_orm(column_type = "Text", nullable)]
    pub manual_content: Option<String>,
    /// Parser mode (`"AUTO"`, `"DOMAINS"`, `"WILDCARD"`, `"HOSTS"`, `"ADBLOCK"`, `"DNSMASQ"`, `"RPZ"`, `"UNBOUND"`, `"URLS"`, `"CSV"`, `"JSON"`).
    pub parser_mode: String,
    /// Optional JSON parser configuration, with outbound settings stripped.
    #[sea_orm(column_type = "Text", nullable)]
    pub parser_config_json: Option<String>,
    /// Origin digest used to prevent forwarding saved credentials to a new origin.
    #[sea_orm(column_type = "Text", nullable)]
    pub outbound_origin_digest: Option<String>,
    /// Sealed write-only outbound header settings.
    #[sea_orm(column_type = "Text", nullable)]
    pub outbound_headers_sealed: Option<String>,
    /// Sealed custom `User-Agent` header override.
    #[sea_orm(column_type = "Text", nullable)]
    pub user_agent: Option<String>,
    /// Whether this source is active.
    pub is_active: bool,
    /// Upstream `ETag` from the last successful HTTP fetch.
    #[sea_orm(column_type = "Text", nullable)]
    pub etag: Option<String>,
    /// Upstream `Last-Modified` header from the last successful HTTP fetch.
    #[sea_orm(column_type = "Text", nullable)]
    pub last_modified: Option<String>,
    /// Latest sync outcome (`"SUCCESS"`, `"NOT_MODIFIED"`, `"DEGRADED"`, `"FAILED"`).
    pub last_status: Option<String>,
    /// Diagnostic message if the most recent sync degraded or failed.
    #[sea_orm(column_type = "Text", nullable)]
    pub last_error: Option<String>,
    /// Format detected during the last successful parse.
    pub last_detected_format: Option<String>,
    /// Exact domains extracted in the active Last-Known-Good snapshot.
    pub last_exact_count: i64,
    /// Wildcard domains extracted in the active Last-Known-Good snapshot.
    pub last_wildcard_count: i64,
    /// Skipped non-comment lines in the last parse.
    pub last_skipped_count: i64,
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

/// Entity relations for `list_sources`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Parent list group.
    #[sea_orm(
        belongs_to = "super::list_group::Entity",
        from = "Column::GroupId",
        to = "super::list_group::Column::Id",
        on_delete = "Cascade"
    )]
    ListGroup,
    /// Separate 1:1 compressed domain snapshot row.
    #[sea_orm(has_one = "super::source_snapshot::Entity")]
    SourceSnapshot,
}

impl Related<super::list_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListGroup.def()
    }
}

impl Related<super::source_snapshot::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::SourceSnapshot.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
