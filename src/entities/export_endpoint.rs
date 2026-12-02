//! `export_endpoints` entity: tokenized public DNS blocklist feed endpoints.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Public feed endpoint exposing compiled blocklists under `/feed/v1/{token_secret}/...`.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "export_endpoints")]
pub struct Model {
    /// Unique endpoint UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Owning API key UUID (`ON DELETE CASCADE`).
    pub owner_key_id: Uuid,
    /// Unique human-readable endpoint name.
    #[sea_orm(unique)]
    pub name: String,
    /// Optional operator description.
    #[sea_orm(column_type = "Text", nullable)]
    pub description: Option<String>,
    /// Indexed SHA-256 digest of the feed bearer token.
    #[sea_orm(unique)]
    pub token_digest: String,
    /// Recoverable feed token envelope. Null only during legacy upgrade.
    #[sea_orm(column_type = "Text", nullable)]
    pub token_sealed: Option<String>,
    /// Default output format tag (`"onlydomains"`, `"wildcard"`, `"adblock"`, `"dnsmasq"`, `"rpz"`, `"hosts"`, `"unbound"`).
    pub default_format: String,
    /// When `true`, plain formats (`onlydomains`, `hosts`) also fold subdomains under parent exact domains.
    pub dedupe_subdomains_on_plain: bool,
    /// When `true`, prepends lightweight comment headers in the target format's native comment syntax.
    pub include_header_comments: bool,
    /// Optional comma-separated IP/CIDR/hostname ACL restricting feed consumers.
    #[sea_orm(column_type = "Text", nullable)]
    pub bound_ips: Option<String>,
    /// Whether this endpoint is active.
    pub is_active: bool,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// UTC last-updated timestamp.
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Entity relations for `export_endpoints`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Owning API key.
    #[sea_orm(
        belongs_to = "super::api_key::Entity",
        from = "Column::OwnerKeyId",
        to = "super::api_key::Column::Id",
        on_delete = "Cascade"
    )]
    ApiKey,
    /// Linked list groups.
    #[sea_orm(has_many = "super::export_endpoint_group::Entity")]
    ExportEndpointGroup,
    /// Linked exclusion groups.
    #[sea_orm(has_many = "super::export_endpoint_exclusion::Entity")]
    ExportEndpointExclusion,
}

impl Related<super::api_key::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKey.def()
    }
}

impl Related<super::export_endpoint_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpointGroup.def()
    }
}

impl Related<super::export_endpoint_exclusion::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpointExclusion.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
