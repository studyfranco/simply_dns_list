//! `api_keys` entity: Master and Daughter administrative keys with CIDR bindings and sealed HMAC secrets.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// A single local administrative API key.
///
/// Note: `master_marker` is a database-generated column enforcing single-Master uniqueness under
/// `idx_api_keys_master_marker` and is omitted from `Model` so `SeaORM` never writes to it.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "api_keys")]
pub struct Model {
    /// Unique API key UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Human-readable display label.
    pub name: String,
    /// First 8 characters of the raw bearer key for non-secret identification.
    pub prefix: String,
    /// SHA-256 hex digest of the raw `X-API-Key` secret.
    #[sea_orm(unique)]
    pub key_hash: String,
    /// Per-key HMAC-SHA256 signing secret sealed at rest via [`crate::crypto::SecretCipher`].
    #[sea_orm(column_type = "Text")]
    pub signing_secret_encrypted: String,
    /// Optional comma-separated IP/CIDR/hostname ACL.
    #[sea_orm(column_type = "Text", nullable)]
    pub bound_ips: Option<String>,
    /// True only for the sole bootstrap Master key.
    pub is_master: bool,
    /// Whether this key is currently enabled for `/api/*` and owned `/feed/v1/*` access.
    pub is_active: bool,
    /// Optional lineage pointer to the creating key.
    pub parent_key_id: Option<Uuid>,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// UTC last-updated timestamp.
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Entity relations for `api_keys`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Group permission rows held by this key.
    #[sea_orm(has_many = "super::api_key_permission::Entity")]
    ApiKeyPermission,
    /// Export endpoints owned by this key.
    #[sea_orm(has_many = "super::export_endpoint::Entity")]
    ExportEndpoint,
    /// Audit log entries attributed to this key.
    #[sea_orm(has_many = "super::audit_log::Entity")]
    AuditLog,
}

impl Related<super::api_key_permission::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKeyPermission.def()
    }
}

impl Related<super::export_endpoint::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpoint.def()
    }
}

impl Related<super::audit_log::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::AuditLog.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
