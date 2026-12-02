//! `audit_logs` entity: immutable security trail of administrative mutations.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Security audit record written atomically alongside every administrative mutation.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "audit_logs")]
pub struct Model {
    /// Unique audit entry UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Acting API key UUID (`ON DELETE SET NULL`).
    pub api_key_id: Option<Uuid>,
    /// Denormalized API key name at action time.
    #[sea_orm(column_type = "Text")]
    pub api_key_name: String,
    /// Denormalized API key prefix at action time.
    pub api_key_prefix: String,
    /// Resolved client IP address.
    #[sea_orm(column_type = "Text")]
    pub client_ip: String,
    /// Standardized action identifier (e.g. `"GROUP_CREATE"`, `"ENDPOINT_ROTATE"`).
    pub action: String,
    /// Target resource description (`kind:id (name)`).
    #[sea_orm(column_type = "Text")]
    pub target_resource: String,
    /// Optional human-readable change summary.
    #[sea_orm(column_type = "Text", nullable)]
    pub details: Option<String>,
    /// UTC event timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
}

/// Entity relations for `audit_logs`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Acting API key, if still present.
    #[sea_orm(
        belongs_to = "super::api_key::Entity",
        from = "Column::ApiKeyId",
        to = "super::api_key::Column::Id",
        on_delete = "SetNull"
    )]
    ApiKey,
}

impl Related<super::api_key::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKey.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
