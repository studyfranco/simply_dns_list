//! `api_key_permissions` entity: per-group RBAC grants for Daughter API keys.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Per-group authorization grant linking a Daughter [`super::api_key::Model`] to a [`super::list_group::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "api_key_permissions")]
pub struct Model {
    /// Unique permission grant UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Target API key UUID (`ON DELETE CASCADE`).
    pub api_key_id: Uuid,
    /// Target list group UUID (`ON DELETE CASCADE`).
    pub list_group_id: Uuid,
    /// Whether this key may add, edit, delete, or refresh sources in the group.
    pub can_manage_sources: bool,
    /// Whether export endpoints owned by this key may include this group.
    pub can_export: bool,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
}

/// Entity relations for `api_key_permissions`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Parent API key.
    #[sea_orm(
        belongs_to = "super::api_key::Entity",
        from = "Column::ApiKeyId",
        to = "super::api_key::Column::Id",
        on_delete = "Cascade"
    )]
    ApiKey,
    /// Target list group.
    #[sea_orm(
        belongs_to = "super::list_group::Entity",
        from = "Column::ListGroupId",
        to = "super::list_group::Column::Id",
        on_delete = "Cascade"
    )]
    ListGroup,
}

impl Related<super::api_key::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiKey.def()
    }
}

impl Related<super::list_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
