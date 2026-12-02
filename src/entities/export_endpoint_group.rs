//! `export_endpoint_groups` entity: M:N join table linking endpoints to `list_groups`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Join row assigning a [`super::list_group::Model`] to an [`super::export_endpoint::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "export_endpoint_groups")]
pub struct Model {
    /// Export endpoint UUID (`ON DELETE CASCADE`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub endpoint_id: Uuid,
    /// List group UUID (`ON DELETE CASCADE`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub list_group_id: Uuid,
}

/// Entity relations for `export_endpoint_groups`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Parent export endpoint.
    #[sea_orm(
        belongs_to = "super::export_endpoint::Entity",
        from = "Column::EndpointId",
        to = "super::export_endpoint::Column::Id",
        on_delete = "Cascade"
    )]
    ExportEndpoint,
    /// Target list group.
    #[sea_orm(
        belongs_to = "super::list_group::Entity",
        from = "Column::ListGroupId",
        to = "super::list_group::Column::Id",
        on_delete = "Cascade"
    )]
    ListGroup,
}

impl Related<super::export_endpoint::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpoint.def()
    }
}

impl Related<super::list_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ListGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
