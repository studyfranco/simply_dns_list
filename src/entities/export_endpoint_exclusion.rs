//! `export_endpoint_exclusions` entity: M:N join table linking endpoints to `exclusion_groups`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Join row attaching an [`super::exclusion_group::Model`] to an [`super::export_endpoint::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "export_endpoint_exclusions")]
pub struct Model {
    /// Export endpoint UUID (`ON DELETE CASCADE`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub endpoint_id: Uuid,
    /// Exclusion group UUID (`ON DELETE CASCADE`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub exclusion_group_id: Uuid,
}

/// Entity relations for `export_endpoint_exclusions`.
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
    /// Target exclusion group.
    #[sea_orm(
        belongs_to = "super::exclusion_group::Entity",
        from = "Column::ExclusionGroupId",
        to = "super::exclusion_group::Column::Id",
        on_delete = "Cascade"
    )]
    ExclusionGroup,
}

impl Related<super::export_endpoint::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExportEndpoint.def()
    }
}

impl Related<super::exclusion_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
