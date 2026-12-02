//! `exclusion_entries` entity: explicit manual allowlist domains within an `exclusion_groups` row.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Manual domain exclusion entry inside an [`super::exclusion_group::Model`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "exclusion_entries")]
pub struct Model {
    /// Unique exclusion entry UUID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Parent exclusion group UUID (`ON DELETE CASCADE`).
    pub exclusion_group_id: Uuid,
    /// Canonical lowercase ASCII domain (`<= 253` bytes, unique per `exclusion_group_id`).
    pub domain: String,
    /// When `true`, excludes `domain` and every subdomain `*.domain`.
    pub match_subdomains: bool,
    /// Optional operator note explaining why this domain is allowlisted.
    #[sea_orm(column_type = "Text", nullable)]
    pub comment: Option<String>,
    /// UTC creation timestamp.
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
}

/// Entity relations for `exclusion_entries`.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    /// Parent exclusion group.
    #[sea_orm(
        belongs_to = "super::exclusion_group::Entity",
        from = "Column::ExclusionGroupId",
        to = "super::exclusion_group::Column::Id",
        on_delete = "Cascade"
    )]
    ExclusionGroup,
}

impl Related<super::exclusion_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ExclusionGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
