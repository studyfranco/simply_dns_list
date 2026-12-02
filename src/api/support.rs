//! Shared key generation, RBAC authorization helpers, and transactional audit logging.

use std::collections::HashSet;
use std::net::IpAddr;

use rand::RngExt;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, QueryFilter,
};
use uuid::Uuid;

use crate::entities::{
    api_key, api_key_permission, audit_log, export_endpoint, export_endpoint_exclusion,
    export_endpoint_group, list_group,
    prelude::{ApiKey, ApiKeyPermission, ExportEndpointExclusion, ExportEndpointGroup, ListGroup},
};
use crate::error::AppError;
use crate::state::AppState;

/// Generates a random 32-byte (64 lowercase hex character) secret token or API key.
#[must_use]
pub fn generate_random_key() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// Formats `kind:id (name)` for `audit_logs.target_resource`.
#[must_use]
pub fn describe_resource(kind: &str, id: Uuid, name: &str) -> String {
    format!("{kind}:{id} ({name})")
}

/// Asserts that `caller` is the pinned Master key.
///
/// # Errors
/// Returns [`AppError::Forbidden`] if `caller.is_master` is `false`.
pub fn require_master(caller: &api_key::Model) -> Result<(), AppError> {
    if caller.is_master {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "This action requires the Master API key".to_owned(),
        ))
    }
}

/// Writes an `audit_logs` row over any `SeaORM` connection or transaction.
///
/// # Errors
/// Returns [`AppError`] if inserting the audit record fails.
pub async fn create_audit_log<C: ConnectionTrait>(
    db: &C,
    caller: &api_key::Model,
    client_ip: IpAddr,
    action: &str,
    target_resource: String,
    details: Option<String>,
) -> Result<(), AppError> {
    let row = audit_log::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(Some(caller.id)),
        api_key_name: Set(caller.name.clone()),
        api_key_prefix: Set(caller.prefix.clone()),
        client_ip: Set(client_ip.to_string()),
        action: Set(action.to_owned()),
        target_resource: Set(target_resource),
        details: Set(details),
        created_at: Set(crate::timestamps::now_utc()),
    };
    row.insert(db).await?;
    Ok(())
}

/// Fetches the permission row held by `key_id` on `group_id`, if any.
///
/// # Errors
/// Returns [`AppError`] on database failure.
pub async fn find_group_permission(
    db: &DatabaseConnection,
    key_id: Uuid,
    group_id: Uuid,
) -> Result<Option<api_key_permission::Model>, AppError> {
    Ok(ApiKeyPermission::find()
        .filter(api_key_permission::Column::ApiKeyId.eq(key_id))
        .filter(api_key_permission::Column::ListGroupId.eq(group_id))
        .one(db)
        .await?)
}

/// Ensures `caller` is Master or holds any permission (`can_manage_sources` or `can_export`) on `group_id`.
///
/// Checked before returning group existence/details so unauthorized Daughter keys receive
/// `403 Forbidden` before `404 NotFound`.
///
/// # Errors
/// Returns [`AppError::Forbidden`] if `caller` lacks a grant on `group_id`, or [`AppError::NotFound`]
/// if the group does not exist for an authorized caller.
pub async fn require_group_visible(
    db: &DatabaseConnection,
    caller: &api_key::Model,
    group_id: Uuid,
) -> Result<list_group::Model, AppError> {
    if !caller.is_master {
        let Some(perm) = find_group_permission(db, caller.id, group_id).await? else {
            return Err(AppError::Forbidden(
                "You do not have permission to access this group".to_owned(),
            ));
        };
        if !perm.can_manage_sources && !perm.can_export {
            return Err(AppError::Forbidden(
                "You do not have permission to access this group".to_owned(),
            ));
        }
    }
    ListGroup::find_by_id(group_id)
        .one(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Ensures `caller` is Master or holds `can_manage_sources = true` on `group_id`.
///
/// # Errors
/// Returns [`AppError::Forbidden`] if `caller` only holds export access, or [`AppError::NotFound`] if invisible/missing.
pub async fn require_group_manage_sources(
    db: &DatabaseConnection,
    caller: &api_key::Model,
    group_id: Uuid,
) -> Result<list_group::Model, AppError> {
    if !caller.is_master {
        let Some(perm) = find_group_permission(db, caller.id, group_id).await? else {
            return Err(AppError::Forbidden(
                "You do not hold can_manage_sources permission for this group".to_owned(),
            ));
        };
        if !perm.can_manage_sources {
            return Err(AppError::Forbidden(
                "You do not hold can_manage_sources permission for this group".to_owned(),
            ));
        }
    }
    ListGroup::find_by_id(group_id)
        .one(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Ensures every UUID in `group_ids` exists and `caller` (if non-Master) holds `can_export = true`
/// on each one.
///
/// # Errors
/// Returns [`AppError::Forbidden`] on unpermitted groups or [`AppError::InvalidInput`] on unknown group UUIDs.
pub async fn validate_export_group_ids(
    db: &impl ConnectionTrait,
    caller: &api_key::Model,
    group_ids: &[Uuid],
) -> Result<(), AppError> {
    if group_ids.is_empty() {
        return Ok(());
    }

    if !caller.is_master {
        let granted: HashSet<Uuid> = ApiKeyPermission::find()
            .filter(api_key_permission::Column::ApiKeyId.eq(caller.id))
            .filter(api_key_permission::Column::CanExport.eq(true))
            .all(db)
            .await?
            .into_iter()
            .map(|p| p.list_group_id)
            .collect();
        for gid in group_ids {
            if !granted.contains(gid) {
                return Err(AppError::Forbidden(format!(
                    "Missing can_export permission for list_group {gid}"
                )));
            }
        }
    }

    let unique_requested: HashSet<Uuid> = group_ids.iter().copied().collect();
    let existing_count = ListGroup::find()
        .filter(list_group::Column::Id.is_in(unique_requested.iter().copied()))
        .all(db)
        .await?
        .len();
    if existing_count != unique_requested.len() {
        return Err(AppError::InvalidInput(
            "one or more group_ids do not name an existing list group".to_owned(),
        ));
    }
    Ok(())
}

/// Trims a user-supplied resource name and rejects empty strings or control/newline characters.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if `raw` trims to empty or contains control characters.
pub fn normalize_safe_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput("name must not be empty".to_owned()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::InvalidInput(
            "name must not contain control characters or newlines".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Verifies that an export endpoint's owner key is still active and holds `can_export` on every
/// linked list group and read access to attached exclusions (unless the owner is the pinned Master key).
///
/// # Errors
/// Returns [`AppError::Forbidden`] if the owner is missing, inactive, or lacks `can_export` on a
/// linked group or read access to attached exclusions.
pub async fn verify_endpoint_owner_permissions(
    state: &AppState,
    ep: &export_endpoint::Model,
) -> Result<(), AppError> {
    let mut owner = ApiKey::find_by_id(ep.owner_key_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::Forbidden("Endpoint owner key no longer exists".to_owned()))?;

    if !owner.is_active {
        return Err(AppError::Forbidden(
            "Endpoint owner API key is inactive".to_owned(),
        ));
    }

    state.master_pin.authenticate(&state.db, &mut owner).await;
    if owner.is_master {
        return Ok(());
    }

    if ExportEndpointExclusion::find()
        .filter(export_endpoint_exclusion::Column::EndpointId.eq(ep.id))
        .one(&state.db)
        .await?
        .is_some()
    {
        super::exclusions::require_exclusion_read_access(&state.db, &owner).await?;
    }

    let linked_groups: Vec<Uuid> = ExportEndpointGroup::find()
        .filter(export_endpoint_group::Column::EndpointId.eq(ep.id))
        .all(&state.db)
        .await?
        .into_iter()
        .map(|row| row.list_group_id)
        .collect();

    if linked_groups.is_empty() {
        return Ok(());
    }

    let permitted_groups: HashSet<Uuid> = ApiKeyPermission::find()
        .filter(api_key_permission::Column::ApiKeyId.eq(owner.id))
        .filter(api_key_permission::Column::CanExport.eq(true))
        .all(&state.db)
        .await?
        .into_iter()
        .map(|p| p.list_group_id)
        .collect();

    if linked_groups
        .iter()
        .all(|gid| permitted_groups.contains(gid))
    {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Endpoint owner lacks export permission for one or more assigned groups".to_owned(),
        ))
    }
}
