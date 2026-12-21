//! Identity (`GET /api/auth/me`) and Master-only API key & group-permission CRUD (`/api/keys*`).

use std::collections::HashMap;

use axum::{Extension, Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseTransaction,
    EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::api::support::{
    create_audit_log, describe_resource, generate_random_key, normalize_safe_name, require_master,
};
use crate::bound_ips::validate_bound_ips;
use crate::crypto::{generate_signing_secret, sha256_hex};
use crate::entities::{
    api_key, api_key_permission, export_endpoint,
    prelude::{ApiKey, ApiKeyPermission, ExportEndpoint, ListGroup},
};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath, StrictQuery};
use crate::middleware::ClientIp;
use crate::state::AppState;

/// Serialized per-group permission view attached to key responses.
#[derive(Clone, Debug, Serialize)]
pub struct KeyPermissionView {
    /// Permission row UUID.
    pub id: Uuid,
    /// API key UUID.
    pub api_key_id: Uuid,
    /// List group UUID.
    pub list_group_id: Uuid,
    /// List group display name.
    pub list_group_name: String,
    /// Right to add/edit/delete/refresh sources in `list_group_id`.
    pub can_manage_sources: bool,
    /// Right to link `list_group_id` to owned export endpoints.
    pub can_export: bool,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
}

/// Public API key representation (never includes `key_hash` or `signing_secret_encrypted`).
#[derive(Clone, Debug, Serialize)]
pub struct KeyResponse {
    /// Key UUID.
    pub id: Uuid,
    /// Human-readable label.
    pub name: String,
    /// 8-character bearer key prefix.
    pub prefix: String,
    /// Optional IP/CIDR/hostname ACL.
    pub bound_ips: Option<String>,
    /// True only for the sole bootstrap Master key.
    pub is_master: bool,
    /// Whether the key is active.
    pub is_active: bool,
    /// Optional creator key UUID.
    pub parent_key_id: Option<Uuid>,
    /// Number of export endpoints currently owned by this key.
    pub owned_endpoint_count: usize,
    /// Per-group permissions granted to this key.
    pub permissions: Vec<KeyPermissionView>,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-updated timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// One-time credential response returned on key creation or full rotation.
#[derive(Debug, Serialize)]
pub struct MintedKeyResponse {
    /// Created/rotated key metadata flattened at top level.
    #[serde(flatten)]
    pub key: KeyResponse,
    /// Plaintext `X-API-Key` value (shown once).
    pub api_key: String,
    /// Plaintext HMAC-SHA256 signing secret.
    pub signing_secret: String,
}

/// `GET /api/auth/me` — returns caller identity and granted group permissions.
///
/// # Errors
/// Returns [`AppError`] if loading permission metadata fails.
pub async fn get_me(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    let view = build_single_key_view(&state.db, caller).await?;
    Ok(Json(view))
}

/// `GET /api/keys` — lists all API keys with permissions and owned endpoint counts (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or querying fails.
pub async fn list_api_keys(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let keys = ApiKey::find()
        .order_by_desc(api_key::Column::IsMaster)
        .order_by_desc(api_key::Column::CreatedAt)
        .all(&state.db)
        .await?;
    let all_perms = load_all_permission_views(&state.db).await?;
    let endpoint_counts = ExportEndpoint::find()
        .select_only()
        .column(export_endpoint::Column::OwnerKeyId)
        .column_as(export_endpoint::Column::Id.count(), "cnt")
        .group_by(export_endpoint::Column::OwnerKeyId)
        .into_tuple::<(Uuid, i64)>()
        .all(&state.db)
        .await?;

    let mut owned_counts: HashMap<Uuid, usize> = HashMap::with_capacity(endpoint_counts.len());
    for (owner_key_id, cnt) in endpoint_counts {
        owned_counts.insert(owner_key_id, usize::try_from(cnt).unwrap_or(0));
    }

    let mut perms_by_key: HashMap<Uuid, Vec<KeyPermissionView>> = HashMap::new();
    for p in all_perms {
        perms_by_key.entry(p.api_key_id).or_default().push(p);
    }

    let out: Vec<KeyResponse> = keys
        .into_iter()
        .map(|k| KeyResponse {
            owned_endpoint_count: owned_counts.get(&k.id).copied().unwrap_or(0),
            permissions: perms_by_key.remove(&k.id).unwrap_or_default(),
            id: k.id,
            name: k.name,
            prefix: k.prefix,
            bound_ips: k.bound_ips,
            is_master: k.is_master,
            is_active: k.is_active,
            parent_key_id: k.parent_key_id,
            created_at: k.created_at,
            updated_at: k.updated_at,
        })
        .collect();

    Ok(Json(out))
}

/// Initial group grant item inside [`CreateKeyPayload`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialPermissionSpec {
    /// Target `list_groups.id`.
    pub list_group_id: Uuid,
    /// Grant source-management rights.
    #[serde(default)]
    pub can_manage_sources: bool,
    /// Grant export rights (`true` by default when omitted).
    #[serde(default = "default_true")]
    pub can_export: bool,
}

const fn default_true() -> bool {
    true
}

/// Payload for `POST /api/keys`. `is_master` is structurally absent and unknown fields are denied.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyPayload {
    /// Display name.
    pub name: String,
    /// Optional comma-separated IP/CIDR/hostname ACL.
    #[serde(default)]
    pub bound_ips: Option<String>,
    /// Whether the key starts active (`true` by default).
    #[serde(default = "default_true")]
    pub is_active: bool,
    /// Optional initial group permission grants.
    #[serde(default)]
    pub permissions: Vec<InitialPermissionSpec>,
}

/// `POST /api/keys` — creates a Daughter API key (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master, input fails validation, or persistence fails.
pub async fn create_api_key(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateKeyPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let name = normalize_safe_name(&payload.name)?;
    let bound_ips = normalize_bound_ips(payload.bound_ips)?;

    let plaintext_key = generate_random_key();
    let signing_secret = generate_signing_secret();
    let sealed_secret = state.cipher.seal(&signing_secret).map_err(|err| {
        tracing::error!("Failed to seal signing secret: {err}");
        AppError::Internal
    })?;

    let now = crate::timestamps::now_utc();
    let key_id = Uuid::new_v4();

    let txn = state.db.begin().await?;
    let created = api_key::ActiveModel {
        id: Set(key_id),
        name: Set(name),
        prefix: Set(plaintext_key.chars().take(8).collect()),
        key_hash: Set(sha256_hex(plaintext_key.as_bytes())),
        signing_secret_encrypted: Set(sealed_secret),
        bound_ips: Set(bound_ips),
        is_master: Set(false),
        is_active: Set(payload.is_active),
        parent_key_id: Set(Some(caller.id)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    for spec in &payload.permissions {
        let group = ListGroup::find_by_id(spec.list_group_id)
            .one(&txn)
            .await?
            .ok_or_else(|| {
                AppError::InvalidInput(format!("list_group {} does not exist", spec.list_group_id))
            })?;
        api_key_permission::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_id: Set(key_id),
            list_group_id: Set(group.id),
            can_manage_sources: Set(spec.can_manage_sources),
            can_export: Set(spec.can_export),
            created_at: Set(now),
        }
        .insert(&txn)
        .await?;
    }

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_CREATE",
        describe_resource("api_key", created.id, &created.name),
        Some(format!("is_active={}", created.is_active)),
    )
    .await?;
    let key = build_single_key_view(&txn, created).await?;
    commit_key_response(
        txn,
        (
            StatusCode::CREATED,
            Json(MintedKeyResponse {
                key,
                api_key: plaintext_key,
                signing_secret,
            }),
        ),
    )
    .await
}

/// Payload for `PUT /api/keys/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateKeyPayload {
    /// Updated display name (Daughter keys only).
    #[serde(default)]
    pub name: Option<String>,
    /// Updated `bound_ips` policy (`""` clears restriction).
    #[serde(default)]
    pub bound_ips: Option<String>,
    /// Updated active status (Daughter keys only).
    #[serde(default)]
    pub is_active: Option<bool>,
}

/// `PUT /api/keys/{id}` — updates key name, `bound_ips`, or `is_active` (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master, Master immutability is violated, or validation fails.
pub async fn update_api_key(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<UpdateKeyPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let txn = state.db.begin().await?;

    let existing = ApiKey::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(AppError::NotFound)?;

    if existing.is_master && (payload.name.is_some() || payload.is_active.is_some()) {
        return Err(AppError::Forbidden(
            "Only bound_ips may be modified on the Master key".to_owned(),
        ));
    }

    let mut active: api_key::ActiveModel = existing.into();
    let mut changed = Vec::new();

    if let Some(raw_name) = payload.name {
        let trimmed = normalize_safe_name(&raw_name)?;
        active.name = Set(trimmed);
        changed.push("name");
    }
    if let Some(raw_bound) = payload.bound_ips {
        let normalized = normalize_bound_ips(Some(raw_bound))?;
        active.bound_ips = Set(normalized);
        changed.push("bound_ips");
    }
    if let Some(is_active) = payload.is_active {
        active.is_active = Set(is_active);
        changed.push("is_active");
    }
    active.updated_at = Set(crate::timestamps::now_utc());

    let updated = active.update(&txn).await?;
    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_UPDATE",
        describe_resource("api_key", updated.id, &updated.name),
        Some(format!("changed: {}", changed.join(", "))),
    )
    .await?;

    let view = build_single_key_view(&txn, updated).await?;
    commit_key_response(txn, Json(view)).await
}

/// Optional query parameters on `DELETE /api/keys/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteKeyQuery {
    /// Optional target key UUID inheriting any `export_endpoints` owned by the deleted key.
    #[serde(default)]
    pub reassign_to: Option<Uuid>,
}

/// `DELETE /api/keys/{id}` — deletes a Daughter key, refusing with `409 Conflict` if it still owns
/// endpoints unless `?reassign_to=<uuid>` atomically transfers ownership (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC violation, Master deletion attempt, or unresolved owned endpoints.
pub async fn delete_api_key(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictQuery(query): StrictQuery<DeleteKeyQuery>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let existing = ApiKey::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    if existing.is_master {
        return Err(AppError::Forbidden(
            "The Master key cannot be deleted via the API".to_owned(),
        ));
    }
    if query.reassign_to == Some(id) {
        return Err(AppError::InvalidInput(
            "reassign_to cannot reference the key being deleted".to_owned(),
        ));
    }

    let target_desc = describe_resource("api_key", existing.id, &existing.name);
    let now = crate::timestamps::now_utc();
    let txn = state.db.begin().await?;

    let owned_endpoints = ExportEndpoint::find()
        .filter(export_endpoint::Column::OwnerKeyId.eq(id))
        .all(&txn)
        .await?;

    let reassign_target = if let Some(dest_id) = query.reassign_to {
        Some(
            ApiKey::find_by_id(dest_id)
                .one(&txn)
                .await?
                .ok_or_else(|| {
                    AppError::InvalidInput("reassign_to does not name an existing key".to_owned())
                })?,
        )
    } else if !owned_endpoints.is_empty() {
        let inv: Vec<_> = owned_endpoints
            .iter()
            .map(|e| json!({ "id": e.id, "name": e.name }))
            .collect();
        return Err(AppError::ConflictWithDetails {
            message: format!(
                "key still owns {} endpoint(s); reassign or delete them first, or pass ?reassign_to=<key_id>",
                owned_endpoints.len()
            ),
            details: json!({ "owned_endpoints": inv }),
        });
    } else {
        None
    };

    if let Some(target) = &reassign_target {
        ExportEndpoint::update_many()
            .filter(export_endpoint::Column::OwnerKeyId.eq(id))
            .col_expr(
                export_endpoint::Column::OwnerKeyId,
                sea_orm::sea_query::Expr::value(target.id),
            )
            .col_expr(
                export_endpoint::Column::UpdatedAt,
                sea_orm::sea_query::Expr::value(now),
            )
            .exec(&txn)
            .await?;
    }

    let del = ApiKey::delete_by_id(id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    let details = reassign_target.map(|t| {
        format!(
            "reassigned {} endpoint(s) to {} ({})",
            owned_endpoints.len(),
            t.name,
            t.id
        )
    });
    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_DELETE",
        target_desc,
        details,
    )
    .await?;
    txn.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/keys/{id}/rotate` — rotates both `X-API-Key` and `signing_secret` for a Daughter key.
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or target is the Master key.
pub async fn rotate_api_key(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let txn = state.db.begin().await?;

    let existing = ApiKey::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(AppError::NotFound)?;
    if existing.is_master {
        return Err(AppError::Forbidden(
            "The Master key cannot be rotated via the API".to_owned(),
        ));
    }

    let plaintext_key = generate_random_key();
    let signing_secret = generate_signing_secret();
    let sealed_secret = state.cipher.seal(&signing_secret).map_err(|err| {
        tracing::error!("Failed to seal rotated secret: {err}");
        AppError::Internal
    })?;

    let mut active: api_key::ActiveModel = existing.into();
    active.prefix = Set(plaintext_key.chars().take(8).collect());
    active.key_hash = Set(sha256_hex(plaintext_key.as_bytes()));
    active.signing_secret_encrypted = Set(sealed_secret);
    active.updated_at = Set(crate::timestamps::now_utc());
    let updated = active.update(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_ROTATE",
        describe_resource("api_key", updated.id, &updated.name),
        Some("credentials rotated".to_owned()),
    )
    .await?;

    let key = build_single_key_view(&txn, updated).await?;
    commit_key_response(
        txn,
        Json(MintedKeyResponse {
            key,
            api_key: plaintext_key,
            signing_secret,
        }),
    )
    .await
}

/// `POST /api/keys/{id}/rotate-secret` — rotates only the HMAC signing secret of a Daughter key.
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or target is the Master key.
pub async fn rotate_signing_secret(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let txn = state.db.begin().await?;

    let existing = ApiKey::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(AppError::NotFound)?;
    if existing.is_master {
        return Err(AppError::Forbidden(
            "The Master key signing secret cannot be rotated via the API".to_owned(),
        ));
    }

    let signing_secret = generate_signing_secret();
    let sealed_secret = state.cipher.seal(&signing_secret).map_err(|err| {
        tracing::error!("Failed to seal signing secret: {err}");
        AppError::Internal
    })?;

    let mut active: api_key::ActiveModel = existing.into();
    active.signing_secret_encrypted = Set(sealed_secret);
    active.updated_at = Set(crate::timestamps::now_utc());
    let updated = active.update(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_SECRET_ROTATE",
        describe_resource("api_key", updated.id, &updated.name),
        Some("signing secret rotated".to_owned()),
    )
    .await?;

    commit_key_response(
        txn,
        Json(json!({
            "id": updated.id,
            "name": updated.name,
            "prefix": updated.prefix,
            "signing_secret": signing_secret,
        })),
    )
    .await
}

/// `GET /api/keys/{id}/secret` — audited Master-only reveal of a Daughter key's HMAC signing secret.
///
/// # Errors
/// Returns [`AppError`] if caller is not Master, target is the Master key, or decryption fails.
pub async fn get_key_secret(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let existing = ApiKey::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    if existing.is_master {
        return Err(AppError::Forbidden(
            "The Master key signing secret cannot be retrieved via the API".to_owned(),
        ));
    }

    let signing_secret = state
        .cipher
        .open(&existing.signing_secret_encrypted)
        .map_err(|err| {
            tracing::error!("Failed to decrypt key secret: {err}");
            AppError::Internal
        })?;

    create_audit_log(
        &state.db,
        &caller,
        client_ip.0,
        "KEY_SECRET_VIEW",
        describe_resource("api_key", existing.id, &existing.name),
        None,
    )
    .await?;

    Ok(Json(json!({
        "id": existing.id,
        "name": existing.name,
        "prefix": existing.prefix,
        "signing_secret": signing_secret,
    })))
}

/// `GET /api/keys/{id}/permissions` — lists per-group permissions for `id` (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or key does not exist.
pub async fn list_key_permissions(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _ = ApiKey::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let perms = load_key_permission_views(&state.db, id).await?;
    Ok(Json(perms))
}

/// Payload for `POST /api/keys/{id}/permissions`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantKeyPermissionPayload {
    /// Target `list_groups.id`.
    pub list_group_id: Uuid,
    /// Grant source management rights.
    #[serde(default)]
    pub can_manage_sources: bool,
    /// Grant export rights (`true` by default).
    #[serde(default = "default_true")]
    pub can_export: bool,
}

/// `POST /api/keys/{id}/permissions` — creates or updates a Daughter key's permission on a group (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master, target is Master, or group is missing.
pub async fn grant_key_permission(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<GrantKeyPermissionPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let txn = state.db.begin().await?;

    let target = ApiKey::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(AppError::NotFound)?;
    if target.is_master {
        return Err(AppError::InvalidInput(
            "Master key inherently holds full access to all groups".to_owned(),
        ));
    }

    let group = ListGroup::find_by_id(payload.list_group_id)
        .one(&txn)
        .await?
        .ok_or_else(|| AppError::InvalidInput("list_group_id does not exist".to_owned()))?;

    let existing = ApiKeyPermission::find()
        .filter(api_key_permission::Column::ApiKeyId.eq(id))
        .filter(api_key_permission::Column::ListGroupId.eq(group.id))
        .one(&txn)
        .await?;

    let saved = if let Some(row) = existing {
        let mut active: api_key_permission::ActiveModel = row.into();
        active.can_manage_sources = Set(payload.can_manage_sources);
        active.can_export = Set(payload.can_export);
        active.update(&txn).await?
    } else {
        api_key_permission::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_id: Set(id),
            list_group_id: Set(group.id),
            can_manage_sources: Set(payload.can_manage_sources),
            can_export: Set(payload.can_export),
            created_at: Set(crate::timestamps::now_utc()),
        }
        .insert(&txn)
        .await?
    };

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_PERMISSION_GRANT",
        describe_resource("api_key", target.id, &target.name),
        Some(format!(
            "group={} manage={} export={}",
            group.name, saved.can_manage_sources, saved.can_export
        )),
    )
    .await?;

    commit_key_response(
        txn,
        Json(KeyPermissionView {
            id: saved.id,
            api_key_id: saved.api_key_id,
            list_group_id: saved.list_group_id,
            list_group_name: group.name,
            can_manage_sources: saved.can_manage_sources,
            can_export: saved.can_export,
            created_at: saved.created_at,
        }),
    )
    .await
}

/// `DELETE /api/keys/{id}/permissions/{perm_id}` — revokes a permission row (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or permission row does not belong to `id`.
pub async fn revoke_key_permission(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath((id, perm_id)): StrictPath<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let txn = state.db.begin().await?;

    let target = ApiKey::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(AppError::NotFound)?;
    let perm = ApiKeyPermission::find_by_id(perm_id)
        .one(&txn)
        .await?
        .ok_or(AppError::NotFound)?;
    if perm.api_key_id != id {
        return Err(AppError::NotFound);
    }

    let del = ApiKeyPermission::delete_by_id(perm_id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "KEY_PERMISSION_REVOKE",
        describe_resource("api_key", target.id, &target.name),
        Some(format!("perm_id={perm_id}")),
    )
    .await?;

    commit_key_response(txn, StatusCode::NO_CONTENT).await
}

fn normalize_bound_ips(raw: Option<String>) -> Result<Option<String>, AppError> {
    let Some(trimmed) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    validate_bound_ips(&trimmed).map_err(AppError::InvalidInput)?;
    Ok(Some(trimmed))
}

async fn commit_key_response(
    txn: DatabaseTransaction,
    response: impl IntoResponse,
) -> Result<axum::response::Response, AppError> {
    let response = response.into_response();
    if response.status().is_server_error() {
        return Err(AppError::Internal);
    }
    txn.commit().await?;
    Ok(response)
}

async fn build_single_key_view(
    db: &impl ConnectionTrait,
    model: api_key::Model,
) -> Result<KeyResponse, AppError> {
    let permissions = load_key_permission_views(db, model.id).await?;
    let owned_endpoint_count = usize::try_from(
        ExportEndpoint::find()
            .filter(export_endpoint::Column::OwnerKeyId.eq(model.id))
            .count(db)
            .await?,
    )
    .map_err(|_| AppError::Internal)?;
    Ok(KeyResponse {
        id: model.id,
        name: model.name,
        prefix: model.prefix,
        bound_ips: model.bound_ips,
        is_master: model.is_master,
        is_active: model.is_active,
        parent_key_id: model.parent_key_id,
        owned_endpoint_count,
        permissions,
        created_at: model.created_at,
        updated_at: model.updated_at,
    })
}

async fn load_key_permission_views(
    db: &impl ConnectionTrait,
    key_id: Uuid,
) -> Result<Vec<KeyPermissionView>, AppError> {
    let rows = ApiKeyPermission::find()
        .filter(api_key_permission::Column::ApiKeyId.eq(key_id))
        .find_also_related(ListGroup)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(perm, group)| {
            group.map(|g| KeyPermissionView {
                id: perm.id,
                api_key_id: perm.api_key_id,
                list_group_id: perm.list_group_id,
                list_group_name: g.name,
                can_manage_sources: perm.can_manage_sources,
                can_export: perm.can_export,
                created_at: perm.created_at,
            })
        })
        .collect())
}

async fn load_all_permission_views(
    db: &sea_orm::DatabaseConnection,
) -> Result<Vec<KeyPermissionView>, AppError> {
    let rows = ApiKeyPermission::find()
        .find_also_related(ListGroup)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(perm, group)| {
            group.map(|g| KeyPermissionView {
                id: perm.id,
                api_key_id: perm.api_key_id,
                list_group_id: perm.list_group_id,
                list_group_name: g.name,
                can_manage_sources: perm.can_manage_sources,
                can_export: perm.can_export,
                created_at: perm.created_at,
            })
        })
        .collect())
}
