//! List group CRUD and on-demand refresh endpoints (`/api/groups*`).

use std::collections::{HashMap, HashSet};

use axum::{Extension, Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::sources::SourceResponse;
use crate::api::support::{
    create_audit_log, describe_resource, normalize_safe_name, require_group_manage_sources,
    require_group_visible, require_master,
};
use crate::entities::{
    api_key, api_key_permission, list_group, list_source,
    prelude::{ApiKeyPermission, ListGroup, ListSource},
};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::middleware::ClientIp;
use crate::state::AppState;
use crate::sync;

const MIN_REFRESH_INTERVAL_SECONDS: i32 = 60;
const DEFAULT_REFRESH_INTERVAL_SECONDS: i32 = 3600;

/// Summary representation of a `list_groups` row.
#[derive(Clone, Debug, Serialize)]
pub struct GroupResponse {
    /// Group UUID.
    pub id: Uuid,
    /// Unique group name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Scheduled refresh cadence in seconds (`>= 60`).
    pub refresh_interval_seconds: i32,
    /// Whether this group is active.
    pub is_active: bool,
    /// Last completed refresh timestamp.
    #[serde(with = "crate::timestamps::option")]
    pub last_refreshed_at: Option<time::PrimitiveDateTime>,
    /// Next scheduled refresh timestamp.
    #[serde(with = "crate::timestamps::option")]
    pub next_refresh_at: Option<time::PrimitiveDateTime>,
    /// Cached deduplicated exact domains across active sources.
    pub cached_exact_count: i64,
    /// Cached deduplicated wildcard domains across active sources.
    pub cached_wildcard_count: i64,
    /// Total cached domains (`cached_exact_count + cached_wildcard_count`).
    pub cached_total_count: i64,
    /// Total child sources in this group.
    pub source_count: usize,
    /// Active child sources in this group.
    pub active_source_count: usize,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-updated timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Detailed group response including child `sources`.
#[derive(Debug, Serialize)]
pub struct GroupDetailResponse {
    /// Group summary fields flattened at top level.
    #[serde(flatten)]
    pub group: GroupResponse,
    /// Child sources belonging to this group.
    pub sources: Vec<SourceResponse>,
}

const fn default_true() -> bool {
    true
}

/// Payload for `POST /api/groups`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupPayload {
    /// Unique group name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Refresh cadence in seconds (`>= 60`, default `3600`).
    #[serde(default, alias = "refresh_interval_secs")]
    pub refresh_interval_seconds: Option<i32>,
    /// Active flag (`true` by default).
    #[serde(default = "default_true")]
    pub is_active: bool,
}

/// Payload for `PUT /api/groups/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupPayload {
    /// Updated name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated description (`""` clears).
    #[serde(default)]
    pub description: Option<String>,
    /// Updated refresh cadence in seconds (`>= 60`).
    #[serde(default, alias = "refresh_interval_secs")]
    pub refresh_interval_seconds: Option<i32>,
    /// Updated active status.
    #[serde(default)]
    pub is_active: Option<bool>,
}

/// `GET /api/groups` — lists groups visible to `caller`.
///
/// # Errors
/// Returns [`AppError`] on database failure.
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    let groups = if caller.is_master {
        ListGroup::find()
            .order_by_asc(list_group::Column::Name)
            .all(&state.db)
            .await?
    } else {
        let visible_ids: HashSet<Uuid> = ApiKeyPermission::find()
            .filter(api_key_permission::Column::ApiKeyId.eq(caller.id))
            .all(&state.db)
            .await?
            .into_iter()
            .filter(|p| p.can_manage_sources || p.can_export)
            .map(|p| p.list_group_id)
            .collect();
        if visible_ids.is_empty() {
            return Ok(Json(Vec::<GroupResponse>::new()));
        }
        ListGroup::find()
            .filter(list_group::Column::Id.is_in(visible_ids))
            .order_by_asc(list_group::Column::Name)
            .all(&state.db)
            .await?
    };

    let source_rows = ListSource::find()
        .select_only()
        .column(list_source::Column::GroupId)
        .column(list_source::Column::IsActive)
        .column_as(list_source::Column::Id.count(), "cnt")
        .group_by(list_source::Column::GroupId)
        .group_by(list_source::Column::IsActive)
        .into_tuple::<(Uuid, bool, i64)>()
        .all(&state.db)
        .await?;
    let mut counts: HashMap<Uuid, (usize, usize)> = HashMap::new();
    for (gid, is_active, cnt) in source_rows {
        let n = usize::try_from(cnt).unwrap_or(0);
        let entry = counts.entry(gid).or_default();
        entry.0 += n;
        if is_active {
            entry.1 += n;
        }
    }

    let out: Vec<GroupResponse> = groups
        .into_iter()
        .map(|g| {
            let (total_s, active_s) = counts.get(&g.id).copied().unwrap_or((0, 0));
            to_group_response(g, total_s, active_s)
        })
        .collect();
    Ok(Json(out))
}

/// `POST /api/groups` — creates a new list group (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, invalid interval/name, or duplicate group name.
pub async fn create_group(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateGroupPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let name = normalize_safe_name(&payload.name)?;
    let interval = payload
        .refresh_interval_seconds
        .unwrap_or(DEFAULT_REFRESH_INTERVAL_SECONDS);
    if interval < MIN_REFRESH_INTERVAL_SECONDS {
        return Err(AppError::InvalidInput(format!(
            "refresh_interval_seconds must be at least {MIN_REFRESH_INTERVAL_SECONDS}"
        )));
    }

    if ListGroup::find()
        .filter(list_group::Column::Name.eq(&name))
        .one(&state.db)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "list group '{name}' already exists"
        )));
    }

    let now = crate::timestamps::now_utc();
    let txn = state.db.begin().await?;
    let created = list_group::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name),
        description: Set(payload
            .description
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())),
        refresh_interval_seconds: Set(interval),
        is_active: Set(payload.is_active),
        last_refreshed_at: Set(None),
        next_refresh_at: Set(None),
        cached_exact_count: Set(0),
        cached_wildcard_count: Set(0),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "GROUP_CREATE",
        describe_resource("list_group", created.id, &created.name),
        Some(format!("interval={interval}s")),
    )
    .await?;

    txn.commit().await?;
    Ok((StatusCode::CREATED, Json(to_group_response(created, 0, 0))))
}

/// `GET /api/groups/{id}` — retrieves a single group and its child sources.
///
/// # Errors
/// Returns [`AppError::NotFound`] if invisible or missing.
pub async fn get_group(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let group = require_group_visible(&state.db, &caller, id).await?;
    let sources = ListSource::find()
        .filter(list_source::Column::GroupId.eq(id))
        .order_by_asc(list_source::Column::Name)
        .all(&state.db)
        .await?;
    let total_s = sources.len();
    let active_s = sources.iter().filter(|s| s.is_active).count();

    Ok(Json(GroupDetailResponse {
        group: to_group_response(group, total_s, active_s),
        sources: sources.into_iter().map(SourceResponse::from).collect(),
    }))
}

/// `PUT /api/groups/{id}` — updates a list group (Master-only) and recompiles endpoints.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, validation failure, or duplicate name.
pub async fn update_group(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<UpdateGroupPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let schedule_update = state.group_schedule_update.lock().await;

    let existing = ListGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let mut active: list_group::ActiveModel = existing.clone().into();
    let mut changed = Vec::new();

    if let Some(raw_name) = payload.name {
        let trimmed = normalize_safe_name(&raw_name)?;
        if trimmed != existing.name
            && ListGroup::find()
                .filter(list_group::Column::Name.eq(&trimmed))
                .one(&state.db)
                .await?
                .is_some()
        {
            return Err(AppError::Conflict(format!(
                "list group '{trimmed}' already exists"
            )));
        }
        active.name = Set(trimmed);
        changed.push("name");
    }
    if let Some(desc) = payload.description {
        let trimmed = desc.trim().to_owned();
        active.description = Set(if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        });
        changed.push("description");
    }
    if let Some(interval) = payload.refresh_interval_seconds {
        if interval < MIN_REFRESH_INTERVAL_SECONDS {
            return Err(AppError::InvalidInput(format!(
                "refresh_interval_seconds must be at least {MIN_REFRESH_INTERVAL_SECONDS}"
            )));
        }
        active.refresh_interval_seconds = Set(interval);
        changed.push("refresh_interval_seconds");
    }
    if let Some(is_active) = payload.is_active {
        active.is_active = Set(is_active);
        changed.push("is_active");
    }
    let now = crate::timestamps::now_utc();
    if payload.refresh_interval_seconds.is_some() || payload.is_active.is_some() {
        active.next_refresh_at = Set(sync::next_scheduled_refresh(
            payload.is_active.unwrap_or(existing.is_active),
            Some(
                payload
                    .refresh_interval_seconds
                    .unwrap_or(existing.refresh_interval_seconds),
            ),
            existing.last_refreshed_at,
            now,
        ));
    }
    active.updated_at = Set(now);

    let txn = state.db.begin().await?;
    let updated = active.update(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "GROUP_UPDATE",
        describe_resource("list_group", updated.id, &updated.name),
        Some(format!("changed: {}", changed.join(", "))),
    )
    .await?;

    txn.commit().await?;
    drop(schedule_update);
    state.dns_cache.reconcile_after_commit(&state.db).await;

    let sources = ListSource::find()
        .filter(list_source::Column::GroupId.eq(id))
        .all(&state.db)
        .await?;
    let total_s = sources.len();
    let active_s = sources.iter().filter(|s| s.is_active).count();

    Ok(Json(to_group_response(updated, total_s, active_s)))
}

/// `DELETE /api/groups/{id}` — deletes a group and its sources/snapshots, recompiling `DnsCache` (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing group.
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let existing = ListGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let source_ids: Vec<Uuid> = ListSource::find()
        .filter(list_source::Column::GroupId.eq(id))
        .all(&state.db)
        .await?
        .into_iter()
        .map(|s| s.id)
        .collect();

    let desc = describe_resource("list_group", existing.id, &existing.name);
    let txn = state.db.begin().await?;
    let del = ListGroup::delete_by_id(id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    create_audit_log(&txn, &caller, client_ip.0, "GROUP_DELETE", desc, None).await?;
    txn.commit().await?;

    for sid in source_ids {
        state
            .dns_cache
            .remove_source_snapshot(&state.db, sid)
            .await?;
    }
    state.dns_cache.recompile_all_from_db(&state.db).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/groups/{id}/refresh` — triggers an immediate synchronous refresh of all active sources in `id`.
///
/// # Errors
/// Returns [`AppError`] if caller lacks `can_manage_sources` on `id` or group does not exist.
pub async fn refresh_group(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let group = require_group_manage_sources(&state.db, &caller, id).await?;
    let summary = sync::sync_group(&state, id, "MANUAL").await?;

    create_audit_log(
        &state.db,
        &caller,
        client_ip.0,
        "GROUP_REFRESH",
        describe_resource("list_group", group.id, &group.name),
        Some(format!(
            "status={} total={}",
            summary.status, summary.total_domains_count
        )),
    )
    .await?;

    Ok(Json(summary))
}

fn to_group_response(
    g: list_group::Model,
    source_count: usize,
    active_source_count: usize,
) -> GroupResponse {
    let cached_total_count = g.cached_exact_count.saturating_add(g.cached_wildcard_count);
    GroupResponse {
        id: g.id,
        name: g.name,
        description: g.description,
        refresh_interval_seconds: g.refresh_interval_seconds,
        is_active: g.is_active,
        last_refreshed_at: g.last_refreshed_at,
        next_refresh_at: g.next_refresh_at,
        cached_exact_count: g.cached_exact_count,
        cached_wildcard_count: g.cached_wildcard_count,
        cached_total_count,
        source_count,
        active_source_count,
        created_at: g.created_at,
        updated_at: g.updated_at,
    }
}
