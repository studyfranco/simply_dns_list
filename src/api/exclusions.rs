//! Exclusion group CRUD, multi-source remote allowlists, refresh, and bulk entry management
//! (`/api/exclusions*`, `/api/exclusion-sources*`).

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use axum::{Extension, Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, ExprTrait,
    QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::api::support::{
    create_audit_log, describe_resource, normalize_safe_name, require_master,
};
use crate::credentials;
use crate::domain::normalize_domain;
use crate::entities::{
    api_key, api_key_permission, exclusion_entry, exclusion_group, exclusion_source,
    prelude::{
        ApiKeyPermission, ExclusionEntry, ExclusionGroup, ExclusionSnapshot, ExclusionSource,
    },
};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::middleware::ClientIp;
use crate::parsers::ParserMode;
use crate::state::AppState;
use crate::sync;

const MIN_EXCLUSION_REFRESH_SECONDS: i32 = 60;
const DEFAULT_EXCLUSION_REFRESH_SECONDS: i32 = 3600;

const fn default_true() -> bool {
    true
}

/// Summary representation of an `exclusion_groups` row.
#[derive(Clone, Debug, Serialize)]
pub struct ExclusionGroupResponse {
    /// Exclusion group UUID.
    pub id: Uuid,
    /// Unique name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Global allowlist flag.
    pub is_global: bool,
    /// Whether the allowlist is applied and scheduled.
    pub is_active: bool,
    /// Remote allowlist settings.
    #[serde(flatten)]
    pub remote: RemoteExclusionSettings,
    /// Latest remote sync status.
    pub last_status: Option<String>,
    /// Latest remote sync error, if any.
    pub last_error: Option<String>,
    /// Total active exclusions (manual + legacy remote snapshot + active `exclusion_sources`).
    pub cached_count: i64,
    /// Manual entry count.
    pub manual_entry_count: usize,
    /// Total child `exclusion_sources` count.
    pub source_count: usize,
    /// Active child `exclusion_sources` count.
    pub active_source_count: usize,
    /// Last remote sync timestamp.
    #[serde(with = "crate::timestamps::option")]
    pub last_synced_at: Option<time::PrimitiveDateTime>,
    /// Next scheduled remote refresh.
    #[serde(with = "crate::timestamps::option")]
    pub next_refresh_at: Option<time::PrimitiveDateTime>,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-updated timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// Remote settings exposed without the write-only allowlist URL.
#[derive(Clone, Debug, Serialize)]
pub struct RemoteExclusionSettings {
    /// Whether a legacy remote allowlist URL is configured on the group.
    pub has_source_url: bool,
    /// Whether to accept zero valid remote exclusions on the legacy URL.
    pub allow_empty: bool,
    /// Optional refresh cadence in seconds (`>= 60`).
    pub refresh_interval_seconds: Option<i32>,
}

/// Detailed exclusion group response including manual `entries` and remote `sources`.
#[derive(Debug, Serialize)]
pub struct ExclusionGroupDetailResponse {
    /// Group summary flattened at top level.
    #[serde(flatten)]
    pub group: ExclusionGroupResponse,
    /// Manual exclusion entries in this group.
    pub entries: Vec<exclusion_entry::Model>,
    /// Remote exclusion sources in this group.
    pub sources: Vec<ExclusionSourceResponse>,
}

/// Availability of write-only upstream settings for an `exclusion_sources` row.
#[derive(Clone, Debug, Serialize)]
pub struct ExclusionSourceCredentialStatus {
    /// Whether a sealed remote allowlist URL is configured.
    pub has_source_url: bool,
    /// Optional HTTP authentication header name.
    pub auth_header_name: Option<String>,
    /// Whether a sealed HTTP authentication header value is configured.
    pub has_auth_header: bool,
}

/// Serialized representation of an `exclusion_sources` row with write-only secrets redacted.
#[derive(Clone, Debug, Serialize)]
pub struct ExclusionSourceResponse {
    /// Exclusion source UUID.
    pub id: Uuid,
    /// Parent `exclusion_groups.id`.
    pub exclusion_group_id: Uuid,
    /// Exclusion source name (unique within group).
    pub name: String,
    /// Availability of write-only upstream settings.
    #[serde(flatten)]
    pub credentials: ExclusionSourceCredentialStatus,
    /// Configured parser mode (`"AUTO"` or explicit parser tag).
    pub parser_mode: String,
    /// Optional JSON parser settings.
    pub parser_config_json: Option<String>,
    /// Active toggle.
    pub is_active: bool,
    /// Whether zero valid domains are accepted on refresh.
    pub allow_empty: bool,
    /// Cached upstream `ETag`.
    pub etag: Option<String>,
    /// Cached upstream `Last-Modified`.
    pub last_modified: Option<String>,
    /// Latest sync status.
    pub last_status: Option<String>,
    /// Latest sync diagnostic error, if any.
    pub last_error: Option<String>,
    /// Active domain count in `exclusion_source_snapshots`.
    pub cached_count: i64,
    /// Timestamp of latest sync attempt.
    #[serde(with = "crate::timestamps::option")]
    pub last_synced_at: Option<time::PrimitiveDateTime>,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-updated timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

impl From<exclusion_source::Model> for ExclusionSourceResponse {
    fn from(m: exclusion_source::Model) -> Self {
        Self {
            id: m.id,
            exclusion_group_id: m.exclusion_group_id,
            name: m.name,
            credentials: ExclusionSourceCredentialStatus {
                has_source_url: !m.source_url.is_empty(),
                auth_header_name: m.auth_header_name,
                has_auth_header: m.auth_header_value_encrypted.is_some(),
            },
            parser_mode: m.parser_mode,
            parser_config_json: m.parser_config_json,
            is_active: m.is_active,
            allow_empty: m.allow_empty,
            etag: m.etag,
            last_modified: m.last_modified,
            last_status: m.last_status,
            last_error: m.last_error,
            cached_count: m.cached_count,
            last_synced_at: m.last_synced_at,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

/// Payload for `POST /api/exclusions`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateExclusionPayload {
    /// Unique exclusion group name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Global application flag (`false` by default).
    #[serde(default)]
    pub is_global: bool,
    /// Whether the allowlist is applied and scheduled (`true` by default).
    #[serde(default = "default_true")]
    pub is_active: bool,
    /// Optional remote allowlist URL.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Whether to accept zero valid remote exclusions.
    #[serde(default)]
    pub allow_empty: bool,
    /// Optional refresh interval in seconds (`>= 60`).
    #[serde(default)]
    pub refresh_interval_seconds: Option<i32>,
}

/// Payload for `PUT /api/exclusions/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateExclusionPayload {
    /// Updated name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated description (`""` clears).
    #[serde(default)]
    pub description: Option<String>,
    /// Updated global flag.
    #[serde(default)]
    pub is_global: Option<bool>,
    /// Updated active flag.
    #[serde(default)]
    pub is_active: Option<bool>,
    /// Updated `source_url` (`""` clears).
    #[serde(default)]
    pub source_url: Option<String>,
    /// Updated policy for zero valid remote exclusions.
    #[serde(default)]
    pub allow_empty: Option<bool>,
    /// Updated `refresh_interval_seconds`.
    #[serde(default)]
    pub refresh_interval_seconds: Option<i32>,
}

/// Payload for `POST /api/exclusions/{id}/sources`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateExclusionSourcePayload {
    /// Exclusion source name (unique within group).
    pub name: String,
    /// Remote HTTP/HTTPS allowlist URL (sealed at rest).
    pub source_url: String,
    /// Parser mode (`"AUTO"` by default).
    #[serde(default)]
    pub parser_mode: Option<String>,
    /// Optional JSON parser settings.
    #[serde(default)]
    pub parser_config_json: Option<String>,
    /// Optional HTTP authentication header name.
    #[serde(default)]
    pub auth_header_name: Option<String>,
    /// Write-only HTTP authentication header value.
    #[serde(default)]
    pub auth_header_value: Option<String>,
    /// Active flag (`true` by default).
    #[serde(default = "default_true")]
    pub is_active: bool,
    /// Accept zero valid domains on refresh (`false` by default).
    #[serde(default)]
    pub allow_empty: bool,
}

/// Payload for `PUT /api/exclusion-sources/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateExclusionSourcePayload {
    /// Updated name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated remote HTTP/HTTPS allowlist URL.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Updated parser mode.
    #[serde(default)]
    pub parser_mode: Option<String>,
    /// Updated JSON parser settings (`""` clears).
    #[serde(default)]
    pub parser_config_json: Option<String>,
    /// Updated HTTP authentication header name (`""` clears header + value).
    #[serde(default)]
    pub auth_header_name: Option<String>,
    /// Updated HTTP authentication header value (`""` clears header + value).
    #[serde(default)]
    pub auth_header_value: Option<String>,
    /// Updated active flag.
    #[serde(default)]
    pub is_active: Option<bool>,
    /// Updated `allow_empty` policy.
    #[serde(default)]
    pub allow_empty: Option<bool>,
}

/// `GET /api/exclusions` — lists all exclusion groups (visible to any authenticated key).
///
/// # Errors
/// Returns [`AppError`] on database query failure.
pub async fn list_exclusions(State(state): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let groups = ExclusionGroup::find()
        .order_by_asc(exclusion_group::Column::Name)
        .all(&state.db)
        .await?;
    let entry_rows = ExclusionEntry::find()
        .select_only()
        .column(exclusion_entry::Column::ExclusionGroupId)
        .column_as(exclusion_entry::Column::Id.count(), "cnt")
        .group_by(exclusion_entry::Column::ExclusionGroupId)
        .into_tuple::<(Uuid, i64)>()
        .all(&state.db)
        .await?;
    let source_rows = ExclusionSource::find()
        .select_only()
        .column(exclusion_source::Column::ExclusionGroupId)
        .column(exclusion_source::Column::IsActive)
        .column_as(exclusion_source::Column::Id.count(), "cnt")
        .group_by(exclusion_source::Column::ExclusionGroupId)
        .group_by(exclusion_source::Column::IsActive)
        .into_tuple::<(Uuid, bool, i64)>()
        .all(&state.db)
        .await?;

    let mut entry_counts: HashMap<Uuid, usize> = HashMap::with_capacity(entry_rows.len());
    for (gid, cnt) in entry_rows {
        entry_counts.insert(gid, usize::try_from(cnt).unwrap_or(0));
    }

    let mut source_counts: HashMap<Uuid, (usize, usize)> = HashMap::new();
    for (gid, is_active, cnt) in source_rows {
        let n = usize::try_from(cnt).unwrap_or(0);
        let pair = source_counts.entry(gid).or_default();
        pair.0 += n;
        if is_active {
            pair.1 += n;
        }
    }

    let out: Vec<ExclusionGroupResponse> = groups
        .into_iter()
        .map(|g| {
            let manual = entry_counts.get(&g.id).copied().unwrap_or(0);
            let (src_total, src_active) = source_counts.get(&g.id).copied().unwrap_or((0, 0));
            to_exclusion_response(g, manual, src_total, src_active)
        })
        .collect();
    Ok(Json(out))
}

/// `POST /api/exclusions` — creates an exclusion group (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, SSRF/interval validation error, or duplicate name.
pub async fn create_exclusion(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateExclusionPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let name = normalize_safe_name(&payload.name)?;
    if ExclusionGroup::find()
        .filter(exclusion_group::Column::Name.eq(&name))
        .one(&state.db)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "exclusion group '{name}' already exists"
        )));
    }

    let source_url = validate_optional_exclusion_url(&state, payload.source_url).await?;
    let interval =
        validate_optional_interval(payload.refresh_interval_seconds, source_url.is_some())?;

    let now = crate::timestamps::now_utc();
    let next_refresh_at = sync::next_scheduled_refresh(
        payload.is_active && source_url.is_some(),
        interval,
        None,
        now,
    );
    let txn = state.db.begin().await?;
    let created = exclusion_group::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name),
        description: Set(payload
            .description
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())),
        is_global: Set(payload.is_global),
        is_active: Set(payload.is_active),
        source_url: Set(source_url),
        allow_empty: Set(payload.allow_empty),
        refresh_interval_seconds: Set(interval),
        etag: Set(None),
        last_modified: Set(None),
        last_status: Set(None),
        last_error: Set(None),
        cached_count: Set(0),
        last_synced_at: Set(None),
        next_refresh_at: Set(next_refresh_at),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_CREATE",
        describe_resource("exclusion_group", created.id, &created.name),
        Some(format!("is_global={}", created.is_global)),
    )
    .await?;

    txn.commit().await?;
    state.dns_cache.reconcile_after_commit(&state.db).await;
    Ok((
        StatusCode::CREATED,
        Json(to_exclusion_response(created, 0, 0, 0)),
    ))
}

/// `GET /api/exclusions/{id}` — retrieves an exclusion group, its manual entries, and its remote sources.
///
/// # Errors
/// Returns [`AppError::Forbidden`] for unprivileged keys or [`AppError::NotFound`] if missing.
pub async fn get_exclusion(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_exclusion_read_access(&state.db, &caller).await?;
    let group = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let entries = ExclusionEntry::find()
        .filter(exclusion_entry::Column::ExclusionGroupId.eq(id))
        .order_by_asc(exclusion_entry::Column::Domain)
        .all(&state.db)
        .await?;
    let sources = ExclusionSource::find()
        .filter(exclusion_source::Column::ExclusionGroupId.eq(id))
        .order_by_asc(exclusion_source::Column::Name)
        .all(&state.db)
        .await?;
    let manual = entries.len();
    let src_total = sources.len();
    let src_active = sources.iter().filter(|s| s.is_active).count();
    Ok(Json(ExclusionGroupDetailResponse {
        group: to_exclusion_response(group, manual, src_total, src_active),
        entries,
        sources: sources
            .into_iter()
            .map(ExclusionSourceResponse::from)
            .collect(),
    }))
}

/// `PUT /api/exclusions/{id}` — updates an exclusion group (Master-only) and recompiles `DnsCache`.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, validation failure, or duplicate name.
pub async fn update_exclusion(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<UpdateExclusionPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _refresh = state.exclusion_refreshes.claim(id)?;

    let existing = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let child_sources = ExclusionSource::find()
        .filter(exclusion_source::Column::ExclusionGroupId.eq(id))
        .all(&state.db)
        .await?;
    let src_total = child_sources.len();
    let src_active = child_sources.iter().filter(|s| s.is_active).count();
    let (active, remove_snapshot) =
        build_updated_exclusion_model(&state, &existing, payload, src_active > 0).await?;

    let txn = state.db.begin().await?;
    if remove_snapshot {
        ExclusionSnapshot::delete_by_id(id).exec(&txn).await?;
    }
    let updated = active.update(&txn).await?;
    let manual = recompute_exclusion_cached_count(&txn, id, &state).await?;
    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_UPDATE",
        describe_resource("exclusion_group", updated.id, &updated.name),
        None,
    )
    .await?;

    txn.commit().await?;
    if remove_snapshot {
        state
            .dns_cache
            .remove_exclusion_snapshot(&state.db, id)
            .await?;
    } else {
        state.dns_cache.recompile_all_from_db(&state.db).await?;
    }

    let reloaded = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .unwrap_or(updated);

    Ok(Json(to_exclusion_response(
        reloaded, manual, src_total, src_active,
    )))
}

async fn build_updated_exclusion_model(
    state: &AppState,
    existing: &exclusion_group::Model,
    payload: UpdateExclusionPayload,
    has_active_sources: bool,
) -> Result<(exclusion_group::ActiveModel, bool), AppError> {
    let mut active: exclusion_group::ActiveModel = existing.clone().into();
    if let Some(raw_name) = payload.name {
        let trimmed = normalize_safe_name(&raw_name)?;
        if trimmed != existing.name
            && ExclusionGroup::find()
                .filter(exclusion_group::Column::Name.eq(&trimmed))
                .one(&state.db)
                .await?
                .is_some()
        {
            return Err(AppError::Conflict(format!(
                "exclusion group '{trimmed}' already exists"
            )));
        }
        active.name = Set(trimmed);
    }
    if let Some(desc) = payload.description {
        let trimmed = desc.trim().to_owned();
        active.description = Set((!trimmed.is_empty()).then_some(trimmed));
    }
    if let Some(is_global) = payload.is_global {
        active.is_global = Set(is_global);
    }
    active.is_active = payload.is_active.map_or(active.is_active, Set);
    active.allow_empty = payload.allow_empty.map_or(active.allow_empty, Set);

    let url_updated = payload.source_url.is_some();
    let next_url = match payload.source_url {
        Some(raw) => validate_optional_exclusion_url(state, Some(raw)).await?,
        None => existing.source_url.clone(),
    };
    let has_remote = next_url.is_some() || has_active_sources;
    let existing_valid_interval = existing
        .refresh_interval_seconds
        .filter(|&secs| secs >= MIN_EXCLUSION_REFRESH_SECONDS);
    let needs_default_interval = has_remote && existing_valid_interval.is_none();
    let interval =
        if payload.refresh_interval_seconds.is_some() || url_updated || needs_default_interval {
            let candidate = payload.refresh_interval_seconds.or(if has_remote {
                existing_valid_interval
            } else {
                existing.refresh_interval_seconds
            });
            let interval = validate_optional_interval(candidate, has_remote)?;
            active.refresh_interval_seconds = Set(interval);
            interval
        } else {
            existing.refresh_interval_seconds
        };
    let remove_snapshot = next_url.is_none() && existing.source_url.is_some();
    if next_url != existing.source_url {
        active.etag = Set(None);
        active.last_modified = Set(None);
    }
    let now = crate::timestamps::now_utc();
    if payload.refresh_interval_seconds.is_some()
        || payload.is_active.is_some()
        || url_updated
        || needs_default_interval
    {
        active.next_refresh_at = Set(sync::next_scheduled_refresh(
            payload.is_active.unwrap_or(existing.is_active) && has_remote,
            interval,
            existing.last_synced_at,
            now,
        ));
    }
    active.source_url = Set(next_url);
    active.updated_at = Set(now);
    Ok((active, remove_snapshot))
}

/// `DELETE /api/exclusions/{id}` — deletes an exclusion group and recompiles `DnsCache` (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing group.
pub async fn delete_exclusion(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _refresh = state.exclusion_refreshes.claim(id)?;

    let existing = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let desc = describe_resource("exclusion_group", existing.id, &existing.name);

    let txn = state.db.begin().await?;
    let del = ExclusionGroup::delete_by_id(id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    create_audit_log(&txn, &caller, client_ip.0, "EXCLUSION_DELETE", desc, None).await?;
    txn.commit().await?;
    state
        .dns_cache
        .remove_exclusion_snapshot(&state.db, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/exclusions/{id}/refresh` — refreshes legacy `source_url` and all active `exclusion_sources` for `id` (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing exclusion group.
pub async fn refresh_exclusion(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let existing = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let summary = sync::sync_exclusion_group(&state, id).await?;

    create_audit_log(
        &state.db,
        &caller,
        client_ip.0,
        "EXCLUSION_REFRESH",
        describe_resource("exclusion_group", existing.id, &existing.name),
        Some(format!(
            "status={} total={}",
            summary.status, summary.total_domains_count
        )),
    )
    .await?;

    Ok(Json(summary))
}

/// `GET /api/exclusions/{id}/sources` — lists remote `exclusion_sources` in `id`.
///
/// # Errors
/// Returns [`AppError::Forbidden`] for unprivileged keys or [`AppError::NotFound`] if `id` is missing.
pub async fn list_exclusion_sources(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_exclusion_read_access(&state.db, &caller).await?;
    let _ = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let rows = ExclusionSource::find()
        .filter(exclusion_source::Column::ExclusionGroupId.eq(id))
        .order_by_asc(exclusion_source::Column::Name)
        .all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(ExclusionSourceResponse::from)
            .collect::<Vec<_>>(),
    ))
}

async fn ensure_group_refresh_scheduled<C: ConnectionTrait>(
    db: &C,
    group: exclusion_group::Model,
    now: time::PrimitiveDateTime,
) -> Result<(), AppError> {
    let needs_interval = group
        .refresh_interval_seconds
        .is_none_or(|secs| secs < MIN_EXCLUSION_REFRESH_SECONDS);
    let needs_next_refresh = group.is_active && group.next_refresh_at.is_none();
    if needs_interval || needs_next_refresh {
        let mut active_grp: exclusion_group::ActiveModel = group.into();
        if needs_interval {
            active_grp.refresh_interval_seconds = Set(Some(DEFAULT_EXCLUSION_REFRESH_SECONDS));
        }
        if needs_next_refresh {
            active_grp.next_refresh_at = Set(Some(now));
        }
        active_grp.updated_at = Set(now);
        active_grp.update(db).await?;
    }
    Ok(())
}

/// `POST /api/exclusions/{id}/sources` — creates a remote `exclusion_sources` row in `id` (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, SSRF/header/parser validation failure, or duplicate name.
pub async fn create_exclusion_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(group_id): StrictPath,
    StrictJson(payload): StrictJson<CreateExclusionSourcePayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _group_claim = state.exclusion_refreshes.claim(group_id)?;

    let group = ExclusionGroup::find_by_id(group_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let name = normalize_safe_name(&payload.name)?;
    if ExclusionSource::find()
        .filter(exclusion_source::Column::ExclusionGroupId.eq(group_id))
        .filter(exclusion_source::Column::Name.eq(&name))
        .one(&state.db)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "exclusion source '{name}' already exists in this exclusion group"
        )));
    }

    let mode = parse_optional_parser_mode(payload.parser_mode.as_deref())?;
    let parser_config_json =
        sync::validate_exclusion_parser_settings(payload.parser_config_json.as_deref())
            .map_err(AppError::InvalidInput)?;
    let (sealed_url, _) = validate_required_exclusion_url(&state, &payload.source_url).await?;
    let (auth_name, auth_sealed) = validate_new_auth_header(
        &state,
        payload.auth_header_name.as_deref(),
        payload.auth_header_value.as_deref(),
    )?;

    let now = crate::timestamps::now_utc();
    let source_id = Uuid::new_v4();
    let _src_claim = state.exclusion_source_refreshes.claim(source_id)?;
    let txn = state.db.begin().await?;
    let created = exclusion_source::ActiveModel {
        id: Set(source_id),
        exclusion_group_id: Set(group_id),
        name: Set(name),
        source_url: Set(sealed_url),
        parser_mode: Set(mode.as_str().to_owned()),
        parser_config_json: Set(parser_config_json),
        auth_header_name: Set(auth_name),
        auth_header_value_encrypted: Set(auth_sealed),
        is_active: Set(payload.is_active),
        allow_empty: Set(payload.allow_empty),
        etag: Set(None),
        last_modified: Set(None),
        last_status: Set(None),
        last_error: Set(None),
        cached_count: Set(0),
        last_synced_at: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    if payload.is_active {
        ensure_group_refresh_scheduled(&txn, group, now).await?;
    }

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_SOURCE_CREATE",
        describe_resource("exclusion_source", created.id, &created.name),
        Some(format!("mode={}", created.parser_mode)),
    )
    .await?;

    txn.commit().await?;
    state.dns_cache.reconcile_after_commit(&state.db).await;

    Ok((
        StatusCode::CREATED,
        Json(ExclusionSourceResponse::from(created)),
    ))
}

/// `GET /api/exclusion-sources/{id}` — retrieves a single `exclusion_sources` row.
///
/// # Errors
/// Returns [`AppError::Forbidden`] for unprivileged keys or [`AppError::NotFound`] if missing.
pub async fn get_exclusion_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_exclusion_read_access(&state.db, &caller).await?;
    let src = ExclusionSource::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(ExclusionSourceResponse::from(src)))
}

/// `PUT /api/exclusion-sources/{id}` — updates an `exclusion_sources` row (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, validation failure, or duplicate name.
pub async fn update_exclusion_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<UpdateExclusionSourcePayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _src_claim = state.exclusion_source_refreshes.claim(id)?;
    let existing = ExclusionSource::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let group_id = existing.exclusion_group_id;
    let _grp_claim = state.exclusion_refreshes.claim(group_id)?;

    let next_name =
        resolve_updated_exclusion_source_name(&state.db, &existing, payload.name).await?;
    let next_mode = match payload.parser_mode.as_deref() {
        Some(raw) => {
            ParserMode::from_str(raw).map_err(|e| AppError::InvalidInput(e.to_string()))?
        }
        None => ParserMode::from_str(&existing.parser_mode).unwrap_or(ParserMode::Auto),
    };
    let next_parser = if let Some(ref raw) = payload.parser_config_json {
        sync::validate_exclusion_parser_settings(Some(raw)).map_err(AppError::InvalidInput)?
    } else {
        existing.parser_config_json.clone()
    };

    let existing_origin = open_origin_digest(&state, &existing.source_url)?;
    let (next_url, next_origin) = if let Some(ref raw_url) = payload.source_url {
        validate_required_exclusion_url(&state, raw_url).await?
    } else {
        (existing.source_url.clone(), existing_origin.clone())
    };

    let (next_auth_name, next_auth_sealed) = resolve_updated_auth_header(
        &state,
        &existing,
        existing_origin != next_origin,
        payload.auth_header_name.as_deref(),
        payload.auth_header_value.as_deref(),
    )?;

    let next_allow_empty = payload.allow_empty.unwrap_or(existing.allow_empty);
    let invalidate_validators = next_url != existing.source_url
        || next_mode.as_str() != existing.parser_mode
        || next_parser != existing.parser_config_json
        || next_auth_name != existing.auth_header_name
        || next_auth_sealed != existing.auth_header_value_encrypted
        || next_allow_empty != existing.allow_empty;

    let now = crate::timestamps::now_utc();
    let mut active: exclusion_source::ActiveModel = existing.into();
    active.name = Set(next_name);
    active.source_url = Set(next_url);
    active.parser_mode = Set(next_mode.as_str().to_owned());
    active.parser_config_json = Set(next_parser);
    active.auth_header_name = Set(next_auth_name);
    active.auth_header_value_encrypted = Set(next_auth_sealed);
    if let Some(is_active) = payload.is_active {
        active.is_active = Set(is_active);
    }
    active.allow_empty = Set(next_allow_empty);
    if invalidate_validators {
        active.etag = Set(None);
        active.last_modified = Set(None);
    }
    active.updated_at = Set(now);

    let txn = state.db.begin().await?;
    let updated = active.update(&txn).await?;
    if payload.is_active == Some(true)
        && let Some(group) = ExclusionGroup::find_by_id(group_id).one(&txn).await?
    {
        ensure_group_refresh_scheduled(&txn, group, now).await?;
    }
    let _ = recompute_exclusion_cached_count(&txn, group_id, &state).await?;
    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_SOURCE_UPDATE",
        describe_resource("exclusion_source", updated.id, &updated.name),
        None,
    )
    .await?;
    txn.commit().await?;

    state.dns_cache.recompile_all_from_db(&state.db).await?;
    Ok(Json(ExclusionSourceResponse::from(updated)))
}

/// `DELETE /api/exclusion-sources/{id}` — deletes an `exclusion_sources` row and evicts its snapshot (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing source.
pub async fn delete_exclusion_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _src_claim = state.exclusion_source_refreshes.claim(id)?;
    let existing = ExclusionSource::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let group_id = existing.exclusion_group_id;
    let _grp_claim = state.exclusion_refreshes.claim(group_id)?;

    let desc = describe_resource("exclusion_source", existing.id, &existing.name);
    let txn = state.db.begin().await?;
    let del = ExclusionSource::delete_by_id(id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }
    let _ = recompute_exclusion_cached_count(&txn, group_id, &state).await?;
    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_SOURCE_DELETE",
        desc,
        None,
    )
    .await?;
    txn.commit().await?;

    state
        .dns_cache
        .remove_exclusion_source_snapshot(&state.db, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/exclusion-sources/{id}/refresh` — triggers an immediate synchronous refresh of `id` (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing source.
pub async fn refresh_exclusion_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let existing = ExclusionSource::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let summary = sync::sync_single_exclusion_source(&state, id, "MANUAL").await?;
    create_audit_log(
        &state.db,
        &caller,
        client_ip.0,
        "EXCLUSION_SOURCE_REFRESH",
        describe_resource("exclusion_source", existing.id, &existing.name),
        Some(format!(
            "status={} total={}",
            summary.status, summary.total_domains_count
        )),
    )
    .await?;

    Ok(Json(summary))
}

/// `GET /api/exclusions/{id}/entries` — lists manual entries in `id`.
///
/// # Errors
/// Returns [`AppError::Forbidden`] for unprivileged keys or [`AppError::NotFound`] if `id` does not exist.
pub async fn list_exclusion_entries(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    require_exclusion_read_access(&state.db, &caller).await?;
    let _ = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let entries = ExclusionEntry::find()
        .filter(exclusion_entry::Column::ExclusionGroupId.eq(id))
        .order_by_asc(exclusion_entry::Column::Domain)
        .all(&state.db)
        .await?;
    Ok(Json(entries))
}

/// Payload for `POST /api/exclusions/{id}/entries` supporting both `domains: [...]` and single `domain`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkAddExclusionEntriesPayload {
    /// List of domains (may also contain newline/comma-separated items).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Convenience single-domain field.
    #[serde(default)]
    pub domain: Option<String>,
    /// Whether subdomains `*.domain` are also excluded (`true` by default; also accepts `is_wildcard`).
    #[serde(default = "default_true", alias = "is_wildcard")]
    pub match_subdomains: bool,
    /// Optional comment stored on added entries.
    #[serde(default)]
    pub comment: Option<String>,
}

/// `POST /api/exclusions/{id}/entries` — bulk-inserts normalized allowlist domains into `id` (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, empty/invalid domain list, or missing group.
pub async fn add_exclusion_entries(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<BulkAddExclusionEntriesPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _refresh = state.exclusion_refreshes.claim(id)?;

    let group = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let raw_candidates = collect_exclusion_candidates(&payload)?;

    let existing_domains: HashSet<String> = ExclusionEntry::find()
        .select_only()
        .column(exclusion_entry::Column::Domain)
        .filter(exclusion_entry::Column::ExclusionGroupId.eq(id))
        .into_tuple::<String>()
        .all(&state.db)
        .await?
        .into_iter()
        .collect();

    let comment = payload
        .comment
        .map(|c| c.trim().to_owned())
        .filter(|c| !c.is_empty());
    let now = crate::timestamps::now_utc();

    let txn = state.db.begin().await?;
    let mut seen = existing_domains;
    let mut added = Vec::new();
    let mut skipped_duplicates = 0usize;
    let mut invalid_domains = Vec::new();

    for raw in raw_candidates {
        let forced_wild = raw.starts_with("*.");
        let candidate = raw.strip_prefix("*.").unwrap_or(&raw);
        let Some(normalized) = normalize_domain(candidate) else {
            invalid_domains.push(raw);
            continue;
        };
        if !seen.insert(normalized.clone()) {
            skipped_duplicates += 1;
            continue;
        }
        let inserted = exclusion_entry::ActiveModel {
            id: Set(Uuid::new_v4()),
            exclusion_group_id: Set(id),
            domain: Set(normalized),
            match_subdomains: Set(payload.match_subdomains || forced_wild),
            comment: Set(comment.clone()),
            created_at: Set(now),
        }
        .insert(&txn)
        .await?;
        added.push(inserted);
    }

    if added.is_empty() && !invalid_domains.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "no valid DNS domains found; rejected: {}",
            invalid_domains.join(", ")
        )));
    }

    let _ = recompute_exclusion_cached_count(&txn, id, &state).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_ENTRIES_ADD",
        describe_resource("exclusion_group", group.id, &group.name),
        Some(format!(
            "added={} duplicates={skipped_duplicates}",
            added.len()
        )),
    )
    .await?;

    txn.commit().await?;
    state.dns_cache.reconcile_after_commit(&state.db).await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "added_count": added.len(),
            "skipped_count": skipped_duplicates,
            "invalid_domains": invalid_domains,
            "entries": added,
        })),
    ))
}

fn collect_exclusion_candidates(
    payload: &BulkAddExclusionEntriesPayload,
) -> Result<Vec<String>, AppError> {
    let mut raw_candidates = Vec::new();
    for item in payload
        .domains
        .iter()
        .map(String::as_str)
        .chain(payload.domain.as_deref())
    {
        for part in item.split(['\n', ',', ';', ' ', '\t']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                raw_candidates.push(trimmed.to_owned());
            }
        }
    }
    if raw_candidates.is_empty() {
        return Err(AppError::InvalidInput(
            "provide at least one domain in domains or domain".to_owned(),
        ));
    }
    Ok(raw_candidates)
}

/// `DELETE /api/exclusions/{id}/entries/{entry_id}` — deletes an exclusion entry (Master-only).
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing entry.
pub async fn delete_exclusion_entry(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath((id, entry_id)): StrictPath<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;
    let _refresh = state.exclusion_refreshes.claim(id)?;

    let group = ExclusionGroup::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let entry = ExclusionEntry::find_by_id(entry_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    if entry.exclusion_group_id != id {
        return Err(AppError::NotFound);
    }

    let domain = entry.domain.clone();
    let txn = state.db.begin().await?;
    let del = ExclusionEntry::delete_by_id(entry_id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    let _ = recompute_exclusion_cached_count(&txn, id, &state).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "EXCLUSION_ENTRY_DELETE",
        describe_resource("exclusion_group", group.id, &group.name),
        Some(format!("domain={domain}")),
    )
    .await?;

    txn.commit().await?;
    state.dns_cache.reconcile_after_commit(&state.db).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn can_read_exclusions(
    db: &impl sea_orm::ConnectionTrait,
    caller: &api_key::Model,
) -> Result<bool, AppError> {
    if caller.is_master {
        return Ok(true);
    }
    Ok(ApiKeyPermission::find()
        .filter(api_key_permission::Column::ApiKeyId.eq(caller.id))
        .filter(
            api_key_permission::Column::CanManageSources
                .eq(true)
                .or(api_key_permission::Column::CanExport.eq(true)),
        )
        .one(db)
        .await?
        .is_some())
}

pub(super) async fn require_exclusion_read_access(
    db: &impl sea_orm::ConnectionTrait,
    caller: &api_key::Model,
) -> Result<(), AppError> {
    if can_read_exclusions(db, caller).await? {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "You do not have permission to view exclusion details".to_owned(),
        ))
    }
}

fn parse_optional_parser_mode(raw: Option<&str>) -> Result<ParserMode, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(mode_str) => {
            ParserMode::from_str(mode_str).map_err(|e| AppError::InvalidInput(e.to_string()))
        }
        None => Ok(ParserMode::Auto),
    }
}

async fn validate_required_exclusion_url(
    state: &AppState,
    raw: &str,
) -> Result<(String, String), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "source_url must not be empty".to_owned(),
        ));
    }
    credentials::validate_and_seal_url(state, trimmed).await
}

fn open_origin_digest(state: &AppState, sealed_url: &str) -> Result<String, AppError> {
    let raw = credentials::open(&state.cipher, Some(sealed_url))?.unwrap_or_default();
    let parsed = url::Url::parse(&raw).map_err(|_| AppError::Internal)?;
    Ok(credentials::origin_digest(&parsed))
}

fn validate_new_auth_header(
    state: &AppState,
    raw_name: Option<&str>,
    raw_value: Option<&str>,
) -> Result<(Option<String>, Option<String>), AppError> {
    let name = raw_name.map(str::trim).filter(|s| !s.is_empty());
    let value = raw_value.map(str::trim).filter(|s| !s.is_empty());
    match (name, value) {
        (None, None) => Ok((None, None)),
        (Some(n), Some(v)) => {
            let valid_name =
                sync::validate_single_auth_header(n, v).map_err(AppError::InvalidInput)?;
            let sealed = credentials::seal(&state.cipher, Some(v))?;
            Ok((Some(valid_name), sealed))
        }
        _ => Err(AppError::InvalidInput(
            "auth_header_name and auth_header_value must be provided together".to_owned(),
        )),
    }
}

fn resolve_updated_auth_header(
    state: &AppState,
    existing: &exclusion_source::Model,
    origin_changed: bool,
    raw_name: Option<&str>,
    raw_value: Option<&str>,
) -> Result<(Option<String>, Option<String>), AppError> {
    let clears_header = raw_name.is_some_and(|s| s.trim().is_empty())
        || raw_value.is_some_and(|s| s.trim().is_empty());
    if clears_header {
        return Ok((None, None));
    }

    let replaces_value = raw_value.is_some_and(|s| !s.trim().is_empty());
    if origin_changed && existing.auth_header_value_encrypted.is_some() && !replaces_value {
        return Err(AppError::InvalidInput(
            "Replace or clear saved auth header when changing the source origin".to_owned(),
        ));
    }

    match (raw_name, raw_value) {
        (None, None) => Ok((
            existing.auth_header_name.clone(),
            existing.auth_header_value_encrypted.clone(),
        )),
        (Some(n), Some(v)) => validate_new_auth_header(state, Some(n), Some(v)),
        (Some(n), None) => {
            let Some(existing_enc) = existing.auth_header_value_encrypted.as_deref() else {
                return Err(AppError::InvalidInput(
                    "auth_header_value is required when setting auth_header_name".to_owned(),
                ));
            };
            let opened = credentials::open(&state.cipher, Some(existing_enc))?.unwrap_or_default();
            let valid_name =
                sync::validate_single_auth_header(n, &opened).map_err(AppError::InvalidInput)?;
            Ok((Some(valid_name), Some(existing_enc.to_owned())))
        }
        (None, Some(v)) => {
            let Some(existing_name) = existing.auth_header_name.as_deref() else {
                return Err(AppError::InvalidInput(
                    "auth_header_name is required when setting auth_header_value".to_owned(),
                ));
            };
            validate_new_auth_header(state, Some(existing_name), Some(v))
        }
    }
}

async fn resolve_updated_exclusion_source_name(
    db: &sea_orm::DatabaseConnection,
    existing: &exclusion_source::Model,
    candidate: Option<String>,
) -> Result<String, AppError> {
    let Some(raw) = candidate else {
        return Ok(existing.name.clone());
    };
    let trimmed = normalize_safe_name(&raw)?;
    if trimmed != existing.name
        && ExclusionSource::find()
            .filter(exclusion_source::Column::ExclusionGroupId.eq(existing.exclusion_group_id))
            .filter(exclusion_source::Column::Name.eq(&trimmed))
            .one(db)
            .await?
            .is_some()
    {
        return Err(AppError::Conflict(format!(
            "exclusion source '{trimmed}' already exists in this exclusion group"
        )));
    }
    Ok(trimmed)
}

async fn validate_optional_exclusion_url(
    state: &AppState,
    raw: Option<String>,
) -> Result<Option<String>, AppError> {
    let Some(trimmed) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let (sealed, _) = credentials::validate_and_seal_url(state, &trimmed).await?;
    Ok(Some(sealed))
}

fn validate_optional_interval(
    interval: Option<i32>,
    has_remote: bool,
) -> Result<Option<i32>, AppError> {
    let Some(val) = interval else {
        return Ok(has_remote.then_some(DEFAULT_EXCLUSION_REFRESH_SECONDS));
    };
    if val == 0 && !has_remote {
        return Ok(None);
    }
    if val < MIN_EXCLUSION_REFRESH_SECONDS {
        return Err(AppError::InvalidInput(format!(
            "refresh_interval_seconds must be at least {MIN_EXCLUSION_REFRESH_SECONDS}"
        )));
    }
    Ok(Some(val))
}

async fn recompute_exclusion_cached_count(
    db: &impl ConnectionTrait,
    exclusion_group_id: Uuid,
    state: &AppState,
) -> Result<usize, AppError> {
    let (manual_len, _) = sync::recompute_exclusion_group_cached_count(
        db,
        exclusion_group_id,
        state.config.max_decompressed_bytes,
        &state.config.protected_suffixes,
    )
    .await?;
    Ok(manual_len)
}

fn to_exclusion_response(
    g: exclusion_group::Model,
    manual_entry_count: usize,
    source_count: usize,
    active_source_count: usize,
) -> ExclusionGroupResponse {
    ExclusionGroupResponse {
        id: g.id,
        name: g.name,
        description: g.description,
        is_global: g.is_global,
        is_active: g.is_active,
        remote: RemoteExclusionSettings {
            has_source_url: g.source_url.is_some(),
            allow_empty: g.allow_empty,
            refresh_interval_seconds: g.refresh_interval_seconds,
        },
        last_status: g.last_status,
        last_error: g.last_error,
        cached_count: g.cached_count,
        manual_entry_count,
        source_count,
        active_source_count,
        last_synced_at: g.last_synced_at,
        next_refresh_at: g.next_refresh_at,
        created_at: g.created_at,
        updated_at: g.updated_at,
    }
}
