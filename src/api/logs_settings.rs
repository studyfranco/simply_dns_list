//! Sync telemetry (`GET /api/sync-logs`), system introspection (`GET /api/settings`), and
//! Master-only security audit trail (`GET /api/audit-logs`).

use std::collections::HashSet;

use axum::{Extension, Json, extract::State, response::IntoResponse};
use sea_orm::{
    ColumnTrait, Condition, DbBackend, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::support::require_master;
use crate::db::timestamp_bound;
use crate::entities::{
    api_key, api_key_permission, audit_log,
    prelude::{
        ApiKey, ApiKeyPermission, AuditLog, ExclusionGroup, ExportEndpoint, ListGroup, ListSource,
        SyncLog,
    },
    sync_log,
};
use crate::error::AppError;
use crate::extract::StrictQuery;
use crate::state::AppState;

/// Query filters for `GET /api/sync-logs`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncLogQuery {
    /// Filter by `group_id`.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Filter by `source_id`.
    #[serde(default)]
    pub source_id: Option<Uuid>,
    /// Filter by `exclusion_group_id`.
    #[serde(default)]
    pub exclusion_group_id: Option<Uuid>,
    /// Filter by exact status (`SUCCESS`, `NOT_MODIFIED`, `DEGRADED`, `FAILED`).
    #[serde(default)]
    pub status: Option<String>,
    /// Filter by trigger type (`SCHEDULER`, `MANUAL`, `EXCLUSION_SYNC`).
    #[serde(default)]
    pub trigger_type: Option<String>,
    /// Page size (`1..=500`, default `50`).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Page offset (default `0`).
    #[serde(default)]
    pub offset: Option<u64>,
}

/// `GET /api/sync-logs` — returns recent sync execution records scoped to caller visibility.
///
/// # Errors
/// Returns [`AppError`] on database query failure.
pub async fn list_sync_logs(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictQuery(query): StrictQuery<SyncLogQuery>,
) -> Result<impl IntoResponse, AppError> {
    let mut select = SyncLog::find().order_by_desc(sync_log::Column::CreatedAt);

    if !caller.is_master {
        let visible_groups: HashSet<Uuid> = ApiKeyPermission::find()
            .filter(api_key_permission::Column::ApiKeyId.eq(caller.id))
            .all(&state.db)
            .await?
            .into_iter()
            .filter(|p| p.can_manage_sources || p.can_export)
            .map(|p| p.list_group_id)
            .collect();
        if visible_groups.is_empty() {
            return Ok(Json(Vec::<sync_log::Model>::new()));
        }
        select = select.filter(sync_log::Column::GroupId.is_in(visible_groups));
    }

    if let Some(gid) = query.group_id {
        select = select.filter(sync_log::Column::GroupId.eq(gid));
    }
    if let Some(sid) = query.source_id {
        select = select.filter(sync_log::Column::SourceId.eq(sid));
    }
    if let Some(eid) = query.exclusion_group_id {
        select = select.filter(sync_log::Column::ExclusionGroupId.eq(eid));
    }
    if let Some(status) = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(sync_log::Column::Status.eq(status.to_ascii_uppercase()));
    }
    if let Some(trig) = query
        .trigger_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(sync_log::Column::TriggerType.eq(trig.to_ascii_uppercase()));
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);
    let rows = select.limit(limit).offset(offset).all(&state.db).await?;
    Ok(Json(rows))
}

/// System configuration and entity counts returned by `GET /api/settings`.
#[derive(Debug, Serialize)]
pub struct SettingsResponse {
    /// Configured `TRUSTED_PROXIES` entries.
    pub trusted_proxies: Vec<String>,
    /// Whether XChaCha20-Poly1305 secret encryption at rest is active.
    pub encryption_enabled: bool,
    /// Allowed `CANONICAL_V1` timestamp skew in seconds.
    pub signature_max_age_seconds: i64,
    /// Maximum decompressed payload size in bytes.
    pub max_decompressed_bytes: u64,
    /// Outbound HTTP fetch timeout in seconds.
    pub fetch_timeout_seconds: u64,
    /// `sync_logs` retention horizon in days (`0` = unlimited).
    pub sync_log_retention_days: i64,
    /// `audit_logs` retention horizon in days (`0` = unlimited).
    pub audit_log_retention_days: i64,
    /// Public feed burst request limit per IP.
    pub feed_rate_limit_max_requests: u32,
    /// Public feed rate-limit window in seconds.
    pub feed_rate_limit_window_seconds: u64,
    /// Background scheduler check cadence in seconds.
    pub scheduler_tick_seconds: u64,
    /// Total API keys.
    pub api_key_count: u64,
    /// Total list groups.
    pub group_count: u64,
    /// Total list sources.
    pub source_count: u64,
    /// Total exclusion groups.
    pub exclusion_group_count: u64,
    /// Total export endpoints.
    pub endpoint_count: u64,
    /// Total sync log rows.
    pub sync_log_count: u64,
    /// Total audit log rows.
    pub audit_log_count: u64,
    /// Total unique domains held across active in-memory snapshots.
    pub cached_unique_domains_count: usize,
}

/// `GET /api/settings` — returns effective runtime settings and entity counts (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or counting fails.
pub async fn get_settings(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let api_key_count = ApiKey::find().count(&state.db).await?;
    let group_count = ListGroup::find().count(&state.db).await?;
    let source_count = ListSource::find().count(&state.db).await?;
    let exclusion_group_count = ExclusionGroup::find().count(&state.db).await?;
    let endpoint_count = ExportEndpoint::find().count(&state.db).await?;
    let sync_log_count = SyncLog::find().count(&state.db).await?;
    let audit_log_count = AuditLog::find().count(&state.db).await?;
    let cached_unique_domains_count = state.dns_cache.unique_cached_domains_count().await;

    Ok(Json(SettingsResponse {
        trusted_proxies: state
            .config
            .trusted_proxies
            .matchers()
            .iter()
            .map(ToString::to_string)
            .collect(),
        encryption_enabled: state.cipher.is_encrypting(),
        signature_max_age_seconds: state.config.signature_max_age_seconds,
        max_decompressed_bytes: state.config.max_decompressed_bytes,
        fetch_timeout_seconds: state.config.fetch_timeout_seconds,
        sync_log_retention_days: state.config.sync_log_retention_days,
        audit_log_retention_days: state.config.audit_log_retention_days,
        feed_rate_limit_max_requests: state.config.feed_rate_limit_max_requests,
        feed_rate_limit_window_seconds: state.config.feed_rate_limit_window_seconds,
        scheduler_tick_seconds: state.config.scheduler_tick_seconds,
        api_key_count,
        group_count,
        source_count,
        exclusion_group_count,
        endpoint_count,
        sync_log_count,
        audit_log_count,
        cached_unique_domains_count,
    }))
}

/// Query filters for `GET /api/audit-logs`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogQuery {
    /// Filter by acting key name, prefix, or UUID.
    #[serde(default)]
    pub api_key_name: Option<String>,
    /// Alias for `api_key_name` matching cross-service UI filter conventions.
    #[serde(default)]
    pub api_key: Option<String>,
    /// Filter by substring of the action code.
    #[serde(default)]
    pub action: Option<String>,
    /// Filter by a complete action code.
    #[serde(default)]
    pub action_exact: Option<String>,
    /// Filter by target resource substring.
    #[serde(default)]
    pub target_resource: Option<String>,
    /// Filter by client IP substring.
    #[serde(default)]
    pub client_ip: Option<String>,
    /// Start timestamp (inclusive `>=`, RFC 3339).
    #[serde(default)]
    pub from: Option<String>,
    /// Alias for `from`.
    #[serde(default)]
    pub since: Option<String>,
    /// End timestamp (inclusive `<=`, RFC 3339).
    #[serde(default)]
    pub until: Option<String>,
    /// Page size (`1..=500`, default `50`).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Page offset (default `0`).
    #[serde(default)]
    pub offset: Option<u64>,
}

/// Audit log wire representation exposing both `created_at` and `timestamp` RFC 3339 fields.
#[derive(Debug, Serialize)]
pub struct AuditLogView {
    /// Audit row fields flattened at top level (`created_at` included).
    #[serde(flatten)]
    pub row: audit_log::Model,
    /// Identical RFC 3339 timestamp alias for ecosystem-wide UI parity.
    #[serde(with = "crate::timestamps")]
    pub timestamp: time::PrimitiveDateTime,
}

/// `GET /api/audit-logs` — returns filtered security audit entries with inclusive `until <=` bounds (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or timestamp filters are malformed.
pub async fn list_audit_logs(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictQuery(query): StrictQuery<AuditLogQuery>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let rows = audit_log_select(state.db.get_database_backend(), &query)?
        .all(&state.db)
        .await?;

    let views: Vec<AuditLogView> = rows
        .into_iter()
        .map(|row| {
            let ts = row.created_at;
            AuditLogView { row, timestamp: ts }
        })
        .collect();

    Ok(Json(views))
}

/// Builds the indexed audit log query used by the HTTP handler.
///
/// # Errors
/// Returns [`AppError`] when a timestamp filter is malformed or cannot be formatted.
pub fn audit_log_select(
    backend: DbBackend,
    query: &AuditLogQuery,
) -> Result<sea_orm::Select<AuditLog>, AppError> {
    let mut select = AuditLog::find().order_by_desc(audit_log::Column::CreatedAt);

    let key_filter = query
        .api_key_name
        .as_deref()
        .or(query.api_key.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(kf) = key_filter {
        let mut cond = Condition::any()
            .add(audit_log::Column::ApiKeyName.contains(kf))
            .add(audit_log::Column::ApiKeyPrefix.contains(kf));
        if let Ok(uuid) = Uuid::parse_str(kf) {
            cond = cond.add(audit_log::Column::ApiKeyId.eq(uuid));
        }
        select = select.filter(cond);
    }

    if let Some(action) = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(audit_log::Column::Action.contains(action));
    }
    if let Some(action) = query
        .action_exact
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(audit_log::Column::Action.eq(action));
    }
    if let Some(target) = query
        .target_resource
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(audit_log::Column::TargetResource.contains(target));
    }
    if let Some(ip) = query
        .client_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(audit_log::Column::ClientIp.contains(ip));
    }

    let lower_raw = query.from.as_deref().or(query.since.as_deref());
    for (label, raw_opt, is_upper) in [
        ("from", lower_raw, false),
        ("until", query.until.as_deref(), true),
    ] {
        if let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = crate::timestamps::parse_rfc3339(raw).ok_or_else(|| {
                AppError::InvalidInput(format!("Malformed '{label}' RFC 3339 timestamp"))
            })?;
            let bound = timestamp_bound(backend, parsed, is_upper)?;
            select = select.filter(if is_upper {
                audit_log::Column::CreatedAt.lte(bound)
            } else {
                audit_log::Column::CreatedAt.gte(bound)
            });
        }
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);
    Ok(select.limit(limit).offset(offset))
}
