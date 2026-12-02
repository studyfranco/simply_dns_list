//! List source CRUD, dry-run `test-fetch`, and on-demand source refresh endpoints.

use std::str::FromStr;

use axum::{Extension, Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, QueryTrait, TransactionTrait, sea_query::Condition,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::support::{
    create_audit_log, describe_resource, normalize_safe_name, require_group_manage_sources,
    require_group_visible,
};
use crate::credentials;
use crate::entities::{
    api_key, api_key_permission, list_source,
    prelude::{ApiKeyPermission, ListSource},
};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::middleware::ClientIp;
use crate::parsers::{ParserMode, parse_feed};
use crate::state::AppState;
use crate::sync::{self, TestFetchRequest};

const fn default_true() -> bool {
    true
}

/// Serialized representation of a `list_sources` row.
#[derive(Clone, Debug, Serialize)]
pub struct SourceResponse {
    /// Source UUID.
    pub id: Uuid,
    /// Owning `list_groups.id`.
    pub group_id: Uuid,
    /// Source name.
    pub name: String,
    /// `"REMOTE_URL"` or `"MANUAL"`.
    pub source_kind: String,
    /// Availability of write-only upstream settings.
    #[serde(flatten)]
    pub credentials: SourceCredentialStatus,
    /// Inline manual content, if `"MANUAL"`.
    pub manual_content: Option<String>,
    /// Configured parser mode.
    pub parser_mode: String,
    /// Optional JSON parser configuration.
    pub parser_config_json: Option<String>,
    /// Active flag.
    pub is_active: bool,
    /// Cached upstream `ETag`.
    pub etag: Option<String>,
    /// Cached upstream `Last-Modified`.
    pub last_modified: Option<String>,
    /// Latest sync status.
    pub last_status: Option<String>,
    /// Latest sync error message, if any.
    pub last_error: Option<String>,
    /// Latest detected format.
    pub last_detected_format: Option<String>,
    /// Exact domains in active snapshot.
    pub last_exact_count: i64,
    /// Wildcard domains in active snapshot.
    pub last_wildcard_count: i64,
    /// Total domains in active snapshot (`exact + wildcard`).
    pub last_total_count: i64,
    /// Skipped lines in latest parse.
    pub last_skipped_count: i64,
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

/// Presence flags for write-only settings on a list source.
#[derive(Clone, Debug, Serialize)]
pub struct SourceCredentialStatus {
    /// Whether a write-only remote feed URL is set.
    pub has_source_url: bool,
    /// Whether write-only outbound header settings are set.
    pub has_outbound_headers: bool,
    /// Whether a write-only custom `User-Agent` is set.
    pub has_user_agent: bool,
}

impl From<list_source::Model> for SourceResponse {
    fn from(m: list_source::Model) -> Self {
        let last_total_count = m.last_exact_count.saturating_add(m.last_wildcard_count);
        Self {
            id: m.id,
            group_id: m.group_id,
            name: m.name,
            source_kind: m.source_kind,
            credentials: SourceCredentialStatus {
                has_source_url: m.source_url.is_some(),
                has_outbound_headers: m.outbound_headers_sealed.is_some(),
                has_user_agent: m.user_agent.is_some(),
            },
            manual_content: m.manual_content,
            parser_mode: m.parser_mode,
            parser_config_json: m.parser_config_json,

            is_active: m.is_active,
            etag: m.etag,
            last_modified: m.last_modified,
            last_status: m.last_status,
            last_error: m.last_error,
            last_detected_format: m.last_detected_format,
            last_exact_count: m.last_exact_count,
            last_wildcard_count: m.last_wildcard_count,
            last_total_count,
            last_skipped_count: m.last_skipped_count,
            last_synced_at: m.last_synced_at,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

/// Payload for `POST /api/groups/{id}/sources`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSourcePayload {
    /// Source name (unique within group).
    pub name: String,
    /// `"REMOTE_URL"` or `"MANUAL"` (inferred from `source_url` / `manual_content` if omitted).
    #[serde(default)]
    pub source_kind: Option<String>,
    /// Remote HTTP/HTTPS URL when `"REMOTE_URL"`.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Inline content when `"MANUAL"`.
    #[serde(default)]
    pub manual_content: Option<String>,
    /// Parser mode (`"AUTO"` by default).
    #[serde(default)]
    pub parser_mode: Option<String>,
    /// Optional JSON configuration object.
    #[serde(default)]
    pub parser_config_json: Option<String>,
    /// Write-only HTTP header map.
    #[serde(default)]
    pub outbound_headers: Option<Box<serde_json::value::RawValue>>,
    /// Optional custom `User-Agent`.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Active flag (`true` by default).
    #[serde(default = "default_true")]
    pub is_active: bool,
}

/// Payload for `PUT /api/sources/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSourcePayload {
    /// Updated name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated `source_kind`.
    #[serde(default)]
    pub source_kind: Option<String>,
    /// Updated `source_url`.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Updated `manual_content`.
    #[serde(default)]
    pub manual_content: Option<String>,
    /// Updated `parser_mode`.
    #[serde(default)]
    pub parser_mode: Option<String>,
    /// Updated `parser_config_json` (`""` clears).
    #[serde(default)]
    pub parser_config_json: Option<String>,
    /// Replaces the write-only HTTP header map (`{}` clears).
    #[serde(default)]
    pub outbound_headers: Option<Box<serde_json::value::RawValue>>,
    /// Updated `user_agent` (`""` clears).
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Updated active status.
    #[serde(default)]
    pub is_active: Option<bool>,
}

/// `POST /api/sources/test-fetch` — dry-run fetch + parse returning sample domains and counts.
///
/// # Errors
/// Returns [`AppError`] if caller lacks source-management privileges or input fails validation.
pub async fn test_fetch_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictJson(payload): StrictJson<TestFetchRequest>,
) -> Result<impl IntoResponse, AppError> {
    if !caller.is_master {
        let has_any_manage = ApiKeyPermission::find()
            .filter(api_key_permission::Column::ApiKeyId.eq(caller.id))
            .filter(api_key_permission::Column::CanManageSources.eq(true))
            .one(&state.db)
            .await?
            .is_some();
        if !has_any_manage {
            return Err(AppError::Forbidden(
                "Requires Master key or can_manage_sources permission".to_owned(),
            ));
        }
    }

    let result = sync::test_fetch_dry_run(&state, payload).await?;
    Ok(Json(result))
}

/// `GET /api/groups/{id}/sources` — lists sources in group `id`.
///
/// # Errors
/// Returns [`AppError::NotFound`] if caller cannot view `id` or group does not exist.
pub async fn list_group_sources(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(group_id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let _ = require_group_visible(&state.db, &caller, group_id).await?;
    let rows = ListSource::find()
        .filter(list_source::Column::GroupId.eq(group_id))
        .order_by_asc(list_source::Column::Name)
        .all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(SourceResponse::from)
            .collect::<Vec<_>>(),
    ))
}

/// `POST /api/groups/{id}/sources` — creates a `"REMOTE_URL"` or `"MANUAL"` source in `group_id`.
///
/// Inline `"MANUAL"` sources are parsed and hydrated into `source_snapshots` + `DnsCache` immediately.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, SSRF/parser validation error, or duplicate source name.
pub async fn create_group_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(group_id): StrictPath,
    StrictJson(payload): StrictJson<CreateSourcePayload>,
) -> Result<impl IntoResponse, AppError> {
    let _ = require_group_manage_sources(&state.db, &caller, group_id).await?;

    let name = normalize_safe_name(&payload.name)?;

    if ListSource::find()
        .filter(list_source::Column::GroupId.eq(group_id))
        .filter(list_source::Column::Name.eq(&name))
        .one(&state.db)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "source '{name}' already exists in this group"
        )));
    }

    let candidate = prepare_new_source(&state, group_id, name, payload).await?;
    let source_id = *candidate.id.as_ref();
    let _refresh = state.source_refreshes.claim(source_id)?;
    let txn = state.db.begin().await?;
    let created = candidate.insert(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "SOURCE_CREATE",
        describe_resource("list_source", created.id, &created.name),
        Some(format!(
            "kind={} mode={}",
            created.source_kind, created.parser_mode
        )),
    )
    .await?;

    txn.commit().await?;

    let final_model = if created.source_kind == "MANUAL" {
        let _ = sync::sync_claimed_source(&state, created.id, "MANUAL").await?;
        ListSource::find_by_id(created.id)
            .one(&state.db)
            .await?
            .unwrap_or(created)
    } else {
        created
    };

    Ok((StatusCode::CREATED, Json(SourceResponse::from(final_model))))
}

async fn prepare_new_source(
    state: &AppState,
    group_id: Uuid,
    name: String,
    payload: CreateSourcePayload,
) -> Result<list_source::ActiveModel, AppError> {
    let mode = match payload
        .parser_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            ParserMode::from_str(raw).map_err(|e| AppError::InvalidInput(e.to_string()))?
        }
        None => ParserMode::Auto,
    };

    let settings = parse_source_settings(
        payload.user_agent.as_deref(),
        payload.parser_config_json.as_deref(),
    )?;
    let headers = if settings.headers.is_some() || payload.outbound_headers.is_some() {
        credentials::write_headers(
            &state.cipher,
            settings.headers,
            payload.outbound_headers.as_deref(),
        )?
    } else {
        None
    };
    let user_agent = seal_user_agent(state, payload.user_agent.as_deref())?;
    let kind = resolve_source_kind(
        payload.source_kind.as_deref(),
        payload.source_url.as_deref(),
        payload.manual_content.as_deref(),
    )?;

    let (source_url, origin) = if kind == "REMOTE_URL" {
        let (url, origin) = credentials::validate_and_seal_url(
            state,
            payload.source_url.as_deref().unwrap_or_default(),
        )
        .await?;
        (Some(url), Some(origin))
    } else {
        (None, None)
    };
    let manual_content = validate_inline_content(
        &kind,
        payload.manual_content,
        mode,
        settings.parser.as_deref(),
    )?;

    let now = crate::timestamps::now_utc();
    let source_id = Uuid::new_v4();
    Ok(list_source::ActiveModel {
        id: Set(source_id),
        group_id: Set(group_id),
        name: Set(name),
        source_kind: Set(kind),
        source_url: Set(source_url),
        manual_content: Set(manual_content),
        parser_mode: Set(mode.as_str().to_owned()),
        parser_config_json: Set(settings.parser),
        outbound_headers_sealed: Set(headers),
        outbound_origin_digest: Set(origin),
        user_agent: Set(user_agent),
        is_active: Set(payload.is_active),
        etag: Set(None),
        last_modified: Set(None),
        last_status: Set(None),
        last_error: Set(None),
        last_detected_format: Set(None),
        last_exact_count: Set(0),
        last_wildcard_count: Set(0),
        last_skipped_count: Set(0),
        last_synced_at: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    })
}

async fn require_source(
    db: &sea_orm::DatabaseConnection,
    caller: &api_key::Model,
    id: Uuid,
    manage: bool,
) -> Result<list_source::Model, AppError> {
    let mut query = ListSource::find_by_id(id);
    if !caller.is_master {
        let mut rights =
            Condition::any().add(api_key_permission::Column::CanManageSources.eq(true));
        if !manage {
            rights = rights.add(api_key_permission::Column::CanExport.eq(true));
        }
        let groups = ApiKeyPermission::find()
            .select_only()
            .column(api_key_permission::Column::ListGroupId)
            .filter(api_key_permission::Column::ApiKeyId.eq(caller.id))
            .filter(rights);
        query = query.filter(list_source::Column::GroupId.in_subquery(groups.into_query()));
    }
    query.one(db).await?.ok_or_else(|| {
        if caller.is_master {
            AppError::NotFound
        } else {
            AppError::Forbidden("You do not have permission to access this source".to_owned())
        }
    })
}

/// `GET /api/sources/{id}` — retrieves a single source.
///
/// # Errors
/// Returns [`AppError::Forbidden`] if unauthorized or [`AppError::NotFound`] if missing for Master.
pub async fn get_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let src = require_source(&state.db, &caller, id, false).await?;
    Ok(Json(SourceResponse::from(src)))
}

/// `PUT /api/sources/{id}` — updates a source's configuration or inline content.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, validation failure, or duplicate name.
pub async fn update_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<UpdateSourcePayload>,
) -> Result<impl IntoResponse, AppError> {
    let existing = require_source(&state.db, &caller, id, true).await?;
    let _refresh = state.source_refreshes.claim(id)?;

    let group_id = existing.group_id;

    let next_kind = match payload.source_kind.as_deref() {
        Some(raw) => parse_explicit_kind(raw)?,
        None => existing.source_kind.clone(),
    };

    let next_mode = match payload.parser_mode.as_deref() {
        Some(raw) => {
            ParserMode::from_str(raw).map_err(|e| AppError::InvalidInput(e.to_string()))?
        }
        None => ParserMode::from_str(&existing.parser_mode).unwrap_or(ParserMode::Auto),
    };

    let is_manual = next_kind == "MANUAL";
    let edits = SourceEdits::validate(&state, &existing, &payload, is_manual).await?;
    let next_name = resolve_updated_source_name(&state.db, &existing, payload.name).await?;
    let validated_manual = validate_inline_content(
        &next_kind,
        payload.manual_content.or(existing.manual_content.clone()),
        next_mode,
        edits.parser.as_deref(),
    )?;
    let invalidate_validators = edits.changed(&existing)
        || next_kind != existing.source_kind
        || next_mode.as_str() != existing.parser_mode;
    let mut active: list_source::ActiveModel = existing.into();
    active.name = Set(next_name);
    active.source_kind = Set(next_kind.clone());
    active.source_url = Set(edits.url);
    active.outbound_origin_digest = Set(edits.origin);
    active.outbound_headers_sealed = Set(edits.headers);
    active.manual_content = Set(validated_manual);
    active.parser_mode = Set(next_mode.as_str().to_owned());
    active.parser_config_json = Set(edits.parser);
    active.user_agent = Set(edits.user_agent);
    if let Some(is_active) = payload.is_active {
        active.is_active = Set(is_active);
    }
    if invalidate_validators {
        active.etag = Set(None);
        active.last_modified = Set(None);
    }
    active.updated_at = Set(crate::timestamps::now_utc());

    let txn = state.db.begin().await?;
    let updated = active.update(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "SOURCE_UPDATE",
        describe_resource("list_source", updated.id, &updated.name),
        None,
    )
    .await?;

    txn.commit().await?;

    let final_model = if next_kind == "MANUAL" {
        let _ = sync::sync_claimed_source(&state, updated.id, "MANUAL").await?;
        ListSource::find_by_id(updated.id)
            .one(&state.db)
            .await?
            .unwrap_or(updated)
    } else {
        sync::refresh_group_cached_counts(&state, group_id).await?;
        updated
    };
    state.dns_cache.recompile_all_from_db(&state.db).await?;

    Ok(Json(SourceResponse::from(final_model)))
}

/// `DELETE /api/sources/{id}` — deletes a source and evicts its snapshot from `DnsCache`.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing source.
pub async fn delete_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let existing = require_source(&state.db, &caller, id, true).await?;
    let _refresh = state.source_refreshes.claim(id)?;

    let group_id = existing.group_id;
    let desc = describe_resource("list_source", existing.id, &existing.name);
    let txn = state.db.begin().await?;
    let del = ListSource::delete_by_id(id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    create_audit_log(&txn, &caller, client_ip.0, "SOURCE_DELETE", desc, None).await?;
    txn.commit().await?;

    state
        .dns_cache
        .remove_source_snapshot(&state.db, id)
        .await?;
    sync::refresh_group_cached_counts(&state, group_id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/sources/{id}/refresh` — triggers an immediate synchronous refresh of `id`.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing source.
pub async fn refresh_source(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let existing = require_source(&state.db, &caller, id, true).await?;

    let summary = sync::sync_single_source(&state, id, "MANUAL").await?;
    create_audit_log(
        &state.db,
        &caller,
        client_ip.0,
        "SOURCE_REFRESH",
        describe_resource("list_source", existing.id, &existing.name),
        Some(format!(
            "status={} total={}",
            summary.status, summary.total_domains_count
        )),
    )
    .await?;

    Ok(Json(summary))
}

async fn resolve_updated_source_name(
    db: &sea_orm::DatabaseConnection,
    existing: &list_source::Model,
    candidate: Option<String>,
) -> Result<String, AppError> {
    let Some(raw) = candidate else {
        return Ok(existing.name.clone());
    };
    let trimmed = normalize_safe_name(&raw)?;
    if trimmed != existing.name
        && ListSource::find()
            .filter(list_source::Column::GroupId.eq(existing.group_id))
            .filter(list_source::Column::Name.eq(&trimmed))
            .one(db)
            .await?
            .is_some()
    {
        return Err(AppError::Conflict(format!(
            "source '{trimmed}' already exists in this group"
        )));
    }
    Ok(trimmed)
}

fn parse_explicit_kind(raw: &str) -> Result<String, AppError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "REMOTE_URL" | "REMOTE" | "URL" => Ok("REMOTE_URL".to_owned()),
        "MANUAL" | "INLINE" => Ok("MANUAL".to_owned()),
        other => Err(AppError::InvalidInput(format!(
            "invalid source_kind '{other}'; expected REMOTE_URL or MANUAL"
        ))),
    }
}

fn resolve_source_kind(
    explicit: Option<&str>,
    source_url: Option<&str>,
    manual_content: Option<&str>,
) -> Result<String, AppError> {
    if let Some(raw) = explicit.filter(|s| !s.trim().is_empty()) {
        return parse_explicit_kind(raw);
    }
    if source_url.is_some_and(|s| !s.trim().is_empty()) {
        Ok("REMOTE_URL".to_owned())
    } else if manual_content.is_some() {
        Ok("MANUAL".to_owned())
    } else {
        Err(AppError::InvalidInput(
            "specify source_kind (REMOTE_URL or MANUAL) along with source_url or manual_content"
                .to_owned(),
        ))
    }
}

fn parse_source_settings(
    user_agent: Option<&str>,
    raw: Option<&str>,
) -> Result<credentials::ParserSettings, AppError> {
    let settings = credentials::split_parser_settings(raw)?;
    sync::validate_fetch_headers_config(user_agent, raw).map_err(AppError::InvalidInput)?;
    sync::validate_source_parser_settings(raw).map_err(AppError::InvalidInput)?;
    Ok(settings)
}

fn seal_user_agent(state: &AppState, user_agent: Option<&str>) -> Result<Option<String>, AppError> {
    credentials::seal(
        &state.cipher,
        user_agent.map(str::trim).filter(|ua| !ua.is_empty()),
    )
}

struct SourceEdits {
    url: Option<String>,
    origin: Option<String>,
    parser: Option<String>,
    headers: Option<String>,
    user_agent: Option<String>,
}

impl SourceEdits {
    async fn validate(
        state: &AppState,
        existing: &list_source::Model,
        payload: &UpdateSourcePayload,
        is_manual: bool,
    ) -> Result<Self, AppError> {
        let settings = parse_source_settings(
            payload.user_agent.as_deref(),
            payload.parser_config_json.as_deref(),
        )?;
        let replaces_headers = settings.headers.is_some() || payload.outbound_headers.is_some();
        let (url, origin) = if is_manual {
            (None, None)
        } else if let Some(raw) = &payload.source_url {
            let (url, origin) = credentials::validate_and_seal_url(state, raw).await?;
            (Some(url), Some(origin))
        } else if existing.source_url.is_some() {
            (
                existing.source_url.clone(),
                existing.outbound_origin_digest.clone(),
            )
        } else {
            return Err(AppError::InvalidInput(
                "source_url is required for REMOTE_URL sources".to_owned(),
            ));
        };

        if !is_manual
            && origin != existing.outbound_origin_digest
            && ((!replaces_headers && existing.outbound_headers_sealed.is_some())
                || (payload.user_agent.is_none() && existing.user_agent.is_some()))
        {
            return Err(AppError::InvalidInput(
                "Replace or clear saved outbound headers and User-Agent when changing the source origin".to_owned(),
            ));
        }
        Ok(Self {
            url,
            origin,
            parser: if payload.parser_config_json.is_some() {
                settings.parser
            } else {
                existing.parser_config_json.clone()
            },
            headers: if is_manual {
                None
            } else if replaces_headers {
                credentials::write_headers(
                    &state.cipher,
                    settings.headers,
                    payload.outbound_headers.as_deref(),
                )?
            } else {
                existing.outbound_headers_sealed.clone()
            },
            user_agent: if is_manual {
                None
            } else if payload.user_agent.is_some() {
                seal_user_agent(state, payload.user_agent.as_deref())?
            } else {
                existing.user_agent.clone()
            },
        })
    }

    fn changed(&self, existing: &list_source::Model) -> bool {
        self.url != existing.source_url
            || self.parser != existing.parser_config_json
            || self.headers != existing.outbound_headers_sealed
            || self.user_agent != existing.user_agent
    }
}

fn validate_inline_content(
    kind: &str,
    manual_content: Option<String>,
    mode: ParserMode,
    config_json: Option<&str>,
) -> Result<Option<String>, AppError> {
    if kind == "REMOTE_URL" {
        return Ok(None);
    }
    let content = manual_content.unwrap_or_default();
    parse_feed(&content, mode, config_json).map_err(|e| AppError::InvalidInput(e.to_string()))?;
    Ok(Some(content))
}
