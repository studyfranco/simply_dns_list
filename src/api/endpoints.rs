//! Export endpoint CRUD, token rotation, ownership reassignment, and rendered preview (`/api/endpoints*`).

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use axum::{Extension, Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, ExprTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::exclusions::{can_read_exclusions, require_exclusion_read_access};
use crate::api::support::{
    create_audit_log, describe_resource, generate_random_key, normalize_safe_name, require_master,
    validate_export_group_ids, verify_endpoint_owner_permissions,
};
use crate::bound_ips::validate_bound_ips;
use crate::crypto::sha256_hex;
use crate::entities::{
    api_key, api_key_permission, exclusion_group, export_endpoint, export_endpoint_exclusion,
    export_endpoint_group,
    prelude::{
        ApiKey, ApiKeyPermission, ExclusionGroup, ExportEndpoint, ExportEndpointExclusion,
        ExportEndpointGroup,
    },
};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath, StrictQuery};
use crate::formats::{OutputFormat, RenderedFeed};
use crate::middleware::ClientIp;
use crate::state::AppState;

const fn default_true() -> bool {
    true
}

fn default_format_str() -> String {
    "onlydomains".to_owned()
}

/// Endpoint metadata with linked source groups and exclusions.
#[derive(Clone, Debug, Serialize)]
pub struct EndpointResponse {
    /// Endpoint UUID.
    pub id: Uuid,
    /// Owning API key UUID.
    pub owner_key_id: Uuid,
    /// Owning API key display name, if loaded.
    pub owner_key_name: Option<String>,
    /// Unique endpoint name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Default format tag.
    pub default_format: String,
    /// Plain-format subdomain deduplication toggle.
    pub dedupe_subdomains_on_plain: bool,
    /// Comment header toggle.
    pub include_header_comments: bool,
    /// Optional IP/CIDR/hostname ACL.
    pub bound_ips: Option<String>,
    /// Active flag.
    pub is_active: bool,
    /// Linked `list_groups` UUIDs.
    pub group_ids: Vec<Uuid>,
    /// Linked `exclusion_groups` UUIDs.
    pub exclusion_group_ids: Vec<Uuid>,
    /// Compiled domain count in `default_format`.
    pub compiled_domains_count: usize,
    /// Candidate domains removed by exclusions.
    pub excluded_domains_count: usize,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-updated timestamp (RFC 3339 UTC).
    #[serde(with = "crate::timestamps")]
    pub updated_at: time::PrimitiveDateTime,
}

/// An endpoint and its new feed credential, returned only on creation and rotation.
#[derive(Serialize)]
struct IssuedEndpoint {
    #[serde(flatten)]
    endpoint: EndpointResponse,
    token_secret: String,
    feed_path: String,
    format_paths: HashMap<String, String>,
}

impl IssuedEndpoint {
    fn new(endpoint: EndpointResponse, token_secret: String) -> Self {
        let default_fmt = OutputFormat::from_str(&endpoint.default_format).unwrap_or_default();
        let feed_path = format!(
            "/feed/v1/{token_secret}/list.{}",
            default_fmt.file_extension()
        );
        let format_paths = OutputFormat::ALL
            .into_iter()
            .map(|fmt| {
                let tag = fmt.as_str();
                let path = format!("/feed/v1/{token_secret}/{tag}.{}", fmt.file_extension());
                (tag.to_owned(), path)
            })
            .collect();
        Self {
            endpoint,
            token_secret,
            feed_path,
            format_paths,
        }
    }
}

/// Payload for `POST /api/endpoints`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEndpointPayload {
    /// Unique endpoint name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Default output format (`"onlydomains"` by default).
    #[serde(default = "default_format_str")]
    pub default_format: String,
    /// Plain-format subdomain deduplication (`false` by default).
    #[serde(default)]
    pub dedupe_subdomains_on_plain: bool,
    /// Prepend native-syntax comment headers (`true` by default).
    #[serde(default = "default_true")]
    pub include_header_comments: bool,
    /// Optional IP/CIDR/hostname ACL.
    #[serde(default)]
    pub bound_ips: Option<String>,
    /// Active flag (`true` by default).
    #[serde(default = "default_true")]
    pub is_active: bool,
    /// Linked `list_groups` UUIDs.
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
    /// Linked `exclusion_groups` UUIDs.
    #[serde(default)]
    pub exclusion_group_ids: Vec<Uuid>,
}

/// Payload for `PUT /api/endpoints/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateEndpointPayload {
    /// Updated name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated description (`""` clears).
    #[serde(default)]
    pub description: Option<String>,
    /// Updated default format.
    #[serde(default)]
    pub default_format: Option<String>,
    /// Updated plain-format subdomain deduplication toggle.
    #[serde(default)]
    pub dedupe_subdomains_on_plain: Option<bool>,
    /// Updated comment header toggle.
    #[serde(default)]
    pub include_header_comments: Option<bool>,
    /// Updated `bound_ips` (`""` clears).
    #[serde(default)]
    pub bound_ips: Option<String>,
    /// Updated active status.
    #[serde(default)]
    pub is_active: Option<bool>,
    /// Replacement `list_groups` UUIDs when present.
    #[serde(default)]
    pub group_ids: Option<Vec<Uuid>>,
    /// Replacement `exclusion_groups` UUIDs when present.
    #[serde(default)]
    pub exclusion_group_ids: Option<Vec<Uuid>>,
}

/// Payload for `PUT /api/endpoints/{id}/owner`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReassignOwnerPayload {
    /// Target `api_keys.id`.
    pub owner_key_id: Uuid,
}

/// Query parameters for `GET /api/endpoints/{id}/preview`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewQuery {
    /// Optional format tag override.
    #[serde(default)]
    pub format: Option<String>,
    /// Maximum lines returned (`1..=1000`, default `100`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Preview response returned by `GET /api/endpoints/{id}/preview`.
#[derive(Debug, Serialize)]
pub struct EndpointPreviewResponse {
    /// Endpoint UUID.
    pub endpoint_id: Uuid,
    /// Canonical format tag rendered.
    pub format: String,
    /// Total compiled domains in this format.
    pub total_domains_count: usize,
    /// Unique domains omitted or bypassed in this format by global and attached allowlists.
    pub excluded_count: usize,
    /// Quoted SHA-256 `ETag`.
    pub etag: String,
    /// Preview lines (capped at `limit`).
    pub lines: Vec<String>,
    /// Newline-joined preview text.
    pub preview_text: String,
}

async fn require_manageable_endpoint(
    db: &impl sea_orm::ConnectionTrait,
    caller: &api_key::Model,
    id: Uuid,
) -> Result<(export_endpoint::Model, EndpointLinks), AppError> {
    let mut query = ExportEndpoint::find_by_id(id);
    if !caller.is_master {
        query = query.filter(export_endpoint::Column::OwnerKeyId.eq(caller.id));
    }
    let endpoint = query
        .one(db)
        .await?
        .ok_or_else(|| endpoint_not_found(caller))?;
    let links = EndpointLinks::load(db, caller, id).await?;
    if !links.fully_visible {
        return Err(endpoint_access_denied());
    }
    Ok((endpoint, links))
}

fn endpoint_not_found(caller: &api_key::Model) -> AppError {
    if caller.is_master {
        AppError::NotFound
    } else {
        endpoint_access_denied()
    }
}

fn endpoint_access_denied() -> AppError {
    AppError::Forbidden("You do not have management rights over this endpoint".to_owned())
}

/// `GET /api/endpoints` — Master sees all endpoints. Daughters see owned endpoints with readable links.
///
/// # Errors
/// Returns [`AppError`] on database failure.
pub async fn list_endpoints(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    let rows = if caller.is_master {
        ExportEndpoint::find()
            .order_by_desc(export_endpoint::Column::CreatedAt)
            .all(&state.db)
            .await?
    } else {
        ExportEndpoint::find()
            .filter(export_endpoint::Column::OwnerKeyId.eq(caller.id))
            .order_by_desc(export_endpoint::Column::CreatedAt)
            .all(&state.db)
            .await?
    };

    if rows.is_empty() {
        return Ok(Json(Vec::<EndpointResponse>::new()));
    }

    let endpoint_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let owner_ids: HashSet<Uuid> = rows.iter().map(|r| r.owner_key_id).collect();
    let mut links_by_ep = EndpointLinks::load_batch(&state.db, &caller, &endpoint_ids).await?;
    let owner_names: HashMap<Uuid, String> = ApiKey::find()
        .select_only()
        .column(api_key::Column::Id)
        .column(api_key::Column::Name)
        .filter(api_key::Column::Id.is_in(owner_ids))
        .into_tuple::<(Uuid, String)>()
        .all(&state.db)
        .await?
        .into_iter()
        .collect();

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let links = links_by_ep.remove(&row.id).unwrap_or_default();
        if links.fully_visible {
            let owner_name = owner_names.get(&row.owner_key_id).cloned();
            out.push(build_endpoint_response_with_owner(&state, row, links, owner_name).await?);
        }
    }
    Ok(Json(out))
}

/// `POST /api/endpoints` — creates an export endpoint owned by `caller`.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial for `group_ids`, invalid format/`bound_ips`, or duplicate name.
pub async fn create_endpoint(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateEndpointPayload>,
) -> Result<impl IntoResponse, AppError> {
    let name = normalize_safe_name(&payload.name)?;
    let fmt = OutputFormat::from_str(&payload.default_format).map_err(AppError::InvalidInput)?;
    let bound_ips = normalize_bound_ips(payload.bound_ips)?;

    let txn = state.db.begin().await?;
    validate_export_group_ids(&txn, &caller, &payload.group_ids).await?;
    validate_exclusion_group_ids(&txn, &caller, &payload.exclusion_group_ids).await?;

    if ExportEndpoint::find()
        .filter(export_endpoint::Column::Name.eq(&name))
        .one(&txn)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "export endpoint '{name}' already exists"
        )));
    }

    let now = crate::timestamps::now_utc();
    let ep_id = Uuid::new_v4();

    let token = generate_random_key();
    let created = export_endpoint::ActiveModel {
        id: Set(ep_id),
        owner_key_id: Set(caller.id),
        name: Set(name),
        description: Set(payload
            .description
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())),
        token_digest: Set(sha256_hex(token.as_bytes())),
        token_sealed: Set(crate::credentials::seal(&state.cipher, Some(&token))?),
        default_format: Set(fmt.as_str().to_owned()),
        dedupe_subdomains_on_plain: Set(payload.dedupe_subdomains_on_plain),
        include_header_comments: Set(payload.include_header_comments),
        bound_ips: Set(bound_ips),
        is_active: Set(payload.is_active),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    replace_endpoint_links(
        &txn,
        ep_id,
        &payload.group_ids,
        &payload.exclusion_group_ids,
    )
    .await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "ENDPOINT_CREATE",
        describe_resource("export_endpoint", created.id, &created.name),
        Some(format!("default_format={}", created.default_format)),
    )
    .await?;
    txn.commit().await?;

    state.dns_cache.reconcile_after_commit(&state.db).await;
    let links = EndpointLinks::load(&state.db, &caller, ep_id).await?;
    let endpoint = build_endpoint_response(&state, created, links).await?;
    Ok((
        StatusCode::CREATED,
        Json(IssuedEndpoint::new(endpoint, token)),
    ))
}

/// `GET /api/endpoints/{id}` — retrieves an endpoint.
///
/// # Errors
/// Returns [`AppError`] if missing or caller does not own `id`.
pub async fn get_endpoint(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let (ep, links) = require_manageable_endpoint(&state.db, &caller, id).await?;
    Ok(Json(build_endpoint_response(&state, ep, links).await?))
}

/// `PUT/PATCH /api/endpoints/{id}` — updates endpoint settings, groups, or exclusions and recompiles `DnsCache`.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, validation failure, or duplicate name.
pub async fn update_endpoint(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<UpdateEndpointPayload>,
) -> Result<impl IntoResponse, AppError> {
    let txn = state.db.begin().await?;
    let (existing, _) = require_manageable_endpoint(&txn, &caller, id).await?;

    if let Some(ref gids) = payload.group_ids {
        validate_export_group_ids(&txn, &caller, gids).await?;
    }
    if let Some(ref eids) = payload.exclusion_group_ids {
        validate_exclusion_group_ids(&txn, &caller, eids).await?;
    }

    let mut active: export_endpoint::ActiveModel = existing.clone().into();
    apply_endpoint_scalar_updates(&txn, &existing, &mut active, &payload).await?;
    let updated = active.update(&txn).await?;
    sync_endpoint_relations(
        &txn,
        id,
        payload.group_ids.as_deref(),
        payload.exclusion_group_ids.as_deref(),
    )
    .await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "ENDPOINT_UPDATE",
        describe_resource("export_endpoint", updated.id, &updated.name),
        None,
    )
    .await?;
    txn.commit().await?;

    state.dns_cache.reconcile_after_commit(&state.db).await;
    Ok(Json(
        build_endpoint_mutation_response(&state, &caller, updated).await?,
    ))
}

async fn apply_endpoint_scalar_updates(
    db: &impl sea_orm::ConnectionTrait,
    existing: &export_endpoint::Model,
    active: &mut export_endpoint::ActiveModel,
    payload: &UpdateEndpointPayload,
) -> Result<(), AppError> {
    if let Some(ref raw_name) = payload.name {
        let trimmed = normalize_safe_name(raw_name)?;
        if trimmed != existing.name
            && ExportEndpoint::find()
                .filter(export_endpoint::Column::Name.eq(&trimmed))
                .one(db)
                .await?
                .is_some()
        {
            return Err(AppError::Conflict(format!(
                "export endpoint '{trimmed}' already exists"
            )));
        }
        active.name = Set(trimmed);
    }
    if let Some(ref desc) = payload.description {
        let trimmed = desc.trim().to_owned();
        active.description = Set(if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        });
    }
    if let Some(ref raw_fmt) = payload.default_format {
        let fmt = OutputFormat::from_str(raw_fmt).map_err(AppError::InvalidInput)?;
        active.default_format = Set(fmt.as_str().to_owned());
    }
    if let Some(dedupe) = payload.dedupe_subdomains_on_plain {
        active.dedupe_subdomains_on_plain = Set(dedupe);
    }
    if let Some(comments) = payload.include_header_comments {
        active.include_header_comments = Set(comments);
    }
    if let Some(ref raw_bound) = payload.bound_ips {
        active.bound_ips = Set(normalize_bound_ips(Some(raw_bound.clone()))?);
    }
    if let Some(is_active) = payload.is_active {
        active.is_active = Set(is_active);
    }
    active.updated_at = Set(crate::timestamps::now_utc());
    Ok(())
}

async fn sync_endpoint_relations<C: sea_orm::ConnectionTrait>(
    txn: &C,
    id: Uuid,
    group_ids: Option<&[Uuid]>,
    exclusion_group_ids: Option<&[Uuid]>,
) -> Result<(), AppError> {
    if let Some(gids) = group_ids {
        ExportEndpointGroup::delete_many()
            .filter(export_endpoint_group::Column::EndpointId.eq(id))
            .exec(txn)
            .await?;
        let mut seen = HashSet::new();
        for &gid in gids {
            if seen.insert(gid) {
                export_endpoint_group::ActiveModel {
                    endpoint_id: Set(id),
                    list_group_id: Set(gid),
                }
                .insert(txn)
                .await?;
            }
        }
    }
    if let Some(eids) = exclusion_group_ids {
        ExportEndpointExclusion::delete_many()
            .filter(export_endpoint_exclusion::Column::EndpointId.eq(id))
            .exec(txn)
            .await?;
        let mut seen = HashSet::new();
        for &eid in eids {
            if seen.insert(eid) {
                export_endpoint_exclusion::ActiveModel {
                    endpoint_id: Set(id),
                    exclusion_group_id: Set(eid),
                }
                .insert(txn)
                .await?;
            }
        }
    }
    Ok(())
}

/// `DELETE /api/endpoints/{id}` — deletes an endpoint and evicts it from `DnsCache`.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing endpoint.
pub async fn delete_endpoint(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let txn = state.db.begin().await?;
    let (existing, _) = require_manageable_endpoint(&txn, &caller, id).await?;

    let desc = describe_resource("export_endpoint", existing.id, &existing.name);
    let del = ExportEndpoint::delete_by_id(id).exec(&txn).await?;
    if del.rows_affected == 0 {
        return Err(endpoint_not_found(&caller));
    }

    create_audit_log(&txn, &caller, client_ip.0, "ENDPOINT_DELETE", desc, None).await?;
    txn.commit().await?;
    state.dns_cache.reconcile_after_commit(&state.db).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/endpoints/{id}/rotate` — rotates `token_secret` on `id`, invalidating the old feed URL immediately.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial or missing endpoint.
pub async fn rotate_endpoint_token(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
) -> Result<impl IntoResponse, AppError> {
    let txn = state.db.begin().await?;
    let (existing, links) = require_manageable_endpoint(&txn, &caller, id).await?;

    let mut active: export_endpoint::ActiveModel = existing.into();
    let token = generate_random_key();
    active.token_digest = Set(sha256_hex(token.as_bytes()));
    active.token_sealed = Set(crate::credentials::seal(&state.cipher, Some(&token))?);
    active.updated_at = Set(crate::timestamps::now_utc());
    let updated = active.update(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "ENDPOINT_ROTATE",
        describe_resource("export_endpoint", updated.id, &updated.name),
        Some("token_secret rotated".to_owned()),
    )
    .await?;

    txn.commit().await?;
    let endpoint = build_endpoint_response(&state, updated, links).await?;
    Ok(Json(IssuedEndpoint::new(endpoint, token)))
}

/// `PUT /api/endpoints/{id}/owner` — reassigns endpoint ownership to another API key (Master-only).
///
/// # Errors
/// Returns [`AppError`] if caller is not Master or target key/endpoint is missing.
pub async fn reassign_endpoint_owner(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath,
    StrictJson(payload): StrictJson<ReassignOwnerPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let existing = ExportEndpoint::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let new_owner = ApiKey::find_by_id(payload.owner_key_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| {
            AppError::InvalidInput("owner_key_id does not name an existing key".to_owned())
        })?;

    let mut active: export_endpoint::ActiveModel = existing.into();
    active.owner_key_id = Set(new_owner.id);
    active.updated_at = Set(crate::timestamps::now_utc());
    let txn = state.db.begin().await?;
    let updated = active.update(&txn).await?;

    create_audit_log(
        &txn,
        &caller,
        client_ip.0,
        "ENDPOINT_OWNER_REASSIGN",
        describe_resource("export_endpoint", updated.id, &updated.name),
        Some(format!(
            "owner_key_id -> {} ({})",
            new_owner.id, new_owner.name
        )),
    )
    .await?;

    txn.commit().await?;
    Ok(Json(
        build_endpoint_mutation_response(&state, &caller, updated).await?,
    ))
}

/// `GET /api/endpoints/{id}/preview` — renders a bounded preview of `id` in any of the 11 output formats.
///
/// # Errors
/// Returns [`AppError`] on RBAC denial, unknown format, or missing endpoint.
pub async fn preview_endpoint(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    StrictPath(id): StrictPath,
    StrictQuery(query): StrictQuery<PreviewQuery>,
) -> Result<impl IntoResponse, AppError> {
    let (ep, endpoint_links) = require_manageable_endpoint(&state.db, &caller, id).await?;
    verify_endpoint_owner_permissions(&state, &ep).await?;

    let fmt_str = query
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&ep.default_format);
    let fmt = OutputFormat::from_str(fmt_str).map_err(AppError::InvalidInput)?;
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);

    let (rendered, excluded_count) =
        if let Some(pair) = endpoint_links.get_rendered(&state, id, fmt).await? {
            pair
        } else {
            state.dns_cache.recompile_all_from_db(&state.db).await?;
            endpoint_links
                .get_rendered(&state, id, fmt)
                .await?
                .ok_or_else(|| endpoint_not_found(&caller))?
        };

    let lines: Vec<String> = rendered
        .body_str()
        .lines()
        .take(limit)
        .map(str::to_owned)
        .collect();
    let preview_text = lines.join("\n");

    Ok(Json(EndpointPreviewResponse {
        endpoint_id: ep.id,
        format: fmt.as_str().to_owned(),
        total_domains_count: rendered.domain_count,
        excluded_count,
        etag: rendered.etag.clone(),
        lines,
        preview_text,
    }))
}

fn normalize_bound_ips(raw: Option<String>) -> Result<Option<String>, AppError> {
    let Some(trimmed) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    validate_bound_ips(&trimmed).map_err(AppError::InvalidInput)?;
    Ok(Some(trimmed))
}

async fn validate_exclusion_group_ids(
    db: &impl sea_orm::ConnectionTrait,
    caller: &api_key::Model,
    ids: &[Uuid],
) -> Result<(), AppError> {
    if ids.is_empty() {
        return Ok(());
    }
    require_exclusion_read_access(db, caller).await?;
    let unique: HashSet<Uuid> = ids.iter().copied().collect();
    let count = ExclusionGroup::find()
        .filter(exclusion_group::Column::Id.is_in(unique.iter().copied()))
        .count(db)
        .await?;
    if count != u64::try_from(unique.len()).unwrap_or(u64::MAX) {
        return Err(AppError::NotFound);
    }
    Ok(())
}

async fn replace_endpoint_links<C: sea_orm::ConnectionTrait>(
    conn: &C,
    endpoint_id: Uuid,
    group_ids: &[Uuid],
    exclusion_group_ids: &[Uuid],
) -> Result<(), AppError> {
    let mut seen_groups = HashSet::new();
    for &gid in group_ids {
        if seen_groups.insert(gid) {
            export_endpoint_group::ActiveModel {
                endpoint_id: Set(endpoint_id),
                list_group_id: Set(gid),
            }
            .insert(conn)
            .await?;
        }
    }
    let mut seen_excls = HashSet::new();
    for &eid in exclusion_group_ids {
        if seen_excls.insert(eid) {
            export_endpoint_exclusion::ActiveModel {
                endpoint_id: Set(endpoint_id),
                exclusion_group_id: Set(eid),
            }
            .insert(conn)
            .await?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct EndpointLinks {
    group_ids: Vec<Uuid>,
    exclusion_group_ids: Vec<Uuid>,
    fully_visible: bool,
}

impl EndpointLinks {
    async fn load(
        db: &impl sea_orm::ConnectionTrait,
        caller: &api_key::Model,
        endpoint_id: Uuid,
    ) -> Result<Self, AppError> {
        let group_ids: Vec<Uuid> = ExportEndpointGroup::find()
            .select_only()
            .column(export_endpoint_group::Column::ListGroupId)
            .filter(export_endpoint_group::Column::EndpointId.eq(endpoint_id))
            .into_tuple::<Uuid>()
            .all(db)
            .await?;
        let exclusion_group_ids: Vec<Uuid> = ExportEndpointExclusion::find()
            .select_only()
            .column(export_endpoint_exclusion::Column::ExclusionGroupId)
            .filter(export_endpoint_exclusion::Column::EndpointId.eq(endpoint_id))
            .into_tuple::<Uuid>()
            .all(db)
            .await?;

        let visible = if !caller.is_master && !group_ids.is_empty() {
            Some(load_visible_group_ids(db, caller.id).await?)
        } else {
            None
        };
        let can_excl = if exclusion_group_ids.is_empty() {
            true
        } else {
            can_read_exclusions(db, caller).await?
        };
        Ok(Self::apply_visibility(
            group_ids,
            exclusion_group_ids,
            visible.as_ref(),
            can_excl,
        ))
    }

    async fn load_batch(
        db: &impl sea_orm::ConnectionTrait,
        caller: &api_key::Model,
        endpoint_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Self>, AppError> {
        let group_rows: Vec<(Uuid, Uuid)> = ExportEndpointGroup::find()
            .select_only()
            .column(export_endpoint_group::Column::EndpointId)
            .column(export_endpoint_group::Column::ListGroupId)
            .filter(export_endpoint_group::Column::EndpointId.is_in(endpoint_ids.iter().copied()))
            .into_tuple::<(Uuid, Uuid)>()
            .all(db)
            .await?;
        let excl_rows: Vec<(Uuid, Uuid)> = ExportEndpointExclusion::find()
            .select_only()
            .column(export_endpoint_exclusion::Column::EndpointId)
            .column(export_endpoint_exclusion::Column::ExclusionGroupId)
            .filter(
                export_endpoint_exclusion::Column::EndpointId.is_in(endpoint_ids.iter().copied()),
            )
            .into_tuple::<(Uuid, Uuid)>()
            .all(db)
            .await?;

        let visible = if !caller.is_master && !group_rows.is_empty() {
            Some(load_visible_group_ids(db, caller.id).await?)
        } else {
            None
        };
        let can_excl = if excl_rows.is_empty() {
            true
        } else {
            can_read_exclusions(db, caller).await?
        };

        let mut groups_by_ep: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for (ep_id, gid) in group_rows {
            groups_by_ep.entry(ep_id).or_default().push(gid);
        }
        let mut excls_by_ep: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for (ep_id, eid) in excl_rows {
            excls_by_ep.entry(ep_id).or_default().push(eid);
        }

        let mut out = HashMap::with_capacity(endpoint_ids.len());
        for &ep_id in endpoint_ids {
            let group_ids = groups_by_ep.remove(&ep_id).unwrap_or_default();
            let excl_ids = excls_by_ep.remove(&ep_id).unwrap_or_default();
            out.insert(
                ep_id,
                Self::apply_visibility(group_ids, excl_ids, visible.as_ref(), can_excl),
            );
        }
        Ok(out)
    }

    fn apply_visibility(
        mut group_ids: Vec<Uuid>,
        mut exclusion_group_ids: Vec<Uuid>,
        visible_groups: Option<&HashSet<Uuid>>,
        can_excl: bool,
    ) -> Self {
        let linked_count = group_ids.len() + exclusion_group_ids.len();
        if let Some(visible) = visible_groups {
            group_ids.retain(|id| visible.contains(id));
        }
        if !can_excl {
            exclusion_group_ids.clear();
        }
        Self {
            fully_visible: linked_count == group_ids.len() + exclusion_group_ids.len(),
            group_ids,
            exclusion_group_ids,
        }
    }

    async fn get_rendered(
        &self,
        state: &AppState,
        endpoint_id: Uuid,
        format: OutputFormat,
    ) -> Result<Option<(Arc<RenderedFeed>, usize)>, AppError> {
        state
            .dns_cache
            .get_rendered_endpoint_for_links(
                endpoint_id,
                format,
                &self.group_ids,
                &self.exclusion_group_ids,
            )
            .await
    }
}

async fn load_visible_group_ids(
    db: &impl sea_orm::ConnectionTrait,
    api_key_id: Uuid,
) -> Result<HashSet<Uuid>, AppError> {
    let rows: Vec<Uuid> = ApiKeyPermission::find()
        .select_only()
        .column(api_key_permission::Column::ListGroupId)
        .filter(api_key_permission::Column::ApiKeyId.eq(api_key_id))
        .filter(
            api_key_permission::Column::CanManageSources
                .eq(true)
                .or(api_key_permission::Column::CanExport.eq(true)),
        )
        .into_tuple::<Uuid>()
        .all(db)
        .await?;
    Ok(rows.into_iter().collect())
}

async fn build_endpoint_mutation_response(
    state: &AppState,
    caller: &api_key::Model,
    ep: export_endpoint::Model,
) -> Result<EndpointResponse, AppError> {
    let links = EndpointLinks::load(&state.db, caller, ep.id).await?;
    build_endpoint_response(state, ep, links).await
}

async fn build_endpoint_response(
    state: &AppState,
    ep: export_endpoint::Model,
    links: EndpointLinks,
) -> Result<EndpointResponse, AppError> {
    let owner_key_name = ApiKey::find_by_id(ep.owner_key_id)
        .one(&state.db)
        .await?
        .map(|k| k.name);
    build_endpoint_response_with_owner(state, ep, links, owner_key_name).await
}

async fn build_endpoint_response_with_owner(
    state: &AppState,
    ep: export_endpoint::Model,
    links: EndpointLinks,
    owner_key_name: Option<String>,
) -> Result<EndpointResponse, AppError> {
    let default_fmt = OutputFormat::from_str(&ep.default_format).unwrap_or_default();
    let (compiled_domains_count, excluded_domains_count) = if links.fully_visible {
        links
            .get_rendered(state, ep.id, default_fmt)
            .await?
            .map_or((0, 0), |(rendered, excl)| (rendered.domain_count, excl))
    } else {
        (0, 0)
    };

    Ok(EndpointResponse {
        id: ep.id,
        owner_key_id: ep.owner_key_id,
        owner_key_name,
        name: ep.name,
        description: ep.description,
        default_format: ep.default_format,
        dedupe_subdomains_on_plain: ep.dedupe_subdomains_on_plain,
        include_header_comments: ep.include_header_comments,
        bound_ips: ep.bound_ips,
        is_active: ep.is_active,
        group_ids: links.group_ids,
        exclusion_group_ids: links.exclusion_group_ids,
        compiled_domains_count,
        excluded_domains_count,
        created_at: ep.created_at,
        updated_at: ep.updated_at,
    })
}
