//! Unauthenticated liveness (`/health`, `/healthz`) and readiness (`/ready`, `/readyz`) probes.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{EntityTrait, QuerySelect};
use serde_json::json;

use crate::entities::{api_key, prelude::ApiKey};
use crate::state::AppState;

/// `GET /health` and `GET /healthz` — process liveness probe.
pub async fn health_check() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "simply_dns_list" }))
}

/// `GET /ready` and `GET /readyz` — readiness probe verifying DB responsiveness, `MasterPin`, and
/// initial `DnsCache` snapshot hydration.
pub async fn readiness_check(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = ApiKey::find()
        .select_only()
        .column(api_key::Column::Id)
        .limit(1)
        .into_tuple::<uuid::Uuid>()
        .one(&state.db)
        .await
        .is_ok();
    let master_pinned = state.master_pin.get().is_some();
    let cache_hydrated = state.dns_cache.is_hydrated();

    if db_ok && master_pinned && cache_hydrated {
        (
            StatusCode::OK,
            Json(json!({ "status": "ready", "hydrated": true })),
        )
    } else {
        tracing::warn!(
            db_ok,
            master_pinned,
            cache_hydrated,
            "Readiness probe failed"
        );
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready", "hydrated": cache_hydrated })),
        )
    }
}
