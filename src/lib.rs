#![warn(missing_docs)]
//! `simply_dns_list`: high-assurance DNS blocklist aggregator, exclusion engine, and 11-format
//! tokenized feed exporter (`onlydomains`, `wildcard`, `adblock`, `dnsmasq`, `rpz`, `hosts`,
//! `unbound`, `controld`, `squid`, `squiddot`, `squidguard`).

use axum::{
    Router,
    extract::{DefaultBodyLimit, MatchedPath},
    routing::{delete, get, post, put},
};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

/// Maximum signed JSON/admin HTTP request body size (`8 MiB`).
pub const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

pub mod api;
pub mod bound_ips;
pub mod cache;
pub mod config;
mod credentials;
pub mod crypto;
pub mod db;
pub mod decompress;
pub mod dns_cache;
pub mod domain;
pub mod entities;
pub mod error;
pub mod extract;
pub mod feed;
pub mod formats;
mod idna2008;
pub mod master;
pub mod middleware;
pub mod migration;
pub mod parsers;
pub mod ratelimit;
pub mod replay;
pub mod retention;
pub mod retry;
pub mod state;
pub mod stream_analyzer;
pub mod sync;
pub mod timestamps;

use state::AppState;

/// Builds the complete Axum [`Router`] mounting unauthenticated probes, tokenized `/feed/v1/*`
/// routes, `CANONICAL_V1`-authenticated `/api/*` admin routes, and static `WebUI` assets.
pub fn create_app(state: AppState) -> Router {
    let api_routes = build_api_routes(state.clone());

    Router::new()
        .fallback_service(ServeDir::new("static"))
        .route("/health", get(api::health_check))
        .route("/healthz", get(api::health_check))
        .route("/ready", get(api::readiness_check))
        .route("/readyz", get(api::readiness_check))
        .route("/feed/v1/{token}/{leaf}", get(feed::serve_feed_leaf))
        .route(
            "/feed/v1/{token}/{tag}/{leaf}",
            get(feed::serve_feed_tagged),
        )
        .nest("/api", api_routes)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(axum::middleware::from_fn(
            middleware::security_headers_middleware,
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
                let route = request
                    .extensions()
                    .get::<MatchedPath>()
                    .map_or("<static or unmatched>", MatchedPath::as_str);
                tracing::debug_span!("http.request", method = %request.method(), route)
            }),
        )
        .with_state(state)
}

fn build_api_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/me", get(api::get_me))
        .route("/keys", get(api::list_api_keys).post(api::create_api_key))
        .route(
            "/keys/{id}",
            put(api::update_api_key)
                .patch(api::update_api_key)
                .delete(api::delete_api_key),
        )
        .route("/keys/{id}/rotate", post(api::rotate_api_key))
        .route("/keys/{id}/rotate-secret", post(api::rotate_signing_secret))
        .route("/keys/{id}/secret", get(api::get_key_secret))
        .route(
            "/keys/{id}/permissions",
            get(api::list_key_permissions).post(api::grant_key_permission),
        )
        .route(
            "/keys/{id}/permissions/{perm_id}",
            delete(api::revoke_key_permission),
        )
        .route("/sources/test-fetch", post(api::test_fetch_source))
        .route("/groups", get(api::list_groups).post(api::create_group))
        .route(
            "/groups/{id}",
            get(api::get_group)
                .put(api::update_group)
                .delete(api::delete_group),
        )
        .route("/groups/{id}/refresh", post(api::refresh_group))
        .route(
            "/groups/{id}/sources",
            get(api::list_group_sources).post(api::create_group_source),
        )
        .route(
            "/sources/{id}",
            get(api::get_source)
                .put(api::update_source)
                .delete(api::delete_source),
        )
        .route("/sources/{id}/refresh", post(api::refresh_source))
        .route(
            "/exclusions",
            get(api::list_exclusions).post(api::create_exclusion),
        )
        .route(
            "/exclusions/{id}",
            get(api::get_exclusion)
                .put(api::update_exclusion)
                .delete(api::delete_exclusion),
        )
        .route("/exclusions/{id}/refresh", post(api::refresh_exclusion))
        .route(
            "/exclusions/{id}/sources",
            get(api::list_exclusion_sources).post(api::create_exclusion_source),
        )
        .route(
            "/exclusion-sources/{id}",
            get(api::get_exclusion_source)
                .put(api::update_exclusion_source)
                .delete(api::delete_exclusion_source),
        )
        .route(
            "/exclusion-sources/{id}/refresh",
            post(api::refresh_exclusion_source),
        )
        .route(
            "/exclusions/{id}/entries",
            get(api::list_exclusion_entries).post(api::add_exclusion_entries),
        )
        .route(
            "/exclusions/{id}/entries/{entry_id}",
            delete(api::delete_exclusion_entry),
        )
        .route(
            "/endpoints",
            get(api::list_endpoints).post(api::create_endpoint),
        )
        .route(
            "/endpoints/{id}",
            get(api::get_endpoint)
                .put(api::update_endpoint)
                .patch(api::update_endpoint)
                .delete(api::delete_endpoint),
        )
        .route("/endpoints/{id}/rotate", post(api::rotate_endpoint_token))
        .route("/endpoints/{id}/owner", put(api::reassign_endpoint_owner))
        .route(
            "/endpoints/{id}/preview",
            get(api::preview_endpoint).post(api::preview_endpoint),
        )
        .route("/sync-logs", get(api::list_sync_logs))
        .route("/settings", get(api::get_settings))
        .route("/audit-logs", get(api::list_audit_logs))
        .layer(axum::middleware::from_fn_with_state(
            state,
            middleware::auth_middleware,
        ))
}
