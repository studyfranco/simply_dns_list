//! `CANONICAL_V1` HMAC-SHA256 authentication, single-use anti-replay, `is_active`, and `bound_ips`
//! middleware for `/api/*`.

use axum::{body::Body, extract::State, http::Request, middleware::Next, response::Response};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use crate::bound_ips;
use crate::config::resolve_client_ip;
use crate::crypto::{SignatureRejection, canonical_v1_payload, sha256_hex, verify_signature};
use crate::entities::prelude::ApiKey;
use crate::error::AppError;
use crate::replay::ReplayAdmission;
use crate::state::AppState;

const API_KEY_HEADER: &str = "X-API-Key";
const SIGNATURE_HEADER: &str = "X-Signature-256";
const TIMESTAMP_HEADER: &str = "X-Timestamp";
const MAX_SIGNED_BODY_BYTES: usize = crate::MAX_REQUEST_BODY_BYTES;

/// Resolved caller IP address inserted into request extensions for audit logging.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub std::net::IpAddr);

fn validate_timestamp(raw: &str, max_age_seconds: i64, now: i64) -> Result<(), AppError> {
    let presented: i64 = raw.trim().parse().map_err(|_| {
        AppError::Unauthorized(format!("{TIMESTAMP_HEADER} must be a Unix epoch integer"))
    })?;
    let skew = now.abs_diff(presented);
    let max_age = u64::try_from(max_age_seconds.max(0)).unwrap_or(0);
    if skew > max_age {
        return Err(AppError::Unauthorized(format!(
            "Request timestamp is outside the permitted {max_age_seconds}s window (off by {skew}s)"
        )));
    }
    Ok(())
}

fn reject_signature(rejection: SignatureRejection, key_prefix: &str) -> AppError {
    match rejection {
        SignatureRejection::MissingPrefix => {
            AppError::Unauthorized("Signature must be formatted as sha256=<hex>".to_owned())
        }
        SignatureRejection::MalformedHex => {
            AppError::Unauthorized("Signature is not valid hexadecimal".to_owned())
        }
        SignatureRejection::Mismatch => {
            AppError::Unauthorized("Invalid request signature".to_owned())
        }
        SignatureRejection::KeyUnusable => {
            tracing::error!(key = %key_prefix, "Stored signing secret is unusable as HMAC key");
            AppError::Internal
        }
    }
}

async fn read_bounded_body(
    parts: &axum::http::request::Parts,
    body: Body,
) -> Result<axum::body::Bytes, AppError> {
    if let Some(declared) = parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && declared > MAX_SIGNED_BODY_BYTES
    {
        return Err(AppError::BodyRejected(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            "Request body exceeds the maximum allowed size".to_owned(),
        ));
    }

    axum::body::to_bytes(body, MAX_SIGNED_BODY_BYTES)
        .await
        .map_err(|_| {
            AppError::BodyRejected(
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "Request body exceeds the maximum allowed size".to_owned(),
            )
        })
}

/// Enforces `CANONICAL_V1` authentication, replay protection, active status, `bound_ips`, and
/// `MasterPin` integrity on every `/api/*` request.
///
/// # Errors
/// Returns [`AppError`] if credentials, timestamp, signature, replay check, active flag, or IP ACL fail.
pub async fn auth_middleware(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    let trusted_proxies = state.config.trusted_proxies.resolved().await;
    let client_ip = resolve_client_ip(addr.ip(), &headers, &trusted_proxies);

    let presented_key = headers
        .get(API_KEY_HEADER)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| {
            AppError::Unauthorized(format!("Missing credentials: provide {API_KEY_HEADER}"))
        })?;

    let timestamp_header = headers
        .get(TIMESTAMP_HEADER)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| {
            AppError::Unauthorized(format!("Signed request must include {TIMESTAMP_HEADER}"))
        })?
        .to_owned();
    validate_timestamp(
        &timestamp_header,
        state.config.signature_max_age_seconds,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )?;

    let signature = headers
        .get(SIGNATURE_HEADER)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| {
            AppError::Unauthorized(format!("Signed request must include {SIGNATURE_HEADER}"))
        })?
        .to_owned();

    let key_hash = sha256_hex(presented_key.as_bytes());
    let mut key_record = ApiKey::find()
        .filter(crate::entities::api_key::Column::KeyHash.eq(key_hash))
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid API Key".to_owned()))?;

    if !key_record.is_active {
        return Err(AppError::Unauthorized("API Key is inactive".to_owned()));
    }

    let secret = state
        .cipher
        .open(&key_record.signing_secret_encrypted)
        .map_err(|err| {
            tracing::error!(key = %key_record.prefix, "Failed to decrypt signing secret: {err}");
            AppError::Internal
        })?;

    let (parts, body) = req.into_parts();
    let bytes = read_bounded_body(&parts, body).await?;

    let original_uri = parts
        .extensions
        .get::<axum::extract::OriginalUri>()
        .map_or(&parts.uri, |o| &o.0);
    let path_and_query = original_uri.path_and_query().map_or_else(
        || original_uri.path(),
        axum::http::uri::PathAndQuery::as_str,
    );
    let payload = canonical_v1_payload(
        parts.method.as_str(),
        path_and_query,
        &timestamp_header,
        &bytes,
    );

    let digest = verify_signature(&secret, &payload, &signature)
        .map_err(|rejection| reject_signature(rejection, &key_record.prefix))?;

    // Body collection and database access can consume the remaining timestamp window.
    validate_timestamp(
        &timestamp_header,
        state.config.signature_max_age_seconds,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )?;
    admit_signature(&state, &key_record, &digest)?;

    let bound_ips_str = key_record.bound_ips.as_deref().unwrap_or("");
    let entries = bound_ips::parse_bound_ips(bound_ips_str).map_err(|_| {
        tracing::error!("Invalid bound_ips stored for key {}", key_record.id);
        AppError::Internal
    })?;
    if !entries.is_empty() && !bound_ips::is_allowed(&entries, client_ip, &state.dns_resolver).await
    {
        return Err(AppError::Forbidden("Client IP not allowed".to_owned()));
    }

    state
        .master_pin
        .authenticate(&state.db, &mut key_record)
        .await;

    let mut req = Request::from_parts(parts, Body::from(bytes));
    req.extensions_mut().insert(ClientIp(client_ip));
    req.extensions_mut().insert(key_record);

    Ok(next.run(req).await)
}

/// Applies same-origin browser security and cache policies to every response.
pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    use axum::http::{HeaderValue, StatusCode, header};

    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    let is_feed = path == "/feed" || path.starts_with("/feed/");
    let mut response = next.run(req).await;
    let status = response.status();
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(concat!(
            "default-src 'self'; script-src 'self'; style-src 'self'; ",
            "img-src 'self'; font-src 'self'; connect-src 'self'; ",
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )),
    );
    if is_api || is_feed {
        let cache_policy = if is_feed && matches!(status, StatusCode::OK | StatusCode::NOT_MODIFIED)
        {
            "private, no-cache"
        } else {
            "no-store"
        };
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_policy),
        );
    }
    response
}

fn admit_signature(
    state: &AppState,
    key_record: &crate::entities::api_key::Model,
    digest: &[u8],
) -> Result<(), AppError> {
    match state.replay_guard.check_and_record(key_record.id, digest) {
        ReplayAdmission::Accepted => Ok(()),
        ReplayAdmission::Duplicate => {
            tracing::warn!(key = %key_record.prefix, "Rejected replayed CANONICAL_V1 signature");
            Err(AppError::Unauthorized(
                "This signature has already been used; sign a fresh request".to_owned(),
            ))
        }
        ReplayAdmission::Saturated => {
            tracing::warn!("CANONICAL_V1 replay ledger is saturated");
            Err(AppError::ServiceUnavailable(
                "Signature admission is temporarily unavailable; retry shortly".to_owned(),
            ))
        }
        ReplayAdmission::Unavailable => {
            tracing::error!("CANONICAL_V1 replay ledger lock is poisoned");
            Err(AppError::Internal)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_timestamp_skew_bounds() {
        let now = 1_700_000_000i64;
        assert!(validate_timestamp(&now.to_string(), 300, now).is_ok());
        assert!(validate_timestamp(&(now - 300).to_string(), 300, now).is_ok());
        assert!(validate_timestamp(&(now + 300).to_string(), 300, now).is_ok());
        assert!(validate_timestamp(&(now - 301).to_string(), 300, now).is_err());
        assert!(validate_timestamp(&(now + 301).to_string(), 300, now).is_err());
        assert!(validate_timestamp(&i64::MIN.to_string(), 300, now).is_err());
        assert!(validate_timestamp(&i64::MAX.to_string(), 300, now).is_err());
    }
}
