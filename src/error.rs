//! Global HTTP and application error envelope.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use thiserror::Error;

/// Unified application error returned by HTTP handlers and background services.
#[derive(Error, Debug)]
pub enum AppError {
    /// Database layer failure.
    #[error("Database error: {0}")]
    DbError(#[from] sea_orm::DbErr),

    /// Caller supplied malformed JSON, query parameters, or invalid domain/URL input (`400`).
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Missing, expired, replayed, or invalid authentication credentials (`401`).
    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated caller lacks the required RBAC grant or IP binding (`403`).
    #[error("Forbidden: {0}")]
    Forbidden(String),

    /// Target resource does not exist or is invisible under RBAC (`404`).
    #[error("Not Found")]
    NotFound,

    /// Operation conflicts with existing state (`409`).
    #[error("Conflict: {0}")]
    Conflict(String),

    /// Structured conflict carrying dependency inventory (`409`).
    #[error("Conflict: {message}")]
    ConflictWithDetails {
        /// Human-readable conflict summary.
        message: String,
        /// Additional top-level JSON fields merged into the error response.
        details: serde_json::Value,
    },

    /// Public feed rate limit exceeded (`429`).
    #[error("Too Many Requests: {0}")]
    TooManyRequests(String),

    /// Request body rejected before handler execution (e.g. `413 Payload Too Large`).
    #[error("Request rejected: {1}")]
    BodyRejected(StatusCode, String),

    /// Upstream server error (`502`).
    #[error("Bad Gateway: {0}")]
    BadGateway(String),

    /// Temporary server resource saturation (`503`).
    #[error("Service Unavailable: {0}")]
    ServiceUnavailable(String),

    /// Unexpected internal server failure (`500`).
    #[error("Internal Server Error")]
    Internal,
}

fn is_transient_db_error(err: &sea_orm::DbErr) -> bool {
    use sea_orm::{
        DbErr, RuntimeErr, SqlxError, SqlxMySqlError, SqlxPostgresError, SqlxSqliteError,
    };

    if matches!(err, DbErr::ConnectionAcquire(_)) {
        return true;
    }
    let (DbErr::Conn(runtime) | DbErr::Exec(runtime) | DbErr::Query(runtime)) = err else {
        return false;
    };
    let RuntimeErr::SqlxError(err) = runtime else {
        return false;
    };
    match err.as_ref() {
        SqlxError::PoolTimedOut | SqlxError::PoolClosed => true,
        SqlxError::Database(database) => {
            if let Some(mysql) = database.try_downcast_ref::<SqlxMySqlError>() {
                return is_mysql_contention(mysql.number());
            }
            if let Some(postgres) = database.try_downcast_ref::<SqlxPostgresError>() {
                return matches!(postgres.code(), "55P03" | "40001" | "40P01");
            }
            database.try_downcast_ref::<SqlxSqliteError>().is_some()
                && database.code().is_some_and(|code| {
                    code.parse::<u32>().is_ok_and(|n| matches!(n & 0xff, 5 | 6))
                })
        }
        _ => false,
    }
}

fn is_mysql_contention(number: u16) -> bool {
    matches!(number, 1205 | 1213 | 3572) // Lock wait timeout, deadlock, NOWAIT conflict.
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if let Self::ConflictWithDetails { message, details } = self {
            let mut body = json!({ "error": message });
            if let (Some(object), Some(extra)) = (body.as_object_mut(), details.as_object()) {
                for (key, val) in extra {
                    if key != "error" {
                        object.insert(key.clone(), val.clone());
                    }
                }
            }
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }

        let (status, error_message) = match self {
            Self::DbError(err) => {
                if is_transient_db_error(&err) {
                    tracing::warn!("Transient database contention");
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Database is temporarily busy; retry shortly".to_owned(),
                    )
                } else {
                    tracing::error!("Database operation failed");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Internal database error".to_owned(),
                    )
                }
            }
            Self::InvalidInput(msg) => (StatusCode::BAD_REQUEST, msg),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
            Self::NotFound => (StatusCode::NOT_FOUND, "Resource not found".to_owned()),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg),
            Self::ConflictWithDetails { message, .. } => (StatusCode::CONFLICT, message),
            Self::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg),
            Self::BodyRejected(status, msg) => (status, msg),
            Self::BadGateway(msg) => (StatusCode::BAD_GATEWAY, msg),
            Self::ServiceUnavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "An internal server error occurred".to_owned(),
            ),
        };

        (status, Json(json!({ "error": error_message }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::{AppError, is_mysql_contention};
    use axum::{http::StatusCode, response::IntoResponse};
    use sea_orm::{ConnAcquireErr, DbErr, RuntimeErr, SqlxError};
    use std::sync::Arc;

    #[test]
    fn only_typed_contention_errors_return_service_unavailable() {
        for err in [
            DbErr::ConnectionAcquire(ConnAcquireErr::Timeout),
            DbErr::Query(RuntimeErr::SqlxError(Arc::new(SqlxError::PoolTimedOut))),
        ] {
            assert_eq!(
                AppError::DbError(err).into_response().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let unrelated = DbErr::Custom("database is locked".to_owned());
        assert_eq!(
            AppError::DbError(unrelated).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mysql_uses_native_contention_numbers() {
        for code in [1205, 1213, 3572] {
            assert!(is_mysql_contention(code));
        }
        for code in [5, 261, 1062, 1452] {
            assert!(!is_mysql_contention(code));
        }
    }

    #[tokio::test]
    async fn conflict_with_details_does_not_override_error_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let response = AppError::ConflictWithDetails {
            message: "original conflict".to_owned(),
            details: serde_json::json!({
                "error": "overwritten",
                "count": 2
            }),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(response.into_body(), 1024).await?;
        let json: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["error"], "original conflict");
        assert_eq!(json["count"], 2);
        Ok(())
    }
}
