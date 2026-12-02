//! Request extractors normalizing Axum rejections into JSON [`AppError`] envelopes.

use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, Path, Query, Request, rejection::JsonRejection},
    http::request::Parts,
};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::error::AppError;

/// JSON body extractor mapping syntax/data rejections to [`AppError::InvalidInput`].
pub struct StrictJson<T>(pub T);

impl<T, S> FromRequest<S> for StrictJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(JsonRejection::JsonDataError(_) | JsonRejection::JsonSyntaxError(_)) => Err(
                AppError::InvalidInput("Invalid JSON request body or fields".to_owned()),
            ),
            Err(other) => Err(AppError::BodyRejected(other.status(), other.body_text())),
        }
    }
}

/// Path parameter extractor mapping malformed path segments to [`AppError::InvalidInput`].
pub struct StrictPath<P = Uuid>(pub P);

impl<P, S> FromRequestParts<S> for StrictPath<P>
where
    P: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<P>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(_) => Err(AppError::InvalidInput(
                "Invalid path or query parameters".to_owned(),
            )),
        }
    }
}

/// Query-string extractor mapping invalid or unknown parameters to [`AppError::InvalidInput`].
pub struct StrictQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for StrictQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(_) => Err(AppError::InvalidInput(
                "Invalid path or query parameters".to_owned(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Request, request::Parts};

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleQuery {
        #[serde(default)]
        limit: Option<u64>,
    }

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn parts_for(uri: &str) -> TestResult<Parts> {
        Ok(Request::builder().uri(uri).body(())?.into_parts().0)
    }

    #[tokio::test]
    async fn parses_valid_query_and_rejects_unknown_fields() -> TestResult {
        let mut ok_parts = parts_for("/items?limit=25")?;
        let StrictQuery(parsed) =
            StrictQuery::<SampleQuery>::from_request_parts(&mut ok_parts, &()).await?;
        assert_eq!(parsed.limit, Some(25));

        let mut bad_parts = parts_for("/items?limit=25&unknown=1")?;
        let err = StrictQuery::<SampleQuery>::from_request_parts(&mut bad_parts, &()).await;
        assert!(matches!(err, Err(AppError::InvalidInput(_))));
        Ok(())
    }
}
