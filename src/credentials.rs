//! Storage helpers for write-only upstream request settings.

use serde_json::{Map, Value};

use crate::{crypto::SecretCipher, error::AppError};

pub(crate) fn seal(cipher: &SecretCipher, value: Option<&str>) -> Result<Option<String>, AppError> {
    value
        .map(|value| cipher.seal(value))
        .transpose()
        .map_err(|_| AppError::Internal)
}

pub(crate) fn open(cipher: &SecretCipher, value: Option<&str>) -> Result<Option<String>, AppError> {
    value
        .map(|value| cipher.open(value))
        .transpose()
        .map_err(|_| AppError::Internal)
}

#[derive(Default)]
pub(crate) struct ParserSettings {
    pub(crate) parser: Option<String>,
    pub(crate) headers: Option<Map<String, Value>>,
}

pub(crate) fn split_parser_settings(raw: Option<&str>) -> Result<ParserSettings, AppError> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(ParserSettings::default());
    };
    let mut parser: Map<String, Value> = serde_json::from_str(raw).map_err(|_| {
        AppError::InvalidInput("parser_config_json must be a valid JSON object".to_owned())
    })?;
    let headers: Map<_, _> = ["headers", "user_agent"]
        .into_iter()
        .filter_map(|key| parser.remove(key).map(|value| (key.to_owned(), value)))
        .collect();
    Ok(ParserSettings {
        parser: (!parser.is_empty()).then(|| Value::Object(parser).to_string()),
        headers: (!headers.is_empty()).then_some(headers),
    })
}

pub(crate) fn write_headers(
    cipher: &SecretCipher,
    legacy: Option<Map<String, Value>>,
    explicit: Option<&serde_json::value::RawValue>,
) -> Result<Option<String>, AppError> {
    let raw = merge_headers(legacy, explicit)?;
    crate::sync::validate_fetch_headers_config(None, raw.as_deref())
        .map_err(AppError::InvalidInput)?;
    seal(cipher, raw.as_deref())
}

pub(crate) fn merge_headers(
    legacy: Option<Map<String, Value>>,
    explicit: Option<&serde_json::value::RawValue>,
) -> Result<Option<String>, AppError> {
    let mut settings = legacy.unwrap_or_default();
    if let Some(headers) = explicit {
        let raw = headers.get();
        let map = serde_json::from_str::<Map<String, Value>>(raw).map_err(|_| {
            AppError::InvalidInput("outbound_headers must be a JSON object".to_owned())
        })?;
        crate::sync::validate_fetch_headers_config(None, Some(&format!(r#"{{"headers":{raw}}}"#)))
            .map_err(AppError::InvalidInput)?;
        if map.is_empty() {
            settings.remove("headers");
        } else {
            settings.insert("headers".to_owned(), Value::Object(map));
        }
    }
    if settings.is_empty() {
        return Ok(None);
    }
    let raw = Value::Object(settings).to_string();
    Ok(Some(raw))
}

pub(crate) fn origin_digest(url: &url::Url) -> String {
    crate::crypto::sha256_hex(url.origin().ascii_serialization().as_bytes())
}

pub(crate) async fn validate_and_seal_url(
    state: &crate::state::AppState,
    raw: &str,
) -> Result<(String, String), AppError> {
    let url = crate::sync::validate_feed_url(raw, state.config.allow_private_feed_targets)
        .await
        .map_err(AppError::InvalidInput)?;
    let sealed = state
        .cipher
        .seal(raw.trim())
        .map_err(|_| AppError::Internal)?;
    Ok((sealed, origin_digest(&url)))
}

pub(crate) fn reseal(
    cipher: &SecretCipher,
    value: Option<&str>,
) -> Result<Option<String>, AppError> {
    match value {
        Some(stored) if cipher.needs_reseal(stored) => {
            let raw = cipher.open(stored).map_err(|_| AppError::Internal)?;
            seal(cipher, Some(&raw))
        }
        _ => Ok(None),
    }
}
