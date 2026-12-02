//! Idempotent credential data conversion after schema upgrades and encryption enablement.

use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect, Set, TransactionTrait,
};

use crate::{
    credentials,
    crypto::{SecretCipher, sha256_hex},
    entities::{
        api_key, exclusion_group, exclusion_source, export_endpoint, list_source, prelude::*,
    },
    error::AppError,
};

/// Converts legacy raw credentials and upgrades development envelopes if encryption is configured.
///
/// # Errors
/// Returns an application error and rolls back credential data changes on database or crypto failure.
pub async fn protect_stored_credentials(
    db: &DatabaseConnection,
    cipher: &SecretCipher,
) -> Result<(), AppError> {
    let txn = db.begin().await?;
    protect_tokens(&txn, cipher).await?;
    protect_sources(&txn, cipher).await?;
    protect_exclusion_urls(&txn, cipher).await?;
    protect_exclusion_sources(&txn, cipher).await?;
    if cipher.is_encrypting() {
        protect_signing_secrets(&txn, cipher).await?;
    }
    txn.commit().await?;
    Ok(())
}

async fn protect_tokens(txn: &DatabaseTransaction, cipher: &SecretCipher) -> Result<(), AppError> {
    let mut candidates = Condition::any().add(export_endpoint::Column::TokenSealed.is_null());
    if cipher.is_encrypting() {
        candidates = candidates.add(export_endpoint::Column::TokenSealed.starts_with("v1.plain."));
    }
    for endpoint in ExportEndpoint::find().filter(candidates).all(txn).await? {
        let mut update = export_endpoint::ActiveModel {
            id: Set(endpoint.id),
            ..Default::default()
        };
        let sealed = if let Some(stored) = endpoint.token_sealed {
            credentials::reseal(cipher, Some(&stored))?
        } else {
            let raw = endpoint.token_digest;
            update.token_digest = Set(sha256_hex(raw.as_bytes()));
            credentials::seal(cipher, Some(&raw))?
        };
        update.token_sealed = Set(sealed);
        update.update(txn).await?;
    }
    Ok(())
}

#[derive(sea_orm::FromQueryResult)]
struct LegacySource {
    id: uuid::Uuid,
    source_url: Option<String>,
    outbound_origin_digest: Option<String>,
    parser_config_json: Option<String>,
    outbound_headers_sealed: Option<String>,
    user_agent: Option<String>,
}

async fn protect_sources(txn: &DatabaseTransaction, cipher: &SecretCipher) -> Result<(), AppError> {
    use list_source::Column;
    let mut candidates = Condition::any()
        .add(Column::SourceUrl.not_like("v1.%"))
        .add(Column::ParserConfigJson.is_not_null())
        .add(Column::UserAgent.not_like("v1.%"));
    if cipher.is_encrypting() {
        candidates = candidates
            .add(Column::SourceUrl.starts_with("v1.plain."))
            .add(Column::OutboundHeadersSealed.starts_with("v1.plain."))
            .add(Column::UserAgent.starts_with("v1.plain."));
    }
    let rows = ListSource::find()
        .select_only()
        .columns([
            Column::Id,
            Column::SourceUrl,
            Column::OutboundOriginDigest,
            Column::ParserConfigJson,
            Column::OutboundHeadersSealed,
            Column::UserAgent,
        ])
        .filter(candidates)
        .into_model::<LegacySource>()
        .all(txn)
        .await?;
    for source in rows {
        protect_source(txn, cipher, source).await?;
    }
    Ok(())
}

async fn protect_source(
    txn: &DatabaseTransaction,
    cipher: &SecretCipher,
    source: LegacySource,
) -> Result<(), AppError> {
    let mut update = list_source::ActiveModel {
        id: Set(source.id),
        ..Default::default()
    };
    let legacy_url = source
        .source_url
        .as_deref()
        .filter(|url| !SecretCipher::is_envelope(url));
    if let Some(raw) = legacy_url {
        let url = url::Url::parse(raw).map_err(|_| AppError::Internal)?;
        update.outbound_origin_digest = Set(Some(credentials::origin_digest(&url)));
    } else if source.outbound_origin_digest.is_none()
        && let Some(stored) = source.source_url.as_deref()
    {
        let raw = cipher.open(stored).map_err(|_| AppError::Internal)?;
        let url = url::Url::parse(&raw).map_err(|_| AppError::Internal)?;
        update.outbound_origin_digest = Set(Some(credentials::origin_digest(&url)));
    }
    if let Some(sealed) = upgrade_value(cipher, source.source_url.as_deref())? {
        update.source_url = Set(Some(sealed));
    }
    let user_agent = if legacy_url.is_some() {
        credentials::seal(cipher, source.user_agent.as_deref())?
    } else {
        upgrade_value(cipher, source.user_agent.as_deref())?
    };
    if let Some(sealed) = user_agent {
        update.user_agent = Set(Some(sealed));
    }
    let settings = credentials::split_parser_settings(source.parser_config_json.as_deref())?;
    if settings.headers.is_some() {
        update.parser_config_json = Set(settings.parser);
        update.outbound_headers_sealed =
            Set(credentials::write_headers(cipher, settings.headers, None)?);
    } else if let Some(sealed) =
        credentials::reseal(cipher, source.outbound_headers_sealed.as_deref())?
    {
        update.outbound_headers_sealed = Set(Some(sealed));
    }
    if update.is_changed() {
        update.update(txn).await?;
    }
    Ok(())
}

async fn protect_exclusion_urls(
    txn: &DatabaseTransaction,
    cipher: &SecretCipher,
) -> Result<(), AppError> {
    let mut candidates = Condition::any().add(exclusion_group::Column::SourceUrl.not_like("v1.%"));
    if cipher.is_encrypting() {
        candidates = candidates.add(exclusion_group::Column::SourceUrl.starts_with("v1.plain."));
    }
    for group in ExclusionGroup::find().filter(candidates).all(txn).await? {
        if let Some(sealed) = upgrade_value(cipher, group.source_url.as_deref())? {
            exclusion_group::ActiveModel {
                id: Set(group.id),
                source_url: Set(Some(sealed)),
                ..Default::default()
            }
            .update(txn)
            .await?;
        }
    }
    Ok(())
}

async fn protect_exclusion_sources(
    txn: &DatabaseTransaction,
    cipher: &SecretCipher,
) -> Result<(), AppError> {
    use exclusion_source::Column;
    let mut candidates = Condition::any()
        .add(Column::SourceUrl.not_like("v1.%"))
        .add(Column::AuthHeaderValueEncrypted.not_like("v1.%"));
    if cipher.is_encrypting() {
        candidates = candidates
            .add(Column::SourceUrl.starts_with("v1.plain."))
            .add(Column::AuthHeaderValueEncrypted.starts_with("v1.plain."));
    }
    for row in ExclusionSource::find().filter(candidates).all(txn).await? {
        let mut update = exclusion_source::ActiveModel {
            id: Set(row.id),
            ..Default::default()
        };
        if let Some(sealed) = upgrade_value(cipher, Some(&row.source_url))? {
            update.source_url = Set(sealed);
        }
        if let Some(sealed) = upgrade_value(cipher, row.auth_header_value_encrypted.as_deref())? {
            update.auth_header_value_encrypted = Set(Some(sealed));
        }
        if update.is_changed() {
            update.update(txn).await?;
        }
    }
    Ok(())
}

async fn protect_signing_secrets(
    txn: &DatabaseTransaction,
    cipher: &SecretCipher,
) -> Result<(), AppError> {
    let rows = ApiKey::find()
        .filter(api_key::Column::SigningSecretEncrypted.starts_with("v1.plain."))
        .all(txn)
        .await?;
    for key in rows {
        if let Some(sealed) = credentials::reseal(cipher, Some(&key.signing_secret_encrypted))? {
            api_key::ActiveModel {
                id: Set(key.id),
                signing_secret_encrypted: Set(sealed),
                ..Default::default()
            }
            .update(txn)
            .await?;
        }
    }
    Ok(())
}

fn upgrade_value(cipher: &SecretCipher, value: Option<&str>) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !SecretCipher::is_envelope(raw) => credentials::seal(cipher, Some(raw)),
        _ => credentials::reseal(cipher, value),
    }
}
