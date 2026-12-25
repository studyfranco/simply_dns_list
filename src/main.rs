//! `simply_dns_list` binary entry point: database migrations, Master key bootstrap, encryption
//! canary verification, Last-Known-Good snapshot hydration, background workers, and HTTP server.

use std::net::SocketAddr;
use std::sync::Arc;

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};
use simply_dns_list::{
    config, config::RuntimeConfig, create_app, crypto, db, entities, retention, state::AppState,
    sync,
};
use tokio::net::TcpListener;
use uuid::Uuid;

mod bootstrap;

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!("Failed to install Ctrl+C handler: {err}");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::error!("Failed to install SIGTERM handler: {err}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("Received shutdown signal.");
}

async fn bootstrap_master_key(
    db: &DatabaseConnection,
    cipher: &crypto::SecretCipher,
    initial_master_key: Option<&str>,
    initial_master_secret: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use entities::{api_key, prelude::ApiKey};

    if ApiKey::find()
        .filter(api_key::Column::IsMaster.eq(true))
        .one(db)
        .await?
        .is_some()
    {
        return Ok(());
    }

    let credentials = bootstrap::prepare(initial_master_key, initial_master_secret)?;
    let bound_ip = config::get_secret_or_env("BOOTSTRAP_SUBNET")?
        .unwrap_or_else(|| "0.0.0.0/0,::/0".to_owned());
    let now = simply_dns_list::timestamps::now_utc();

    api_key::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("System Master".to_owned()),
        prefix: Set(credentials.api_key.chars().take(8).collect()),
        key_hash: Set(crypto::sha256_hex(credentials.api_key.as_bytes())),
        signing_secret_encrypted: Set(cipher.seal(&credentials.signing_secret)?),
        bound_ips: Set(Some(bound_ip)),
        is_master: Set(true),
        is_active: Set(true),
        parent_key_id: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;

    Ok(())
}

#[derive(Debug)]
struct EncryptionKeyMismatch(crypto::CryptoError);

impl std::fmt::Display for EncryptionKeyMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DNS_LIST_ENCRYPTION_KEY does not match the key this database's secrets were sealed \
             with ({}). Refusing to start so stored secrets are not silently broken.",
            self.0
        )
    }
}

impl std::error::Error for EncryptionKeyMismatch {}

async fn verify_encryption_key(
    db: &DatabaseConnection,
    cipher: &crypto::SecretCipher,
) -> Result<(), Box<dyn std::error::Error>> {
    use entities::{api_key, prelude::ApiKey};

    let Some(master) = ApiKey::find()
        .filter(api_key::Column::IsMaster.eq(true))
        .one(db)
        .await?
    else {
        return Ok(());
    };

    cipher
        .open(&master.signing_secret_encrypted)
        .map_err(EncryptionKeyMismatch)?;
    Ok(())
}

fn with_http_mount(app: axum::Router, mount_path: Option<&str>) -> axum::Router {
    let Some(mount_path) = mount_path else {
        return app;
    };
    let dashboard_path = format!("{mount_path}/");
    let redirect = axum::response::Redirect::permanent(&dashboard_path);
    axum::Router::new()
        .route(
            mount_path,
            axum::routing::get(move || async move { redirect }),
        )
        .nest(&dashboard_path, app)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();

    let runtime_config = match RuntimeConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!("{err}");
            std::process::exit(1);
        }
    };

    let mount_path = config::http_mount_path()?;

    let initial_master_key = config::validate_bootstrap_hex_secret(
        "INITIAL_MASTER_KEY",
        config::get_secret_or_env("INITIAL_MASTER_KEY")?.as_deref(),
    )?;
    let raw_master_secret = match config::get_secret_or_env("INITIAL_MASTER_SECRET")? {
        Some(value) => Some(value),
        None => config::get_secret_or_env("INITIAL_MASTER_SIGNING_SECRET")?,
    };
    let initial_master_secret = config::validate_bootstrap_hex_secret(
        "INITIAL_MASTER_SECRET",
        raw_master_secret.as_deref(),
    )?;

    let db_url = config::get_secret_or_env("DATABASE_URL")?
        .unwrap_or_else(|| config::DEFAULT_DATABASE_URL.to_owned());

    let cipher = crypto::SecretCipher::from_env()?;
    if runtime_config.require_encryption && !cipher.is_encrypting() {
        return Err(std::io::Error::other(
            "DNS_LIST_REQUIRE_ENCRYPTION requires DNS_LIST_ENCRYPTION_KEY",
        )
        .into());
    }
    tracing::info!("Connecting to database...");
    let db = db::connect(&db_url).await?;
    db::run_migrations(&db).await?;
    if let Err(err) = verify_encryption_key(&db, &cipher).await {
        tracing::error!("{err}");
        return Err(err);
    }
    simply_dns_list::migration::protect_stored_credentials(&db, &cipher).await?;

    if cipher.is_encrypting() {
        tracing::info!("Secrets at rest are encrypted (DNS_LIST_ENCRYPTION_KEY is configured).");
    } else {
        tracing::warn!(
            "DNS_LIST_ENCRYPTION_KEY is not set: secrets are stored with v1.plain encoding. \
             Generate a key with `openssl rand -hex 32` for production."
        );
    }

    bootstrap_master_key(
        &db,
        &cipher,
        initial_master_key.as_deref(),
        initial_master_secret.as_deref(),
    )
    .await?;

    let state = AppState::new(db, Arc::new(runtime_config), Arc::new(cipher))?;
    state.master_pin.pin_at_boot(&state.db).await?;
    state.config.trusted_proxies.prime_with_grace();

    state
        .dns_cache
        .hydrate_from_db(&state.db, state.config.max_decompressed_bytes)
        .await?;
    tracing::info!(
        unique_domains = state.dns_cache.unique_cached_domains_count().await,
        "In-memory Last-Known-Good DNS snapshot hydration complete."
    );

    let scheduler_handle = sync::spawn_scheduler_worker(state.clone());
    let retention_handle = retention::spawn_retention_worker(state.clone());

    let shutdown_db = state.db.clone();
    let app = with_http_mount(create_app(state), mount_path.as_deref());
    let addr = config::resolve_bind_addr()?;
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr().unwrap_or(addr);
    tracing::info!("simply_dns_list listening on http://{bound}");

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    scheduler_handle.abort();
    retention_handle.abort();
    let _ = scheduler_handle.await;
    let _ = retention_handle.await;
    shutdown_db.close().await?;
    server?;
    tracing::info!("Graceful shutdown complete.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";

    #[tokio::test]
    async fn encryption_canary_accepts_matching_key_and_rejects_wrong_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = db::connect("sqlite::memory:").await?;
        db::run_migrations(&db).await?;

        let cipher_a = crypto::SecretCipher::from_hex_key(KEY_A)?;
        bootstrap_master_key(&db, &cipher_a, None, None).await?;
        assert!(verify_encryption_key(&db, &cipher_a).await.is_ok());

        let cipher_b = crypto::SecretCipher::from_hex_key(&"f".repeat(64))?;
        assert!(verify_encryption_key(&db, &cipher_b).await.is_err());
        Ok(())
    }
}
