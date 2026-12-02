//! Shared application state threaded through Axum handlers and background workers.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::cache::DnsCache;
use crate::config::RuntimeConfig;
use crate::crypto::SecretCipher;
use crate::dns_cache::DnsResolver;
use crate::error::AppError;
use crate::master::MasterPin;
use crate::ratelimit::RateLimiter;
use crate::replay::ReplayGuard;
use crate::sync::FeedResolver;

/// Refcounted global application state.
#[derive(Clone)]
pub struct AppState {
    /// `SeaORM` database pool.
    pub db: DatabaseConnection,
    /// Immutable runtime configuration.
    pub config: Arc<RuntimeConfig>,
    /// Cipher sealing and opening `api_keys.signing_secret_encrypted`.
    pub cipher: Arc<SecretCipher>,
    /// Single-use anti-replay tracker for `CANONICAL_V1` signatures.
    pub replay_guard: Arc<ReplayGuard>,
    /// Boot-pinned Master API key UUID.
    pub master_pin: Arc<MasterPin>,
    /// In-memory Last-Known-Good DNS snapshot and rendered endpoint cache.
    pub dns_cache: DnsCache,
    /// Per-IP burst rate limiter for `/feed/v1/*`.
    pub rate_limiter: Arc<RateLimiter>,
    /// Shared DNS resolver for `TRUSTED_PROXIES` and `bound_ips` hostnames.
    pub dns_resolver: DnsResolver,
    /// Outbound HTTP client configured with `redirect::Policy::none()` for SSRF-safe hop checks.
    pub(crate) http_client: reqwest::Client,
    feed_hosts: Arc<Mutex<HashMap<String, Weak<Semaphore>>>>,
    pub(crate) source_refreshes: Arc<Refreshes>,
    pub(crate) exclusion_refreshes: Arc<Refreshes>,
    pub(crate) exclusion_source_refreshes: Arc<Refreshes>,
    pub(crate) group_refreshes: Arc<Refreshes>,
    pub(crate) group_count_update: Arc<tokio::sync::Mutex<()>>,
    pub(crate) group_schedule_update: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    /// Builds [`AppState`] from an initialized database connection, config, and secret cipher.
    ///
    /// # Errors
    /// Returns an error if the outbound HTTP client cannot be initialized.
    pub fn new(
        db: DatabaseConnection,
        config: Arc<RuntimeConfig>,
        cipher: Arc<SecretCipher>,
    ) -> Result<Self, reqwest::Error> {
        let replay_guard = Arc::new(ReplayGuard::new(config.signature_replay_window()));
        let rate_limiter = Arc::new(RateLimiter::new(
            config.feed_rate_limit_max_requests,
            config.feed_rate_limit_window_seconds,
        ));
        let dns_resolver = config.trusted_proxies.dns_resolver();
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(config.fetch_timeout_seconds.min(10)))
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .user_agent(concat!("simply_dns_list/", env!("CARGO_PKG_VERSION")))
            .no_proxy()
            .dns_resolver(FeedResolver {
                allow_private: config.allow_private_feed_targets,
            })
            .build()?;

        let dns_cache =
            DnsCache::with_settings(config.protected_suffixes.clone(), config.export_dir.clone());
        Ok(Self {
            db,
            config,
            cipher,
            replay_guard,
            master_pin: Arc::new(MasterPin::new()),
            dns_cache,
            rate_limiter,
            dns_resolver,
            http_client,
            feed_hosts: Arc::default(),
            source_refreshes: Arc::default(),
            exclusion_refreshes: Arc::default(),
            exclusion_source_refreshes: Arc::default(),
            group_refreshes: Arc::default(),
            group_count_update: Arc::default(),
            group_schedule_update: Arc::default(),
        })
    }

    pub(crate) fn feed_host_permits(&self, host: &str) -> Arc<Semaphore> {
        let mut hosts = self
            .feed_hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(semaphore) = hosts.get(host).and_then(Weak::upgrade) {
            return semaphore;
        }
        hosts.retain(|_, permits| permits.strong_count() > 0);
        let permits = Arc::new(Semaphore::new(4));
        hosts.insert(host.to_owned(), Arc::downgrade(&permits));
        permits
    }

    /// Test helper returning [`AppState`] with a pre-pinned Master UUID and hydrated cache flag.
    #[must_use]
    pub fn with_pinned_master(mut self, master_key_id: uuid::Uuid) -> Self {
        self.master_pin = Arc::new(MasterPin::pinned_to(master_key_id));
        self.dns_cache.mark_hydrated();
        self
    }
}

/// Reserves a resource until its refresh or conflicting edit completes.
#[derive(Default)]
pub(crate) struct Refreshes(Mutex<HashSet<Uuid>>);

impl Refreshes {
    pub(crate) fn claim(&self, id: Uuid) -> Result<RefreshGuard<'_>, AppError> {
        let mut running = self.0.lock().map_err(|_| AppError::Internal)?;
        if !running.insert(id) {
            return Err(AppError::Conflict(
                "A refresh or edit is already in progress".to_owned(),
            ));
        }
        Ok(RefreshGuard {
            refreshes: self,
            id,
        })
    }
}

pub(crate) struct RefreshGuard<'a> {
    refreshes: &'a Refreshes,
    id: Uuid,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut running) = self.refreshes.0.lock() {
            running.remove(&self.id);
        }
    }
}
