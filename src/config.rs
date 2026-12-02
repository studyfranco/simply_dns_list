//! Runtime environment configuration, secret file loading (`_FILE` -> `/run/secrets` -> env),
//! and `TRUSTED_PROXIES` client IP resolution.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;

use crate::dns_cache::{DnsResolver, hostname_rejection, normalize_ip};

/// Default listen address (`0.0.0.0`).
pub const DEFAULT_BIND_HOST: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
/// Default listen port (`3005`).
pub const DEFAULT_BIND_PORT: u16 = 3005;
/// Default SQLite database URL.
pub const DEFAULT_DATABASE_URL: &str = "sqlite://data/simply_dns_list.db?mode=rwc";
/// Default `CANONICAL_V1` timestamp skew window (`300` seconds).
pub const DEFAULT_SIGNATURE_MAX_AGE_SECONDS: i64 = 300;
/// Default maximum decompressed feed payload size (`67_108_864` bytes, 64 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 67_108_864;
/// Default outbound HTTP timeout (`30` seconds).
pub const DEFAULT_FETCH_TIMEOUT_SECONDS: u64 = 30;
/// Default `sync_logs` retention window (`30` days).
pub const DEFAULT_SYNC_LOG_RETENTION_DAYS: i64 = 30;
/// Default `audit_logs` retention window (`90` days).
pub const DEFAULT_AUDIT_LOG_RETENTION_DAYS: i64 = 90;
/// Longest supported log retention window (100 years).
pub const MAX_LOG_RETENTION_DAYS: i64 = 36_500;
/// Default time between retention sweeps.
pub const DEFAULT_RETENTION_SWEEP_SECONDS: u64 = 3600;
/// Default public feed burst request limit (`15` requests).
pub const DEFAULT_FEED_RATE_LIMIT_MAX_REQUESTS: u32 = 15;
/// Default public feed rate-limit window (`120` seconds).
pub const DEFAULT_FEED_RATE_LIMIT_WINDOW_SECONDS: u64 = 120;
/// Default background scheduler check cadence (`15` seconds).
pub const DEFAULT_SCHEDULER_TICK_SECONDS: u64 = 15;

/// Environment variable name for the trusted-proxy list.
pub const TRUSTED_PROXIES_ENV: &str = "TRUSTED_PROXIES";

/// Required width of `INITIAL_MASTER_KEY` and `INITIAL_MASTER_SECRET` in hex characters.
pub const INITIAL_MASTER_KEY_HEX_LEN: usize = 64;

const BOOT_GRACE_PERIOD: Duration = Duration::from_secs(60);

/// One entry in `TRUSTED_PROXIES`: a literal network or a DNS hostname.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyMatcher {
    /// Fixed IPv4/IPv6 address or CIDR block.
    Network(IpNet),
    /// Hostname resolved dynamically via [`DnsResolver`].
    Hostname(String),
}

impl std::fmt::Display for ProxyMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(net) => write!(f, "{net}"),
            Self::Hostname(host) => write!(f, "{host}"),
        }
    }
}

/// Syntactically invalid `TRUSTED_PROXIES` entry reported at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidProxyEntry {
    /// Raw entry string.
    pub entry: String,
    /// Human-readable rejection reason.
    pub reason: &'static str,
}

/// Fatal startup error when `TRUSTED_PROXIES` contains malformed entries.
#[derive(Debug, thiserror::Error)]
#[error(
    "{} invalid {TRUSTED_PROXIES_ENV} entr{}: {}",
    entries.len(),
    if entries.len() == 1 { "y" } else { "ies" },
    entries.iter().map(|e| format!("{:?} ({})", e.entry, e.reason)).collect::<Vec<_>>().join("; ")
)]
pub struct InvalidTrustedProxies {
    /// Every syntactically invalid entry encountered.
    pub entries: Vec<InvalidProxyEntry>,
}

/// Configured reverse proxies permitted to supply `X-Forwarded-For` / `X-Real-IP`.
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies {
    matchers: Arc<Vec<ProxyMatcher>>,
    networks: Arc<Vec<IpNet>>,
    hostnames: Arc<Vec<String>>,
    dns: DnsResolver,
}

impl TrustedProxies {
    /// Constructs [`TrustedProxies`] from parsed [`ProxyMatcher`] items.
    #[must_use]
    pub fn new(matchers: Vec<ProxyMatcher>) -> Self {
        let networks = matchers
            .iter()
            .filter_map(|m| match m {
                ProxyMatcher::Network(net) => Some(*net),
                ProxyMatcher::Hostname(_) => None,
            })
            .collect();
        let hostnames = matchers
            .iter()
            .filter_map(|m| match m {
                ProxyMatcher::Hostname(name) => Some(name.clone()),
                ProxyMatcher::Network(_) => None,
            })
            .collect();
        Self {
            matchers: Arc::new(matchers),
            networks: Arc::new(networks),
            hostnames: Arc::new(hostnames),
            dns: DnsResolver::new(),
        }
    }

    /// Returns the shared [`DnsResolver`] backing this proxy list.
    #[must_use]
    pub fn dns_resolver(&self) -> DnsResolver {
        self.dns.clone()
    }

    /// Parses `TRUSTED_PROXIES` from the environment (or secret file).
    ///
    /// # Errors
    /// Returns [`InvalidTrustedProxies`] if any entry is syntactically invalid.
    pub fn from_env() -> Result<Self, InvalidTrustedProxies> {
        let Some(raw) = get_secret_or_env(TRUSTED_PROXIES_ENV) else {
            return Ok(Self::default());
        };
        match parse_trusted_proxies(&raw) {
            Ok(matchers) => Ok(Self::new(matchers)),
            Err(entries) => {
                for invalid in &entries {
                    tracing::error!(
                        "FATAL: {} entry '{}' is not a valid IP, CIDR, or hostname ({}).",
                        TRUSTED_PROXIES_ENV,
                        invalid.entry,
                        invalid.reason
                    );
                }
                Err(InvalidTrustedProxies { entries })
            }
        }
    }

    /// Returns `true` if no trusted proxies are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }

    /// Returns the configured matchers for settings introspection and logging.
    #[must_use]
    pub fn matchers(&self) -> &[ProxyMatcher] {
        &self.matchers
    }

    /// Resolves all configured networks and hostnames into a flat `IpNet` list.
    pub async fn resolved(&self) -> Arc<Vec<IpNet>> {
        if self.hostnames.is_empty() {
            return Arc::clone(&self.networks);
        }
        let mut merged = (*self.networks).clone();
        for name in self.hostnames.iter() {
            merged.extend(self.dns.resolve(name).await);
        }
        Arc::new(merged)
    }

    /// Primes hostname entries once, returning any names that failed initial resolution.
    pub async fn prime(&self) -> Vec<String> {
        let mut failed = Vec::new();
        for name in self.hostnames.iter() {
            if self.dns.force_resolve(name).await.is_empty() {
                failed.push(name.clone());
            }
        }
        failed
    }

    /// Spawns non-blocking startup resolution with a 60-second retry grace window.
    pub fn prime_with_grace(&self) {
        let proxies = self.clone();
        tokio::spawn(async move {
            let failed = proxies.prime().await;
            if failed.is_empty() {
                return;
            }
            tracing::error!(
                "{} hostname entries did not resolve at startup: {:?}; retrying in {}s.",
                TRUSTED_PROXIES_ENV,
                failed,
                BOOT_GRACE_PERIOD.as_secs()
            );
            tokio::time::sleep(BOOT_GRACE_PERIOD).await;
            let still_failing = proxies.prime().await;
            if still_failing.is_empty() {
                tracing::info!(
                    "All {} hostname entries resolved after grace period.",
                    TRUSTED_PROXIES_ENV
                );
            } else {
                tracing::error!(
                    "{} hostname entries still unresolvable: {:?}.",
                    TRUSTED_PROXIES_ENV,
                    still_failing
                );
            }
        });
    }
}

/// Parses a comma-separated `TRUSTED_PROXIES` specification.
///
/// # Errors
/// Returns every syntactically invalid entry encountered.
pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<ProxyMatcher>, Vec<InvalidProxyEntry>> {
    let mut matchers = Vec::new();
    let mut invalid = Vec::new();

    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        if let Ok(net) = entry.parse::<IpNet>() {
            matchers.push(ProxyMatcher::Network(net));
        } else if let Ok(addr) = entry.parse::<IpAddr>() {
            matchers.push(ProxyMatcher::Network(IpNet::from(addr)));
        } else {
            match hostname_rejection(entry) {
                None => matchers.push(ProxyMatcher::Hostname(entry.to_owned())),
                Some(reason) => invalid.push(InvalidProxyEntry {
                    entry: entry.to_owned(),
                    reason,
                }),
            }
        }
    }

    if invalid.is_empty() {
        Ok(matchers)
    } else {
        Err(invalid)
    }
}

fn is_trusted(ip: IpAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|net| net.contains(&ip))
}

/// Resolves the effective client IP from `peer` and forwarding headers when `peer` is trusted.
#[must_use]
pub fn resolve_client_ip(
    peer: IpAddr,
    headers: &axum::http::HeaderMap,
    trusted: &[IpNet],
) -> IpAddr {
    let peer = normalize_ip(peer);
    if !is_trusted(peer, trusted) {
        return peer;
    }

    let hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|forwarded| forwarded.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .map(normalize_ip)
        .collect();
    if let Some(client) = hops.into_iter().rev().find(|ip| !is_trusted(*ip, trusted)) {
        return client;
    }

    if let Some(real_ip) = headers
        .get("X-Real-IP")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .and_then(|s| s.parse::<IpAddr>().ok())
    {
        return normalize_ip(real_ip);
    }

    peer
}

/// Invalid startup configuration.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeConfigError {
    /// A proxy entry failed validation.
    #[error(transparent)]
    TrustedProxies(#[from] InvalidTrustedProxies),
    /// A log retention window is outside its supported range.
    #[error("{0} must be an integer from 0 to {MAX_LOG_RETENTION_DAYS} days")]
    RetentionDays(&'static str),
    /// The production encryption flag was malformed.
    #[error("DNS_LIST_REQUIRE_ENCRYPTION must be true or false")]
    EncryptionFlag,
}

fn retention_days(name: &'static str, default: i64) -> Result<i64, RuntimeConfigError> {
    let Some(raw) = get_secret_or_env(name) else {
        return Ok(default);
    };
    parse_retention_days(name, &raw)
}

fn parse_retention_days(name: &'static str, raw: &str) -> Result<i64, RuntimeConfigError> {
    raw.parse::<i64>()
        .ok()
        .filter(|days| (0..=MAX_LOG_RETENTION_DAYS).contains(days))
        .ok_or(RuntimeConfigError::RetentionDays(name))
}

fn require_encryption() -> Result<bool, RuntimeConfigError> {
    match get_secret_or_env("DNS_LIST_REQUIRE_ENCRYPTION")
        .or_else(|| get_secret_or_env("REQUIRE_ENCRYPTION_KEY"))
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("false" | "0" | "no") => Ok(false),
        Some("true" | "1" | "yes") => Ok(true),
        Some(_) => Err(RuntimeConfigError::EncryptionFlag),
    }
}

/// Reads the path prefix used when a reverse proxy forwards the original path.
///
/// # Errors
/// Returns an error for malformed paths or paths containing routing syntax.
pub fn http_mount_path() -> Result<Option<String>, std::io::Error> {
    let path = get_secret_or_env("HTTP_MOUNT_PATH");
    match path.as_deref() {
        None | Some("/") => Ok(None),
        Some(path) if valid_mount_path(path) => Ok(Some(path.to_owned())),
        Some(_) => Err(std::io::Error::other(
            "HTTP_MOUNT_PATH must start with / and contain non-empty ASCII path segments",
        )),
    }
}

fn valid_mount_path(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|path| {
        path.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    })
}

/// Immutable runtime configuration shared across handlers, scheduler, and retention tasks.
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// Trusted reverse proxies permitted to forward client IPs.
    pub trusted_proxies: TrustedProxies,
    /// Maximum allowed clock skew for signed `/api/*` requests (`SIGNATURE_MAX_AGE_SECONDS`).
    pub signature_max_age_seconds: i64,
    /// Maximum decompressed feed size in bytes (`MAX_DECOMPRESSED_BYTES`).
    pub max_decompressed_bytes: u64,
    /// Additional public or shared suffix apexes to drop from compiled feeds.
    pub protected_suffixes: std::collections::BTreeSet<String>,
    /// Optional directory for atomic local Squid-family exports (`EXPORT_DIR`).
    pub export_dir: Option<std::path::PathBuf>,
    /// Total outbound HTTP fetch timeout in seconds (`FETCH_TIMEOUT_SECONDS`).
    pub fetch_timeout_seconds: u64,
    /// `sync_logs` retention horizon in days (`SYNC_LOG_RETENTION_DAYS`, `0` disables purge).
    pub sync_log_retention_days: i64,
    /// `audit_logs` retention horizon in days (`AUDIT_LOG_RETENTION_DAYS`, `0` disables purge).
    pub audit_log_retention_days: i64,
    /// Interval between log retention passes.
    pub retention_sweep_seconds: u64,
    /// Refuse startup without an at-rest encryption key.
    pub require_encryption: bool,
    /// Test-only opt-in allowing loopback/private feed URLs (`ALLOW_PRIVATE_FEED_TARGETS`).
    pub allow_private_feed_targets: bool,
    /// Maximum public feed requests per IP inside the rate-limit window (`FEED_RATE_LIMIT_MAX_REQUESTS`).
    pub feed_rate_limit_max_requests: u32,
    /// Public feed rate-limit window in seconds (`FEED_RATE_LIMIT_WINDOW_SECONDS`).
    pub feed_rate_limit_window_seconds: u64,
    /// Background scheduler tick cadence in seconds (`SCHEDULER_TICK_SECONDS`).
    pub scheduler_tick_seconds: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: TrustedProxies::default(),
            signature_max_age_seconds: DEFAULT_SIGNATURE_MAX_AGE_SECONDS,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            fetch_timeout_seconds: DEFAULT_FETCH_TIMEOUT_SECONDS,
            protected_suffixes: std::collections::BTreeSet::new(),
            export_dir: None,
            sync_log_retention_days: DEFAULT_SYNC_LOG_RETENTION_DAYS,
            audit_log_retention_days: DEFAULT_AUDIT_LOG_RETENTION_DAYS,
            retention_sweep_seconds: DEFAULT_RETENTION_SWEEP_SECONDS,
            require_encryption: false,
            allow_private_feed_targets: false,
            feed_rate_limit_max_requests: DEFAULT_FEED_RATE_LIMIT_MAX_REQUESTS,
            feed_rate_limit_window_seconds: DEFAULT_FEED_RATE_LIMIT_WINDOW_SECONDS,
            scheduler_tick_seconds: DEFAULT_SCHEDULER_TICK_SECONDS,
        }
    }
}

impl RuntimeConfig {
    pub(crate) fn signature_replay_window(&self) -> std::time::Duration {
        let skew = u64::try_from(self.signature_max_age_seconds.max(0)).unwrap_or(0);
        // Both ends of the timestamp interval are inclusive, including the final whole second.
        std::time::Duration::from_secs(2 * skew + 1)
    }

    /// Loads [`RuntimeConfig`] from environment variables and Docker secret files.
    ///
    /// # Errors
    /// Returns [`RuntimeConfigError`] for invalid proxy, encryption or retention settings.
    pub fn from_env() -> Result<Self, RuntimeConfigError> {
        let defaults = Self::default();
        let trusted_proxies = TrustedProxies::from_env()?;

        let allow_private_feed_targets = get_secret_or_env("ALLOW_PRIVATE_FEED_TARGETS")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        Ok(Self {
            trusted_proxies,
            signature_max_age_seconds: parse_or_warn(
                "SIGNATURE_MAX_AGE_SECONDS",
                defaults.signature_max_age_seconds,
            )
            .max(1),
            max_decompressed_bytes: parse_or_warn(
                "MAX_DECOMPRESSED_BYTES",
                defaults.max_decompressed_bytes,
            )
            .max(1024),
            protected_suffixes: get_secret_or_env("SIMPLY_DNS_PROTECTED_SUFFIXES")
                .iter()
                .flat_map(|value| value.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()))
                .filter_map(crate::domain::normalize_domain)
                .collect(),
            export_dir: get_secret_or_env("EXPORT_DIR").map(Into::into),
            fetch_timeout_seconds: parse_or_warn(
                "FETCH_TIMEOUT_SECONDS",
                defaults.fetch_timeout_seconds,
            )
            .max(1),
            sync_log_retention_days: retention_days(
                "SYNC_LOG_RETENTION_DAYS",
                defaults.sync_log_retention_days,
            )?,
            audit_log_retention_days: retention_days(
                "AUDIT_LOG_RETENTION_DAYS",
                defaults.audit_log_retention_days,
            )?,
            retention_sweep_seconds: parse_or_warn(
                "RETENTION_SWEEP_SECONDS",
                defaults.retention_sweep_seconds,
            )
            .clamp(1, 86_400),
            require_encryption: require_encryption()?,
            allow_private_feed_targets,
            feed_rate_limit_max_requests: parse_or_warn(
                "FEED_RATE_LIMIT_MAX_REQUESTS",
                defaults.feed_rate_limit_max_requests,
            )
            .clamp(1, crate::ratelimit::MAX_REQUESTS_PER_SCOPE),
            feed_rate_limit_window_seconds: parse_or_warn(
                "FEED_RATE_LIMIT_WINDOW_SECONDS",
                defaults.feed_rate_limit_window_seconds,
            )
            .max(1),
            scheduler_tick_seconds: parse_or_warn(
                "SCHEDULER_TICK_SECONDS",
                defaults.scheduler_tick_seconds,
            )
            .max(1),
        })
    }
}

/// Resolves a secret or configuration value in precedence order:
/// 1. `<VAR>_FILE`
/// 2. `/run/secrets/<var_lowercase>`
/// 3. `<VAR>`
#[must_use]
pub fn get_secret_or_env(var_name: &str) -> Option<String> {
    if let Ok(file_path) = std::env::var(format!("{var_name}_FILE")) {
        let trimmed = file_path.trim();
        if !trimmed.is_empty()
            && let Ok(content) = std::fs::read_to_string(trimmed)
        {
            let trimmed_content = content.trim().to_owned();
            if !trimmed_content.is_empty() {
                return Some(trimmed_content);
            }
        }
    }

    let default_path = format!("/run/secrets/{}", var_name.to_ascii_lowercase());
    if let Ok(content) = std::fs::read_to_string(&default_path) {
        let trimmed_content = content.trim().to_owned();
        if !trimmed_content.is_empty() {
            return Some(trimmed_content);
        }
    }

    std::env::var(var_name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Resolves the HTTP listen socket address from `BIND_HOST`/`HOST` and `PORT` (default `0.0.0.0:3005`).
#[must_use]
pub fn resolve_bind_addr() -> SocketAddr {
    let host = get_secret_or_env("BIND_HOST").or_else(|| get_secret_or_env("HOST"));
    let port = get_secret_or_env("PORT");
    parse_bind_addr(host.as_deref(), port.as_deref())
}

/// Parses optional `host` and `port` strings with safe fallback to `0.0.0.0:3005`.
#[must_use]
pub fn parse_bind_addr(host: Option<&str>, port: Option<&str>) -> SocketAddr {
    let ip = match host.map(str::trim).filter(|h| !h.is_empty()) {
        Some(raw) => raw.parse::<IpAddr>().unwrap_or_else(|_| {
            tracing::warn!("Invalid bind host {raw:?} — falling back to {DEFAULT_BIND_HOST}");
            DEFAULT_BIND_HOST
        }),
        None => DEFAULT_BIND_HOST,
    };
    let port = match port.map(str::trim).filter(|p| !p.is_empty()) {
        Some(raw) => raw.parse::<u16>().unwrap_or_else(|_| {
            tracing::warn!("Invalid PORT {raw:?} — falling back to {DEFAULT_BIND_PORT}");
            DEFAULT_BIND_PORT
        }),
        None => DEFAULT_BIND_PORT,
    };
    SocketAddr::new(ip, port)
}

/// Validation failure for `INITIAL_MASTER_KEY` or `INITIAL_MASTER_SECRET`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InitialMasterKeyError {
    /// Value was empty after trimming.
    #[error(
        "{0} is set but empty; unset it to generate randomly or supply {INITIAL_MASTER_KEY_HEX_LEN} hex chars."
    )]
    Empty(&'static str),
    /// Value had wrong character length.
    #[error("{0} must be {INITIAL_MASTER_KEY_HEX_LEN} hex characters; got {1}.")]
    BadLength(&'static str, usize),
    /// Value contained non-hexadecimal characters.
    #[error("{0} must be hexadecimal; found {1:?} at index {2}.")]
    NonHex(&'static str, char, usize),
}

/// Validates an optional 64-hex bootstrap credential (`INITIAL_MASTER_KEY` or `INITIAL_MASTER_SECRET`).
///
/// # Errors
/// Returns [`InitialMasterKeyError`] if set to an invalid value.
pub fn validate_bootstrap_hex_secret(
    var_name: &'static str,
    raw: Option<&str>,
) -> Result<Option<String>, InitialMasterKeyError> {
    let Some(raw) = raw else { return Ok(None) };
    let candidate = raw.trim();
    if candidate.is_empty() {
        return Err(InitialMasterKeyError::Empty(var_name));
    }
    if let Some((idx, ch)) = candidate
        .char_indices()
        .find(|(_, c)| !c.is_ascii_hexdigit())
    {
        return Err(InitialMasterKeyError::NonHex(var_name, ch, idx));
    }
    let width = candidate.chars().count();
    if width != INITIAL_MASTER_KEY_HEX_LEN {
        return Err(InitialMasterKeyError::BadLength(var_name, width));
    }
    Ok(Some(candidate.to_owned()))
}

fn parse_or_warn<T: std::str::FromStr + std::fmt::Display>(name: &str, default: T) -> T {
    match get_secret_or_env(name) {
        Some(raw) => raw.parse::<T>().unwrap_or_else(|_| {
            tracing::warn!("Invalid value for {name}: {raw:?} — falling back to {default}");
            default
        }),
        None => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn default_port_is_3005_and_validates_bootstrap_hex() -> TestResult {
        let addr = parse_bind_addr(None, None);
        assert_eq!(addr.port(), 3005);

        let valid = "a".repeat(64);
        assert_eq!(
            validate_bootstrap_hex_secret("INITIAL_MASTER_KEY", Some(&valid))?,
            Some(valid)
        );
        assert!(validate_bootstrap_hex_secret("INITIAL_MASTER_KEY", Some("short")).is_err());
        Ok(())
    }

    #[test]
    fn resolves_forwarded_client_ip_only_from_trusted_proxy() -> TestResult {
        let matchers = parse_trusted_proxies("127.0.0.1, 192.0.2.0/24")
            .map_err(|errors| format!("invalid test proxies: {errors:?}"))?;
        let nets: Vec<IpNet> = matchers
            .into_iter()
            .filter_map(|m| match m {
                ProxyMatcher::Network(n) => Some(n),
                ProxyMatcher::Hostname(_) => None,
            })
            .collect();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("X-Forwarded-For", "198.51.100.25, 192.0.2.2".parse()?);

        let from_trusted = resolve_client_ip("127.0.0.1".parse()?, &headers, &nets);
        assert_eq!(from_trusted, "198.51.100.25".parse::<IpAddr>()?);

        let from_untrusted = resolve_client_ip("203.0.113.9".parse()?, &headers, &nets);
        assert_eq!(from_untrusted, "203.0.113.9".parse::<IpAddr>()?);
        Ok(())
    }

    #[test]
    fn retention_config_accepts_only_supported_day_counts() -> TestResult {
        for (raw, expected) in [("0", 0), ("36500", MAX_LOG_RETENTION_DAYS)] {
            assert_eq!(
                parse_retention_days("SYNC_LOG_RETENTION_DAYS", raw)?,
                expected
            );
        }
        for raw in ["-1", "36501", "9223372036854775807", "unbounded"] {
            assert!(parse_retention_days("SYNC_LOG_RETENTION_DAYS", raw).is_err());
        }
        Ok(())
    }

    #[test]
    fn web_mount_requires_literal_non_empty_path_segments() {
        assert!(valid_mount_path("/dns/feeds_1"));
        for raw in [
            "",
            "/",
            "/dns/",
            "/double//slash",
            "/{capture}",
            "/a/../b",
            "/dns?query",
        ] {
            assert!(!valid_mount_path(raw), "{raw}");
        }
    }
}
