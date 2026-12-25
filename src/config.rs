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
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Failure while loading a value from `<VAR>_FILE` or `/run/secrets/<var>`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SecretFileError(pub String);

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
    /// Returns [`RuntimeConfigError`] if secret-file loading fails or any entry is invalid.
    pub fn from_env() -> Result<Self, RuntimeConfigError> {
        let Some(raw) = get_secret_or_env(TRUSTED_PROXIES_ENV)? else {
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
                Err(InvalidTrustedProxies { entries }.into())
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
    let mapped_v6 = match ip {
        IpAddr::V4(v4) => Some(IpAddr::V6(v4.to_ipv6_mapped())),
        IpAddr::V6(_) => None,
    };
    trusted
        .iter()
        .any(|net| net.contains(&ip) || mapped_v6.is_some_and(|v6| net.contains(&v6)))
}

fn resolve_xff(headers: &axum::http::HeaderMap, trusted: &[IpNet]) -> Option<IpAddr> {
    for header in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(raw) = header.to_str() else {
            return None;
        };
        for hop in raw.rsplit(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Ok(parsed) = hop.parse::<IpAddr>() else {
                return None;
            };
            let normalized = normalize_ip(parsed);
            if !is_trusted(normalized, trusted) {
                return Some(normalized);
            }
        }
    }
    None
}

fn resolve_real_ip(headers: &axum::http::HeaderMap, trusted: &[IpNet]) -> Option<IpAddr> {
    let mut candidate: Option<IpAddr> = None;
    for header in headers.get_all("x-real-ip") {
        let raw = header.to_str().ok()?.trim();
        let parsed = normalize_ip(raw.parse::<IpAddr>().ok()?);
        if is_trusted(parsed, trusted) {
            return None;
        }
        match candidate {
            Some(prev) if prev != parsed => return None,
            Some(_) => {}
            None => candidate = Some(parsed),
        }
    }
    candidate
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

    resolve_xff(headers, trusted)
        .or_else(|| resolve_real_ip(headers, trusted))
        .unwrap_or(peer)
}

/// Invalid startup configuration.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeConfigError {
    /// A secret file could not be loaded safely.
    #[error(transparent)]
    SecretFile(#[from] SecretFileError),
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
    let Some(raw) = get_secret_or_env(name)? else {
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
    let raw = match get_secret_or_env("DNS_LIST_REQUIRE_ENCRYPTION")? {
        Some(value) => Some(value),
        None => get_secret_or_env("REQUIRE_ENCRYPTION_KEY")?,
    };
    match raw.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("false" | "0" | "no") => Ok(false),
        Some("true" | "1" | "yes") => Ok(true),
        Some(_) => Err(RuntimeConfigError::EncryptionFlag),
    }
}

/// Reads the path prefix used when a reverse proxy forwards the original path.
///
/// # Errors
/// Returns an error for unreadable secret files, malformed paths, or paths containing routing syntax.
pub fn http_mount_path() -> Result<Option<String>, std::io::Error> {
    let path = get_secret_or_env("HTTP_MOUNT_PATH").map_err(std::io::Error::other)?;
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

        let allow_private_feed_targets = get_secret_or_env("ALLOW_PRIVATE_FEED_TARGETS")?
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        Ok(Self {
            trusted_proxies,
            signature_max_age_seconds: parse_or_warn(
                "SIGNATURE_MAX_AGE_SECONDS",
                defaults.signature_max_age_seconds,
            )?
            .max(1),
            max_decompressed_bytes: parse_or_warn(
                "MAX_DECOMPRESSED_BYTES",
                defaults.max_decompressed_bytes,
            )?
            .max(1024),
            protected_suffixes: get_secret_or_env("SIMPLY_DNS_PROTECTED_SUFFIXES")?
                .iter()
                .flat_map(|value| value.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()))
                .filter_map(crate::domain::normalize_domain)
                .collect(),
            export_dir: get_secret_or_env("EXPORT_DIR")?.map(Into::into),
            fetch_timeout_seconds: parse_or_warn(
                "FETCH_TIMEOUT_SECONDS",
                defaults.fetch_timeout_seconds,
            )?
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
            )?
            .clamp(1, 86_400),
            require_encryption: require_encryption()?,
            allow_private_feed_targets,
            feed_rate_limit_max_requests: parse_or_warn(
                "FEED_RATE_LIMIT_MAX_REQUESTS",
                defaults.feed_rate_limit_max_requests,
            )?
            .clamp(1, crate::ratelimit::MAX_REQUESTS_PER_SCOPE),
            feed_rate_limit_window_seconds: parse_or_warn(
                "FEED_RATE_LIMIT_WINDOW_SECONDS",
                defaults.feed_rate_limit_window_seconds,
            )?
            .max(1),
            scheduler_tick_seconds: parse_or_warn(
                "SCHEDULER_TICK_SECONDS",
                defaults.scheduler_tick_seconds,
            )?
            .max(1),
        })
    }
}

/// Resolves a secret or configuration value in precedence order:
/// 1. `<VAR>_FILE` (fail-closed if missing, unreadable, invalid UTF-8, oversized, or empty)
/// 2. `/run/secrets/<var_lowercase>` (falls through on `NotFound`, otherwise fail-closed)
/// 3. `<VAR>`
///
/// # Errors
/// Returns [`SecretFileError`] without echoing the raw file path if `<VAR>_FILE` or an existing
/// `/run/secrets/<var_lowercase>` entry cannot be read safely within 64 KiB or is empty.
pub fn get_secret_or_env(var_name: &str) -> Result<Option<String>, SecretFileError> {
    read_secret_or_env_with(
        var_name,
        &env_var_utf8,
        std::path::Path::new("/run/secrets"),
    )
}

fn env_var_utf8(name: &str) -> Result<Option<String>, SecretFileError> {
    std::env::var_os(name)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| SecretFileError(format!("{name} is not valid UTF-8")))
        })
        .transpose()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn open_secret_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    #[cfg(target_arch = "x86_64")]
    const O_NOFOLLOW: i32 = 0x2_0000;
    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW: i32 = 0x8000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x8_0000;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        .open(path)
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn open_secret_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    std::fs::File::open(path)
}

fn read_bounded_secret_file(
    label: &str,
    path: &std::path::Path,
) -> Result<Result<String, std::io::ErrorKind>, SecretFileError> {
    use std::io::Read;

    let file = match open_secret_file(path) {
        Ok(file) => file,
        Err(err) => return Ok(Err(err.kind())),
    };
    let meta = file.metadata().map_err(|err| {
        SecretFileError(format!(
            "{label} secret file metadata could not be inspected ({})",
            err.kind()
        ))
    })?;
    if !meta.is_file() {
        return Err(SecretFileError(format!(
            "{label} secret path is not a regular file"
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            SecretFileError(format!(
                "{label} secret file could not be read ({})",
                err.kind()
            ))
        })?;
    if u64::try_from(buf.len()).is_ok_and(|len| len > MAX_SECRET_FILE_BYTES) {
        return Err(SecretFileError(format!(
            "{label} secret file exceeds maximum size ({MAX_SECRET_FILE_BYTES} bytes)"
        )));
    }
    let content = String::from_utf8(buf)
        .map_err(|_| SecretFileError(format!("{label} secret file is not valid UTF-8")))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(SecretFileError(format!("{label} secret file is empty")));
    }
    Ok(Ok(trimmed.to_owned()))
}

fn read_secret_or_env_with<F>(
    var_name: &str,
    get_env: &F,
    secrets_dir: &std::path::Path,
) -> Result<Option<String>, SecretFileError>
where
    F: Fn(&str) -> Result<Option<String>, SecretFileError>,
{
    let file_var = format!("{var_name}_FILE");
    if let Some(file_path) = get_env(&file_var)? {
        let trimmed = file_path.trim();
        if !trimmed.is_empty() {
            return match read_bounded_secret_file(&file_var, std::path::Path::new(trimmed))? {
                Ok(content) => Ok(Some(content)),
                Err(kind) => Err(SecretFileError(format!(
                    "{file_var} references unreadable secret file ({kind})"
                ))),
            };
        }
    }

    let default_label = format!("/run/secrets/{}", var_name.to_ascii_lowercase());
    let default_path = secrets_dir.join(var_name.to_ascii_lowercase());
    match std::fs::symlink_metadata(&default_path) {
        Ok(_) => match read_bounded_secret_file(&default_label, &default_path)? {
            Ok(content) => return Ok(Some(content)),
            Err(kind) => {
                return Err(SecretFileError(format!(
                    "{default_label} exists or is mounted but could not be read ({kind})"
                )));
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SecretFileError(format!(
                "{default_label} exists or is mounted but could not be inspected ({})",
                err.kind()
            )));
        }
    }

    Ok(get_env(var_name)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

/// Resolves the HTTP listen socket address from `BIND_HOST`/`HOST` and `PORT` (default `0.0.0.0:3005`).
///
/// # Errors
/// Returns [`SecretFileError`] if a referenced secret file cannot be read safely.
pub fn resolve_bind_addr() -> Result<SocketAddr, SecretFileError> {
    let host = match get_secret_or_env("BIND_HOST")? {
        Some(value) => Some(value),
        None => get_secret_or_env("HOST")?,
    };
    let port = get_secret_or_env("PORT")?;
    Ok(parse_bind_addr(host.as_deref(), port.as_deref()))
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

fn parse_or_warn<T: std::str::FromStr + std::fmt::Display>(
    name: &str,
    default: T,
) -> Result<T, SecretFileError> {
    match get_secret_or_env(name)? {
        Some(raw) => Ok(raw.parse::<T>().unwrap_or_else(|_| {
            tracing::warn!(
                "Invalid value for {name} (len {}) — falling back to {default}",
                raw.len()
            );
            default
        })),
        None => Ok(default),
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
        headers.insert(
            "X-Forwarded-For",
            "203.0.113.1, 198.51.100.25, 192.0.2.2".parse()?,
        );
        headers.insert("X-Real-IP", "198.51.100.99".parse()?);

        let from_trusted = resolve_client_ip("127.0.0.1".parse()?, &headers, &nets);
        assert_eq!(from_trusted, "198.51.100.25".parse::<IpAddr>()?);

        let from_untrusted = resolve_client_ip("::ffff:203.0.113.9".parse()?, &headers, &nets);
        assert_eq!(from_untrusted, "203.0.113.9".parse::<IpAddr>()?);
        Ok(())
    }

    #[test]
    fn xff_fails_closed_on_malformed_hop_and_falls_back_to_valid_real_ip() -> TestResult {
        let nets = vec!["127.0.0.1/32".parse::<IpNet>()?, "192.0.2.0/24".parse()?];
        let peer: IpAddr = "127.0.0.1".parse()?;

        // Malformed hop encountered right-to-left aborts XFF without leaking left-hand IP.
        let mut malformed_no_real = axum::http::HeaderMap::new();
        malformed_no_real.insert(
            "X-Forwarded-For",
            "198.51.100.25, not-an-ip, 192.0.2.2".parse()?,
        );
        assert_eq!(
            resolve_client_ip(peer, &malformed_no_real, &nets),
            "127.0.0.1".parse::<IpAddr>()?
        );

        // Aborted XFF falls back to a valid non-trusted X-Real-IP when present.
        let mut malformed_with_real = malformed_no_real.clone();
        malformed_with_real.insert("X-Real-IP", "203.0.113.7".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &malformed_with_real, &nets),
            "203.0.113.7".parse::<IpAddr>()?
        );

        // Absent or empty/whitespace-only XFF falls back to valid X-Real-IP, then peer IP.
        let mut empty_xff_with_real = axum::http::HeaderMap::new();
        empty_xff_with_real.insert("X-Forwarded-For", " , ".parse()?);
        empty_xff_with_real.insert("X-Real-IP", "203.0.113.8".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &empty_xff_with_real, &nets),
            "203.0.113.8".parse::<IpAddr>()?
        );

        let mut empty_xff_empty_real = axum::http::HeaderMap::new();
        empty_xff_empty_real.insert("X-Forwarded-For", "".parse()?);
        empty_xff_empty_real.insert("X-Real-IP", "".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &empty_xff_empty_real, &nets),
            "127.0.0.1".parse::<IpAddr>()?
        );

        // Non-ASCII XFF header encountered right-to-left also fails closed.
        let mut non_ascii_xff = axum::http::HeaderMap::new();
        non_ascii_xff.append("X-Forwarded-For", "198.51.100.25".parse()?);
        non_ascii_xff.append(
            "X-Forwarded-For",
            axum::http::HeaderValue::from_bytes(b"192.0.2.2, \xff")?,
        );
        assert_eq!(
            resolve_client_ip(peer, &non_ascii_xff, &nets),
            "127.0.0.1".parse::<IpAddr>()?
        );

        // Rightmost non-trusted hop wins before any spoofed garbage further left.
        let mut valid_rightmost = axum::http::HeaderMap::new();
        valid_rightmost.append("X-Forwarded-For", "not-an-ip".parse()?);
        valid_rightmost.append("X-Forwarded-For", "198.51.100.44, 192.0.2.3".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &valid_rightmost, &nets),
            "198.51.100.44".parse::<IpAddr>()?
        );
        Ok(())
    }

    #[test]
    fn x_real_ip_requires_single_consistent_valid_non_trusted_ip_and_normalizes_ipv6() -> TestResult
    {
        let nets = vec![
            "::ffff:127.0.0.1/128".parse::<IpNet>()?,
            "127.0.0.1/32".parse()?,
            "192.0.2.0/24".parse()?,
        ];
        let peer: IpAddr = "::ffff:127.0.0.1".parse()?;

        // Trusted-only XFF falls back to valid non-trusted normalized X-Real-IP.
        let mut trusted_xff_valid_real = axum::http::HeaderMap::new();
        trusted_xff_valid_real.insert("X-Forwarded-For", "::ffff:192.0.2.8, 127.0.0.1".parse()?);
        trusted_xff_valid_real.insert("X-Real-IP", "::ffff:198.51.100.10".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &trusted_xff_valid_real, &nets),
            "198.51.100.10".parse::<IpAddr>()?
        );

        // Trusted X-Real-IP is rejected and falls back to normalized peer IP.
        let mut trusted_real = axum::http::HeaderMap::new();
        trusted_real.insert("X-Real-IP", "::ffff:192.0.2.55".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &trusted_real, &nets),
            "127.0.0.1".parse::<IpAddr>()?
        );

        // Conflicting multiple X-Real-IP headers are rejected.
        let mut conflicting_real = axum::http::HeaderMap::new();
        conflicting_real.append("X-Real-IP", "198.51.100.10".parse()?);
        conflicting_real.append("X-Real-IP", "203.0.113.50".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &conflicting_real, &nets),
            "127.0.0.1".parse::<IpAddr>()?
        );

        // Consistent duplicate X-Real-IP headers (even IPv4 + IPv4-mapped IPv6) are accepted.
        let mut consistent_real = axum::http::HeaderMap::new();
        consistent_real.append("X-Real-IP", "198.51.100.10".parse()?);
        consistent_real.append("X-Real-IP", "::ffff:198.51.100.10".parse()?);
        assert_eq!(
            resolve_client_ip(peer, &consistent_real, &nets),
            "198.51.100.10".parse::<IpAddr>()?
        );

        // Unparseable or non-ASCII X-Real-IP headers are rejected.
        let mut invalid_real = axum::http::HeaderMap::new();
        invalid_real.append("X-Real-IP", "198.51.100.10".parse()?);
        invalid_real.append(
            "X-Real-IP",
            axum::http::HeaderValue::from_bytes(b"198.51.100.10\xff")?,
        );
        assert_eq!(
            resolve_client_ip(peer, &invalid_real, &nets),
            "127.0.0.1".parse::<IpAddr>()?
        );

        // IPv4 peer matches an IPv4-mapped IPv6 trusted proxy entry cleanly.
        let mapped_only_nets = vec!["::ffff:192.0.2.0/120".parse::<IpNet>()?];
        let mut mapped_headers = axum::http::HeaderMap::new();
        mapped_headers.insert("X-Real-IP", "203.0.113.77".parse()?);
        assert_eq!(
            resolve_client_ip("192.0.2.15".parse()?, &mapped_headers, &mapped_only_nets),
            "203.0.113.77".parse::<IpAddr>()?
        );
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

    #[test]
    fn secret_file_loading_fails_closed_and_bounds_size() -> TestResult {
        let dir = tempfile::tempdir()?;
        let secrets_dir = dir.path().join("run_secrets");
        std::fs::create_dir(&secrets_dir)?;

        let file_secret = dir.path().join("explicit_secret");
        std::fs::write(&file_secret, "  from-file  \n")?;
        std::fs::write(secrets_dir.join("api_token"), "from-run-secrets\n")?;
        let env_map = std::collections::HashMap::from([
            ("API_TOKEN_FILE", file_secret.to_string_lossy().into_owned()),
            ("API_TOKEN", "from-env".to_owned()),
        ]);
        assert_eq!(
            read_secret_or_env_with("API_TOKEN", &|k| Ok(env_map.get(k).cloned()), &secrets_dir)?,
            Some("from-file".to_owned())
        );

        let missing_path = dir.path().join("missing-private-name");
        let missing_map = std::collections::HashMap::from([
            (
                "API_TOKEN_FILE",
                missing_path.to_string_lossy().into_owned(),
            ),
            ("API_TOKEN", "should-not-fallback".to_owned()),
        ]);
        let err = read_secret_or_env_with(
            "API_TOKEN",
            &|k| Ok(missing_map.get(k).cloned()),
            &secrets_dir,
        )
        .err()
        .ok_or("expected missing _FILE error")?;
        assert!(!err.0.contains("missing-private-name"));
        assert!(err.0.contains("API_TOKEN_FILE"));

        let empty_file = dir.path().join("empty_secret");
        std::fs::write(&empty_file, "  \n\t ")?;
        let empty_map = std::collections::HashMap::from([(
            "API_TOKEN_FILE",
            empty_file.to_string_lossy().into_owned(),
        )]);
        assert!(
            read_secret_or_env_with(
                "API_TOKEN",
                &|k| Ok(empty_map.get(k).cloned()),
                &secrets_dir
            )
            .is_err()
        );

        let oversized_file = dir.path().join("oversized_secret");
        std::fs::write(
            &oversized_file,
            vec![b'a'; usize::try_from(MAX_SECRET_FILE_BYTES + 1)?],
        )?;
        let oversized_map = std::collections::HashMap::from([(
            "API_TOKEN_FILE",
            oversized_file.to_string_lossy().into_owned(),
        )]);
        assert!(
            read_secret_or_env_with(
                "API_TOKEN",
                &|k| Ok(oversized_map.get(k).cloned()),
                &secrets_dir
            )
            .is_err()
        );

        let invalid_utf8_file = dir.path().join("invalid_utf8_secret");
        std::fs::write(&invalid_utf8_file, [0xff, 0xfe])?;
        let utf8_map = std::collections::HashMap::from([(
            "API_TOKEN_FILE",
            invalid_utf8_file.to_string_lossy().into_owned(),
        )]);
        assert!(
            read_secret_or_env_with("API_TOKEN", &|k| Ok(utf8_map.get(k).cloned()), &secrets_dir)
                .is_err()
        );

        // /run/secrets NotFound falls through to env var.
        let empty_secrets = dir.path().join("empty_run_secrets");
        std::fs::create_dir(&empty_secrets)?;
        let fallback_map =
            std::collections::HashMap::from([("API_TOKEN", "  from-env  ".to_owned())]);
        assert_eq!(
            read_secret_or_env_with(
                "API_TOKEN",
                &|k| Ok(fallback_map.get(k).cloned()),
                &empty_secrets
            )?,
            Some("from-env".to_owned())
        );

        // Non-UTF-8 env var fails closed instead of returning None.
        let err = read_secret_or_env_with(
            "API_TOKEN",
            &|k| {
                if k == "API_TOKEN" {
                    Err(SecretFileError(format!("{k} is not valid UTF-8")))
                } else {
                    Ok(None)
                }
            },
            &empty_secrets,
        )
        .err()
        .ok_or("expected non-UTF-8 env error")?;
        assert!(err.0.contains("API_TOKEN"));
        Ok(())
    }

    #[test]
    fn existing_invalid_run_secrets_entries_fail_closed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let fallback_map =
            std::collections::HashMap::from([("API_TOKEN", "  from-env  ".to_owned())]);

        // Existing empty /run/secrets file fails closed instead of falling through.
        let empty_secrets = dir.path().join("empty_run_secrets");
        std::fs::create_dir(&empty_secrets)?;
        std::fs::write(empty_secrets.join("api_token"), "\n")?;
        assert!(
            read_secret_or_env_with(
                "API_TOKEN",
                &|k| Ok(fallback_map.get(k).cloned()),
                &empty_secrets
            )
            .is_err()
        );
        // Existing directory at /run/secrets/<var> fails closed.
        let dir_secrets = dir.path().join("dir_run_secrets");
        std::fs::create_dir_all(dir_secrets.join("api_token"))?;
        assert!(
            read_secret_or_env_with(
                "API_TOKEN",
                &|k| Ok(fallback_map.get(k).cloned()),
                &dir_secrets
            )
            .is_err()
        );
        // Broken symlink and valid symlink at /run/secrets/<var> or via _FILE fail closed (O_NOFOLLOW).
        #[cfg(unix)]
        {
            let link_secrets = dir.path().join("link_run_secrets");
            std::fs::create_dir(&link_secrets)?;
            std::os::unix::fs::symlink(
                dir.path().join("does-not-exist"),
                link_secrets.join("api_token"),
            )?;
            assert!(
                read_secret_or_env_with(
                    "API_TOKEN",
                    &|k| Ok(fallback_map.get(k).cloned()),
                    &link_secrets
                )
                .is_err()
            );

            let target_file = dir.path().join("real_secret");
            std::fs::write(&target_file, "secret-value\n")?;
            let valid_link_secrets = dir.path().join("valid_link_run_secrets");
            std::fs::create_dir(&valid_link_secrets)?;
            let symlink_path = valid_link_secrets.join("api_token");
            std::os::unix::fs::symlink(&target_file, &symlink_path)?;
            assert!(
                read_secret_or_env_with(
                    "API_TOKEN",
                    &|k| Ok(fallback_map.get(k).cloned()),
                    &valid_link_secrets
                )
                .is_err()
            );
            let file_link_map = std::collections::HashMap::from([(
                "API_TOKEN_FILE",
                symlink_path.to_string_lossy().into_owned(),
            )]);
            assert!(
                read_secret_or_env_with(
                    "API_TOKEN",
                    &|k| Ok(file_link_map.get(k).cloned()),
                    &dir.path().join("absent_run_secrets")
                )
                .is_err()
            );
        }
        Ok(())
    }
}
