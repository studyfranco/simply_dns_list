//! Shared positive/negative-TTL DNS resolver for `TRUSTED_PROXIES` and `bound_ips` hostnames.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tokio::sync::RwLock;

/// Reuse TTL for successful hostname resolutions.
pub const POSITIVE_TTL: Duration = Duration::from_secs(30);

/// Negative-cache TTL for failed hostname resolutions.
pub const NEGATIVE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct HostnameState {
    addresses: Vec<IpNet>,
    attempted_at: Instant,
    resolved: bool,
}

impl HostnameState {
    fn is_fresh(&self, positive: Duration, negative: Duration) -> bool {
        let ttl = if self.resolved { positive } else { negative };
        self.attempted_at.elapsed() < ttl
    }
}

impl std::fmt::Debug for HostnameState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hostname state>")
    }
}

/// Shared DNS resolver caching hostname lookups across `TRUSTED_PROXIES` and `bound_ips`.
#[derive(Clone, Debug)]
pub struct DnsResolver {
    positive_ttl: Duration,
    negative_ttl: Duration,
    cache: Arc<RwLock<HashMap<String, HostnameState>>>,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self {
            positive_ttl: POSITIVE_TTL,
            negative_ttl: NEGATIVE_TTL,
            cache: Arc::default(),
        }
    }
}

impl DnsResolver {
    /// Creates a new [`DnsResolver`] with default positive and negative TTLs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`DnsResolver`] with custom TTLs for deterministic testing.
    #[cfg(test)]
    #[must_use]
    pub fn with_ttls(positive: Duration, negative: Duration) -> Self {
        Self {
            positive_ttl: positive,
            negative_ttl: negative,
            cache: Arc::default(),
        }
    }

    /// Resolves `hostname` using the shared TTL cache, returning an empty vector on failure.
    pub async fn resolve(&self, hostname: &str) -> Vec<IpNet> {
        {
            let cache = self.cache.read().await;
            if let Some(state) = cache.get(hostname)
                && state.is_fresh(self.positive_ttl, self.negative_ttl)
            {
                return state.addresses.clone();
            }
        }

        let mut cache = self.cache.write().await;
        if let Some(state) = cache.get(hostname)
            && state.is_fresh(self.positive_ttl, self.negative_ttl)
        {
            return state.addresses.clone();
        }
        Self::refresh_locked(&mut cache, hostname).await
    }

    /// Unconditionally re-resolves `hostname`, bypassing any cached entry.
    pub async fn force_resolve(&self, hostname: &str) -> Vec<IpNet> {
        let mut cache = self.cache.write().await;
        Self::refresh_locked(&mut cache, hostname).await
    }

    async fn refresh_locked(
        cache: &mut HashMap<String, HostnameState>,
        hostname: &str,
    ) -> Vec<IpNet> {
        let addresses = lookup_hostname(hostname).await;
        let resolved = !addresses.is_empty();
        cache.insert(
            hostname.to_owned(),
            HostnameState {
                addresses: addresses.clone(),
                attempted_at: Instant::now(),
                resolved,
            },
        );
        addresses
    }
}

async fn lookup_hostname(hostname: &str) -> Vec<IpNet> {
    match tokio::net::lookup_host((hostname, 0u16)).await {
        Ok(addrs) => {
            let networks: Vec<IpNet> = addrs
                .map(|addr| IpNet::from(normalize_ip(addr.ip())))
                .collect();
            if networks.is_empty() {
                tracing::warn!(
                    "Hostname {hostname:?} resolved to no addresses; failing closed until resolved."
                );
            }
            networks
        }
        Err(e) => {
            tracing::warn!(
                "Could not resolve hostname {hostname:?}: {e}; failing closed until resolved."
            );
            Vec::new()
        }
    }
}

/// Converts IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) to canonical IPv4 form.
#[must_use]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Validates syntactic hostname shape for `TRUSTED_PROXIES` and `bound_ips`.
///
/// Returns `Some(reason)` when `entry` cannot be a valid hostname (including near-miss CIDRs or
/// malformed IPv4 literals), or `None` when syntactically valid.
#[must_use]
pub fn hostname_rejection(entry: &str) -> Option<&'static str> {
    if entry.is_empty() {
        return Some("empty");
    }
    if entry.len() > 253 {
        return Some("longer than the 253-character limit on a DNS name");
    }
    if entry.contains('/') || entry.contains(':') {
        return Some(
            "contains '/' or ':', which appear only in CIDR and IPv6 syntax, so this is a \
             malformed address rather than a hostname",
        );
    }
    let bytes = entry.as_bytes();
    let edges_are_alphanumeric = bytes
        .first()
        .zip(bytes.last())
        .is_some_and(|(first, last)| first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric());
    if !edges_are_alphanumeric {
        return Some("a hostname must begin and end with a letter or a digit");
    }
    if entry.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Some("made only of digits and dots, so this is a malformed IPv4 literal");
    }
    if !entry
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return Some("contains characters that cannot appear in a DNS name");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hostname_syntax() {
        assert_eq!(hostname_rejection(""), Some("empty"));
        assert!(hostname_rejection("192.0.2.256").is_some());
        assert!(hostname_rejection("192.0.2.0/99").is_some());
        assert_eq!(hostname_rejection("reverse_proxy"), None);
        assert_eq!(hostname_rejection("proxy.example.test"), None);
    }

    #[tokio::test]
    async fn resolves_localhost_and_handles_invalid_hostnames() {
        let resolver =
            DnsResolver::with_ttls(Duration::from_millis(200), Duration::from_millis(20));
        let ok = resolver.resolve("localhost").await;
        assert_ne!(ok, [] as [IpNet; 0]);

        let missing = resolver.resolve("nonexistent-host.example.test").await;
        assert_eq!(missing, [] as [IpNet; 0]);
    }
}
