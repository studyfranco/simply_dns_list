//! `bound_ips` parsing and runtime ACL enforcement for API keys and export endpoints.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::dns_cache::{DnsResolver, hostname_rejection};

/// A single entry in a `bound_ips` comma-separated allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundIpEntry {
    /// Fixed IPv4/IPv6 address or CIDR network.
    Network(IpNet),
    /// Hostname resolved via [`DnsResolver`] at check time.
    Hostname(String),
}

/// Parses a comma-separated `bound_ips` policy into [`BoundIpEntry`] items.
///
/// # Errors
/// Returns an error string naming the first invalid IP, CIDR, or hostname entry.
pub fn parse_bound_ips(raw: &str) -> Result<Vec<BoundIpEntry>, String> {
    let mut entries = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(net) = entry.parse::<IpNet>() {
            entries.push(BoundIpEntry::Network(net));
        } else if let Ok(addr) = entry.parse::<IpAddr>() {
            entries.push(BoundIpEntry::Network(IpNet::from(addr)));
        } else {
            match hostname_rejection(entry) {
                None => entries.push(BoundIpEntry::Hostname(entry.to_owned())),
                Some(reason) => {
                    return Err(format!(
                        "Invalid entry in bound_ips: {entry:?} is not a CIDR range, IP address, \
                         or valid hostname ({reason})"
                    ));
                }
            }
        }
    }
    Ok(entries)
}

/// Validates a `bound_ips` specification at write time.
///
/// # Errors
/// Returns an error string if any entry is malformed.
pub fn validate_bound_ips(raw: &str) -> Result<(), String> {
    parse_bound_ips(raw).map(|_| ())
}

/// Checks whether `client_ip` matches at least one entry in `entries`.
pub async fn is_allowed(entries: &[BoundIpEntry], client_ip: IpAddr, dns: &DnsResolver) -> bool {
    for entry in entries {
        match entry {
            BoundIpEntry::Network(net) => {
                if net.contains(&client_ip) {
                    return true;
                }
            }
            BoundIpEntry::Hostname(name) => {
                if dns
                    .resolve(name)
                    .await
                    .iter()
                    .any(|net| net.contains(&client_ip))
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_and_enforces_networks_and_hostnames() -> Result<(), Box<dyn std::error::Error>>
    {
        let entries = parse_bound_ips("192.0.2.0/24, 198.51.100.7, localhost")?;
        let dns = DnsResolver::new();
        assert!(is_allowed(&entries, "192.0.2.42".parse()?, &dns).await);
        assert!(is_allowed(&entries, "198.51.100.7".parse()?, &dns).await);
        assert!(is_allowed(&entries, "127.0.0.1".parse()?, &dns).await);
        assert!(!is_allowed(&entries, "203.0.113.9".parse()?, &dns).await);
        assert!(validate_bound_ips("192.0.2.0/99").is_err());
        Ok(())
    }
}
