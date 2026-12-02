//! Canonical DNS hostname normalization, IDNA2008 punycode conversion, and RFC 1035 validation.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::LazyLock;

/// Canonical parsed DNS blocklist entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainEntry {
    /// Normalized lowercase ASCII domain (`1..=253` bytes, no leading `*.` or trailing `.`).
    pub domain: String,
    /// When `true`, matches `domain` and all subdomains (`*.domain`).
    pub is_wildcard: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RpzRules {
    pub exact: std::collections::BTreeSet<String>,
    pub wildcard: std::collections::BTreeSet<String>,
}

#[derive(Default)]
struct PublicSuffixes {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exceptions: HashSet<String>,
}

impl PublicSuffixes {
    fn from_icann_list<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut suffixes = Self::default();
        for line in lines.into_iter().map(str::trim) {
            if line == "// ===BEGIN PRIVATE DOMAINS===" {
                break;
            }
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let (name, set) = if let Some(name) = rule.strip_prefix('!') {
                (name, &mut suffixes.exceptions)
            } else if let Some(name) = rule.strip_prefix("*.") {
                (name, &mut suffixes.wildcard)
            } else {
                (rule, &mut suffixes.exact)
            };
            if let Ok(ascii) = idna::domain_to_ascii_strict(name) {
                set.insert(ascii);
            }
        }
        suffixes
    }

    fn contains(&self, domain: &str) -> bool {
        self.wildcard.contains(domain)
            || (!self.exceptions.contains(domain)
                && (self.exact.contains(domain)
                    || domain
                        .split_once('.')
                        .is_some_and(|(_, parent)| self.wildcard.contains(parent))))
    }
}

const ICANN_BEGIN: &str = "// ===BEGIN ICANN DOMAINS===";
const ICANN_END: &str = "// ===END ICANN DOMAINS===";
// Full ICANN releases contain thousands of distinct rules.
const MIN_ICANN_RULES: usize = 5_000;

fn parse_system_suffixes(list: &str) -> Option<PublicSuffixes> {
    let lines: Vec<_> = list.lines().map(str::trim).collect();
    let start = lines.iter().position(|line| *line == ICANN_BEGIN)? + 1;
    let rules = &lines[start..];
    let end = rules.iter().position(|line| *line == ICANN_END)?;
    if rules[..end]
        .iter()
        .any(|line| line.starts_with("// ===BEGIN "))
    {
        return None;
    }
    let suffixes = PublicSuffixes::from_icann_list(rules[..end].iter().copied());
    let count = suffixes.exact.len() + suffixes.wildcard.len() + suffixes.exceptions.len();
    (count >= MIN_ICANN_RULES).then_some(suffixes)
}

static PUBLIC_SUFFIXES: LazyLock<Option<PublicSuffixes>> = LazyLock::new(|| {
    load_system_suffixes([
        "/usr/share/publicsuffix/public_suffix_list.dat",
        "/etc/publicsuffix/public_suffix_list.dat",
    ])
});

fn load_system_suffixes<P: AsRef<std::path::Path>>(
    paths: impl IntoIterator<Item = P>,
) -> Option<PublicSuffixes> {
    for path in paths {
        let path = path.as_ref();
        match std::fs::read_to_string(path) {
            Ok(list) => {
                if let Some(suffixes) = parse_system_suffixes(&list) {
                    tracing::debug!(path = %path.display(), "Loaded system ICANN Public Suffix List");
                    return Some(suffixes);
                }
                tracing::warn!(path = %path.display(), "System Public Suffix List lacks a complete ICANN section");
            }
            Err(error) => {
                tracing::debug!(path = %path.display(), %error, "Cannot read system Public Suffix List");
            }
        }
    }
    tracing::warn!("System ICANN Public Suffix List unavailable; using the bundled ICANN list");
    None
}

pub(crate) fn init_public_suffixes() {
    LazyLock::force(&PUBLIC_SUFFIXES);
}

fn bundled_suffix_contains(domain: &str) -> bool {
    use psl::Psl as _;

    let labels = domain.as_bytes().rsplit(|&byte| byte == b'.');
    let suffix = psl::List.find(labels.clone());
    if suffix.typ == Some(psl::Type::Icann) && suffix.len == domain.len() {
        return true;
    }
    // No exact PSL rule can contain a literal '*' label. A match spanning the
    // probe and the entire domain therefore identifies a wildcard rule base.
    let wildcard = psl::List.find(labels.chain([b"*".as_slice()]));
    wildcard.typ == Some(psl::Type::Icann) && wildcard.len == domain.len() + 2
}

pub(crate) fn is_protected_apex(domain: &str, configured: &BTreeSet<String>) -> bool {
    !domain.contains('.')
        || configured.contains(domain)
        || icann_suffix_contains(domain, PUBLIC_SUFFIXES.as_ref())
}

fn icann_suffix_contains(domain: &str, system: Option<&PublicSuffixes>) -> bool {
    bundled_suffix_contains(domain) || system.is_some_and(|list| list.contains(domain))
}

pub(crate) fn is_exportable_domain(domain: &str, configured: &BTreeSet<String>) -> bool {
    !is_reserved_noise(domain) && !is_protected_apex(domain, configured)
}

pub(crate) fn strict_ancestors(domain: &str) -> impl Iterator<Item = &str> {
    domain.match_indices('.').map(|(dot, _)| &domain[dot + 1..])
}

const RESERVED_EXACT_OR_SUFFIX: &[&str] = &[
    "localhost",
    "localdomain",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-allnodes",
    "ip6-allrouters",
    "wpad",
    "arpa",
    "internal",
    "lan",
    "home",
    "corp",
    "intranet",
    "private",
    "localnet",
    "onion",
];

/// Normalizes and validates a raw hostname into a lowercase ASCII RFC 1035 domain.
///
/// Strips BOM, `\r`, surrounding quotes, optional `:port`, and a single trailing root dot `.`,
/// applies IDNA2008 ASCII conversion, and rejects IPv4/IPv6 literals, single-label names, numeric
/// TLDs, invalid label hyphens/underscores, and reserved local/ARPA names.
///
/// RFC 2606 documentation and test names (`example.com`, `example.org`, `example.net`, `*.test`,
/// `*.invalid`, `*.example`) are explicitly permitted.
#[must_use]
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim_matches(|c: char| {
            c.is_whitespace() || c == '\u{feff}' || c == '\r' || c == '"' || c == '\''
        })
        .trim();

    let trimmed = refang_dots(trimmed);
    if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.contains(']') {
        return None;
    }

    let without_port = strip_optional_port(&trimmed)?;
    if without_port.contains("..") || without_port.starts_with('.') {
        return None;
    }
    let without_trailing_dot = without_port.strip_suffix('.').unwrap_or(without_port);
    if without_trailing_dot.is_empty() || without_trailing_dot.ends_with('.') {
        return None;
    }

    if IpAddr::from_str(without_trailing_dot).is_ok() {
        return None;
    }

    let lowercase = without_trailing_dot.to_ascii_lowercase();
    let ascii =
        if !lowercase.is_ascii() || lowercase.split('.').any(|label| label.starts_with("xn--")) {
            crate::idna2008::domain_to_ascii(&lowercase)?
        } else {
            lowercase
        };

    validate_rfc1035_domain(&ascii)?;
    if is_reserved_noise(&ascii) {
        return None;
    }

    Some(ascii)
}

pub(crate) fn refang_dots(input: &str) -> Cow<'_, str> {
    if input.contains("[.]") || input.contains("(.)") {
        Cow::Owned(input.replace("[.]", ".").replace("(.)", "."))
    } else {
        Cow::Borrowed(input)
    }
}

pub(crate) fn is_ip_candidate(candidate: &str) -> bool {
    let authority = candidate
        .split_once("://")
        .map_or(candidate, |(_, authority)| authority)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(candidate);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    host.parse::<IpAddr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|tail| tail.split_once(']'))
            .is_some_and(|(ip, _)| ip.parse::<IpAddr>().is_ok())
        || strip_optional_port(host).is_some_and(|host| host.parse::<IpAddr>().is_ok())
}

fn strip_optional_port(input: &str) -> Option<&str> {
    let Some((host, port_str)) = input.rsplit_once(':') else {
        return Some(input);
    };
    // Multiple colons indicate an unbracketed IPv6 literal rather than `host:port`.
    if host.contains(':') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(host)
}

fn validate_rfc1035_domain(ascii: &str) -> Option<()> {
    if ascii.is_empty() || ascii.len() > 253 {
        return None;
    }
    if IpAddr::from_str(ascii).is_ok() {
        return None;
    }

    let mut label_count = 0usize;
    let mut last_label = "";

    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-')
            || bytes.last() == Some(&b'-')
            || (bytes.get(2..4) == Some(b"--") && !label.starts_with("xn--"))
        {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return None;
        }
        label_count += 1;
        last_label = label;
    }

    if label_count < 2 || last_label.len() < 2 {
        return None;
    }

    let valid_tld = if let Some(puny_body) = last_label.strip_prefix("xn--") {
        !puny_body.is_empty()
            && puny_body
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    } else {
        last_label.bytes().all(|b| b.is_ascii_lowercase())
    };

    if !valid_tld {
        return None;
    }

    Some(())
}

pub(crate) fn is_reserved_noise(domain: &str) -> bool {
    for &reserved in RESERVED_EXACT_OR_SUFFIX {
        if domain == reserved {
            return true;
        }
        if let Some(prefix) = domain.strip_suffix(reserved)
            && prefix.ends_with('.')
        {
            return true;
        }
    }
    false
}

/// Extracts and validates a DNS domain from an `http://`, `https://`, `hxxp://`, `hxxps://`,
/// `ftp://`, or schemeless `ads.example.com/path` URL string. Allows raw spaces in the URL path.
#[must_use]
pub fn extract_domain_from_url(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim_matches(|c: char| {
            c.is_whitespace() || c == '\u{feff}' || c == '\r' || c == '"' || c == '\''
        })
        .trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() && c != ' ') {
        return None;
    }

    let refanged = refang_dots(trimmed);
    let separator = ["://", "[:]//"].iter().find_map(|marker| {
        let (scheme, rest) = refanged.split_once(marker)?;
        (!scheme.contains(['/', '?', '#'])).then_some((scheme, rest))
    });
    let (scheme, rest) = match separator {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("hxxp") => ("http", rest),
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("hxxps") => ("https", rest),
        Some((scheme, rest)) => (scheme, rest),
        None if refanged.starts_with("//") => ("http", &refanged[2..]),
        None if refanged.contains(['/', '?', '#']) => ("http", refanged.as_ref()),
        None => return normalize_domain(&refanged),
    };
    if !["http", "https", "ftp"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return None;
    }

    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains([' ', '\\']) {
        return None;
    }
    let parsed = url::Url::parse(&format!("{scheme}://{authority}")).ok()?;
    if !matches!(parsed.host()?, url::Host::Domain(_)) {
        return None;
    }
    // Validate the original DNS host before URL's compatibility IDNA mapping.
    let host = authority.rsplit('@').next()?;
    let host = host.split_once(':').map_or(host, |(name, _)| name);
    let decoded = percent_encoding::percent_decode_str(host)
        .decode_utf8()
        .ok()?;
    normalize_domain(&decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_icann_suffixes_and_honors_wildcard_exceptions() {
        let suffixes = PublicSuffixes::from_icann_list([
            "example.test",
            "*.example.invalid",
            "!city.example.invalid",
            "// ===BEGIN PRIVATE DOMAINS===",
            "private.example.test",
        ]);
        assert!(suffixes.contains("example.test"));
        assert!(!suffixes.contains("site.example.test"));
        assert!(suffixes.contains("example.invalid"));
        assert!(suffixes.contains("region.example.invalid"));
        assert!(!suffixes.contains("site.region.example.invalid"));
        assert!(!suffixes.contains("city.example.invalid"));
        assert!(!suffixes.contains("private.example.test"));
    }

    #[test]
    fn bundled_icann_list_protects_apexes_and_wildcard_bases_without_a_system_file()
    -> std::io::Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::{Context, SubscriberExt};

        struct CaptureWarning(Arc<AtomicBool>);
        impl<S: tracing::Subscriber> Layer<S> for CaptureWarning {
            fn on_event(&self, event: &tracing::Event<'_>, _context: Context<'_, S>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
        }

        let dir = tempfile::tempdir()?;
        let warned = Arc::new(AtomicBool::new(false));
        let subscriber = tracing_subscriber::registry().with(CaptureWarning(Arc::clone(&warned)));
        tracing::subscriber::with_default(subscriber, || {
            assert!(load_system_suffixes([dir.path().join("missing.dat")]).is_none());
        });
        assert!(warned.load(Ordering::Relaxed));
        let exact = ["com", "tw"].join(".");
        let wildcard_base = ["kawasaki", "jp"].join(".");
        assert!(bundled_suffix_contains(&exact));
        assert!(bundled_suffix_contains(&wildcard_base));
        assert!(bundled_suffix_contains(&format!("region.{wildcard_base}")));
        assert!(!bundled_suffix_contains(&format!("city.{wildcard_base}")));
        assert!(!bundled_suffix_contains("example.test"));
        Ok(())
    }

    #[test]
    fn truncated_system_icann_list_uses_bundled_fallback() -> std::io::Result<()> {
        use std::fmt::Write as _;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("truncated.dat");
        std::fs::write(&path, format!("{ICANN_BEGIN}\nexample.test\n{ICANN_END}\n"))?;
        assert!(load_system_suffixes([&path]).is_none());

        let mut list = format!("{ICANN_BEGIN}\n");
        for index in 0..MIN_ICANN_RULES {
            writeln!(list, "rule{index}.example.test").map_err(std::io::Error::other)?;
        }
        std::fs::write(&path, &list)?;
        assert!(load_system_suffixes([&path]).is_none());

        std::fs::write(&path, format!("{list}{ICANN_END}\n"))?;
        let system = load_system_suffixes([&path])
            .ok_or_else(|| std::io::Error::other("valid ICANN list"))?;
        assert!(icann_suffix_contains("rule0.example.test", Some(&system)));
        let bundled_only = ["com", "tw"].join(".");
        assert!(!system.contains(&bundled_only));
        assert!(icann_suffix_contains(&bundled_only, Some(&system)));
        Ok(())
    }

    #[test]
    fn enforces_strict_ascii_and_idna_label_rules() {
        for domain in [
            "ab--cd.example.test",
            "ab--cd.bücher.example.test",
            "bü_cher.example.test",
            "xn--a.example.test",
            "xn--.example.test",
        ] {
            assert_eq!(normalize_domain(domain), None, "{domain}");
        }
        assert_eq!(
            normalize_domain("XN--BCHER-KVA.Example.Invalid").as_deref(),
            Some("xn--bcher-kva.example.invalid")
        );
        let long = format!("{}.example.test", "ü".repeat(64));
        assert_eq!(normalize_domain(&long), None);
    }

    #[test]
    fn normalizes_idn_ports_trailing_dots_and_rfc2606() {
        assert_eq!(
            normalize_domain("  \u{feff}Sub.Example.COM.:8443 "),
            Some("sub.example.com".to_owned())
        );
        assert_eq!(
            normalize_domain("b\u{fc}cher.example.test"),
            Some("xn--bcher-kva.example.test".to_owned())
        );
        assert_eq!(
            normalize_domain("phish.example.net"),
            Some("phish.example.net".to_owned())
        );
    }

    #[test]
    fn rejects_ips_reserved_names_underscores_and_numeric_tlds() {
        for invalid in [
            "",
            "localhost",
            "sub.localhost",
            "router.localhost",
            &["1", "2", "0", "192", "in-addr", "arpa"].join("."),
            "wpad",
            "192.0.2.1",
            "2001:db8::1",
            "[2001:db8::1]:443",
            "0.0.0.0",
            "192.0.2.999",
            "_dmarc.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "singlelabel",
        ] {
            assert_eq!(
                normalize_domain(invalid),
                None,
                "expected {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn extracts_domains_from_defanged_and_schemeless_urls() {
        assert_eq!(
            extract_domain_from_url("hxxps://user:pass@Login.Example.ORG:8443/phish/index.php?a=1"),
            Some("login.example.org".to_owned())
        );
        assert_eq!(
            extract_domain_from_url("malware.example.net/dropper.bin"),
            Some("malware.example.net".to_owned())
        );
        assert_eq!(
            extract_domain_from_url("http://198.51.100.42/bin.sh"),
            None,
            "raw IP URLs must not become DNS domains"
        );
        assert_eq!(
            extract_domain_from_url("hxxps://bücher.example.test/path"),
            Some("xn--bcher-kva.example.test".to_owned())
        );
        assert_eq!(
            extract_domain_from_url("abcdeüfg.example.com/path"),
            Some("xn--abcdefg-r2a.example.com".to_owned())
        );
    }

    #[test]
    fn enforces_label_fqdn_length_and_punycode_validity() {
        let max_label = "a".repeat(63);
        let overlong_label = "a".repeat(64);
        assert_eq!(
            normalize_domain(&format!("{max_label}.example.com")),
            Some(format!("{max_label}.example.com"))
        );
        assert_eq!(
            normalize_domain(&format!("{overlong_label}.example.com")),
            None
        );

        let l63 = "a".repeat(63);
        let l61 = "b".repeat(61);
        let max_fqdn = format!("{l63}.{l63}.{l63}.{l61}");
        assert_eq!(max_fqdn.len(), 253);
        assert_eq!(normalize_domain(&max_fqdn), Some(max_fqdn));

        let overlong_fqdn = format!("{l63}.{l63}.{l63}.{l61}b");
        assert_eq!(overlong_fqdn.len(), 254);
        assert_eq!(normalize_domain(&overlong_fqdn), None);

        for bad in [
            "com",
            "org",
            "xn--.example.com",
            "xn--0.example.com",
            "xn--999999999999999999.example.com",
        ] {
            assert_eq!(normalize_domain(bad), None, "expected {bad:?} to fail");
        }
    }
}
