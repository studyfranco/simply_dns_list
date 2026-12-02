//! Line-oriented blocklist parsers (`RPZ`, `ADBLOCK`, `DNSMASQ`, `UNBOUND`, `HOSTS`,
//! `WILDCARD`, `URLS`, `DOMAINS`, and multi-syntax `AUTO`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::str::FromStr;

use super::{ParseResult, ParserMode, SkipBreakdown, is_feed_comment};
use crate::domain::{extract_domain_from_url, is_reserved_noise, normalize_domain, refang_dots};

/// Checks for BIND zone directives or RPZ blocking records.
#[must_use]
pub fn looks_like_rpz(text: &str) -> bool {
    text.split(['\n', '\r'])
        .map(rpz_line)
        .filter(|line| !line.is_empty() && !is_feed_comment(line))
        .take(128)
        .any(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            words.first().is_some_and(|word| {
                word.eq_ignore_ascii_case("$TTL") || word.eq_ignore_ascii_case("$ORIGIN")
            }) || words.iter().any(|word| word.eq_ignore_ascii_case("SOA"))
                || is_rpz_block(&words)
        })
}

fn rpz_line(line: &str) -> &str {
    line.trim_start_matches('\u{feff}')
        .split(';')
        .next()
        .unwrap_or(line)
        .trim()
}

fn is_rpz_block(words: &[&str]) -> bool {
    match words {
        [_, .., kind, value] => {
            (kind.eq_ignore_ascii_case("CNAME")
                && (value == &"." || value.eq_ignore_ascii_case("rpz-drop.")))
                || (kind.eq_ignore_ascii_case("A") && value == &"0.0.0.0")
                || (kind.eq_ignore_ascii_case("AAAA") && value == &"::")
        }
        _ => false,
    }
}

fn rpz_owner(owner: &str, origin: Option<&str>) -> Option<String> {
    if owner == "@" {
        return normalize_domain(origin?);
    }
    if let Some(absolute) = owner.strip_suffix('.') {
        // Absolute policy owners must belong to the current zone. Relative policy owners
        // already encode the queried name, without the zone suffix.
        return match origin {
            Some(zone) => {
                let prefix = absolute.to_ascii_lowercase().strip_suffix(zone)?.to_owned();
                if prefix.is_empty() {
                    normalize_domain(zone)
                } else {
                    normalize_domain(prefix.strip_suffix('.')?)
                }
            }
            None => normalize_domain(absolute),
        };
    }
    normalize_domain(owner)
}

/// Parses RPZ blocking actions and retains distinct apex and wildcard owners.
#[must_use]
pub fn parse_rpz(text: &str) -> ParseResult {
    let mut exact = BTreeSet::new();
    let mut wildcard = BTreeSet::new();
    let mut origin = None;
    let mut stats = SkipBreakdown::default();

    for raw in text.split(['\n', '\r']) {
        let line = rpz_line(raw);
        if line.is_empty() || is_feed_comment(line) {
            continue;
        }
        let words: Vec<_> = line.split_whitespace().collect();
        let Some(owner) = words.first() else { continue };
        if owner.eq_ignore_ascii_case("$ORIGIN") {
            origin = words.get(1).and_then(|value| normalize_domain(value));
        }
        if owner.starts_with('$')
            || words
                .iter()
                .any(|word| word.eq_ignore_ascii_case("SOA") || word.eq_ignore_ascii_case("NS"))
        {
            continue;
        }
        let refanged = refang_dots(owner);
        let (owner, set) = refanged
            .strip_prefix("*.")
            .map_or((refanged.as_ref(), &mut exact), |rest| {
                (rest, &mut wildcard)
            });
        if is_rpz_block(&words)
            && let Some(domain) = rpz_owner(owner, origin.as_deref())
        {
            stats.duplicates += usize::from(!set.insert(domain));
        } else {
            stats.reject_candidate(owner);
        }
    }

    let mut result = ParseResult::finalize(
        exact,
        wildcard,
        stats.malformed + stats.ip_literals + stats.reserved_local,
        "RPZ",
    );
    result.skip_breakdown = Some(stats);
    result
}

#[derive(Default)]
struct SyntaxHits {
    adblock: usize,
    dnsmasq: usize,
    unbound: usize,
    hosts: usize,
    wildcard: usize,
    urls: usize,
    domains: usize,
}

impl SyntaxHits {
    fn dominant_label(&self) -> &'static str {
        let candidates = [
            (self.adblock, "ADBLOCK"),
            (self.dnsmasq, "DNSMASQ"),
            (self.unbound, "UNBOUND"),
            (self.hosts, "HOSTS"),
            (self.wildcard, "WILDCARD"),
            (self.urls, "URLS"),
            (self.domains, "DOMAINS"),
        ];
        candidates
            .into_iter()
            .max_by_key(|(count, _)| *count)
            .filter(|(count, _)| *count > 0)
            .map_or("DOMAINS", |(_, label)| label)
    }
}

/// Parses line-oriented blocklists under either `AUTO` or an explicit [`ParserMode`].
#[must_use]
pub fn parse_lines(text: &str, mode: ParserMode) -> ParseResult {
    let mut exact = BTreeSet::new();
    let mut wildcard = BTreeSet::new();
    let mut skipped = 0usize;
    let mut hits = SyntaxHits::default();
    let mut stats = SkipBreakdown::default();

    for raw in text.split(['\n', '\r']) {
        let trimmed = raw
            .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}' || c == '\r')
            .trim();
        if trimmed == "[Adblock Plus]"
            || (trimmed.starts_with("[Adblock Plus ") && trimmed.ends_with(']'))
        {
            hits.adblock += 1;
            continue;
        }
        if matches!(mode, ParserMode::Auto | ParserMode::Adblock) && is_non_dns_adblock(trimmed) {
            skipped += 1;
            stats.scoped_adblock += 1;
            continue;
        }
        if is_ignorable_comment_or_wrapper(trimmed) {
            continue;
        }
        if mode == ParserMode::Hosts
            || (mode == ParserMode::Auto && looks_like_hosts_prefix(trimmed))
        {
            let (recognized, rejected) = parse_hosts_line(trimmed, &mut exact, &mut stats);
            hits.hosts += usize::from(recognized);
            skipped += usize::from(rejected);
            continue;
        }
        let before = exact.len() + wildcard.len();

        let matched = match mode {
            ParserMode::Adblock => parse_adblock_line(trimmed, &mut wildcard),
            ParserMode::Dnsmasq => parse_dnsmasq_line(trimmed, &mut wildcard),
            ParserMode::Unbound => parse_unbound_line(trimmed, &mut wildcard),
            ParserMode::Hosts => false,
            ParserMode::Wildcard => parse_wildcard_line(trimmed, &mut wildcard),
            ParserMode::Urls => parse_url_line(trimmed, &mut exact),
            ParserMode::Domains => parse_plain_domain_line(trimmed, &mut exact),
            ParserMode::Auto
            | ParserMode::Rpz
            | ParserMode::Csv
            | ParserMode::Json
            | ParserMode::ControlD => {
                parse_auto_line(trimmed, &mut exact, &mut wildcard, &mut hits)
            }
        };

        if !matched {
            skipped += 1;
            if trimmed.starts_with("||") {
                stats.scoped_adblock += 1;
            } else {
                stats.reject_candidate(strip_inline_comment(trimmed));
            }
        } else if before == exact.len() + wildcard.len() && !trimmed.starts_with("local-data:") {
            stats.duplicates += 1;
        }
    }

    let format_name = match mode {
        ParserMode::Auto => hits.dominant_label(),
        other => other.as_str(),
    };
    let mut result = ParseResult::finalize(exact, wildcard, skipped, format_name);
    result.skip_breakdown = Some(stats);
    result
}

fn is_ignorable_comment_or_wrapper(trimmed: &str) -> bool {
    if trimmed.is_empty() || is_feed_comment(trimmed) {
        return true;
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return true;
    }
    trimmed.eq_ignore_ascii_case("<pre>") || trimmed.eq_ignore_ascii_case("</pre>")
}

fn parse_auto_line(
    line: &str,
    exact: &mut BTreeSet<String>,
    wildcard: &mut BTreeSet<String>,
    hits: &mut SyntaxHits,
) -> bool {
    if line.starts_with("||") {
        if parse_adblock_line(line, wildcard) {
            hits.adblock += 1;
            return true;
        }
        return false;
    }

    if line.starts_with("local=/") || line.starts_with("server=/") || line.starts_with("address=/")
    {
        if parse_dnsmasq_line(line, wildcard) {
            hits.dnsmasq += 1;
            return true;
        }
        return false;
    }

    if line.starts_with("local-zone:") || line.starts_with("local-data:") {
        if line.starts_with("local-data:") {
            // Companion `local-data:` records next to `local-zone:` are benign.
            return true;
        }
        if parse_unbound_line(line, wildcard) {
            hits.unbound += 1;
            return true;
        }
        return false;
    }

    if ["*.", "*[.]", "*(.)", ".", "[.]", "(.)"]
        .iter()
        .any(|prefix| line.starts_with(prefix))
        && parse_wildcard_line(line, wildcard)
    {
        hits.wildcard += 1;
        return true;
    }

    if has_url_scheme_or_path(line) {
        if parse_url_line(line, exact) {
            hits.urls += 1;
            return true;
        }
        return false;
    }

    if parse_plain_domain_line(line, exact) {
        hits.domains += 1;
        return true;
    }

    false
}

fn is_non_dns_adblock(line: &str) -> bool {
    line.starts_with("@@")
        || (line.starts_with('/') && (line.ends_with('/') || line.contains("/$")))
        || ["##", "#@#", "#?#", "#%#", "#$#"].iter().any(|marker| {
            line.split_once(marker).is_some_and(|(prefix, _)| {
                prefix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._,~*-".contains(&byte))
            })
        })
}

pub(crate) fn adblock_domain(line: &str) -> Option<String> {
    let after_pipes = strip_whitespace_comment(line).trim().strip_prefix("||")?;
    let (rule, options) = after_pipes
        .split_once('$')
        .map_or((after_pipes, None), |(rule, options)| (rule, Some(options)));
    if options.is_some_and(|opts| {
        opts.split(',').any(|opt| {
            !["all", "important"]
                .iter()
                .any(|safe| opt.trim().eq_ignore_ascii_case(safe))
        })
    }) {
        return None;
    }
    let cleaned = rule.strip_suffix('^').unwrap_or(rule);
    let host = cleaned.strip_suffix('/').unwrap_or(cleaned);
    if host.contains(['/', '*', ':']) {
        return None;
    }
    normalize_domain(host)
}

fn parse_adblock_line(line: &str, wildcard: &mut BTreeSet<String>) -> bool {
    if let Some(domain) = adblock_domain(line) {
        wildcard.insert(domain);
        return true;
    }
    false
}

fn parse_dnsmasq_line(line: &str, wildcard: &mut BTreeSet<String>) -> bool {
    let clean = strip_whitespace_comment(line).trim();
    let rest = clean
        .strip_prefix("local=/")
        .or_else(|| clean.strip_prefix("server=/"))
        .or_else(|| clean.strip_prefix("address=/"));
    let Some(rest) = rest else {
        return false;
    };
    let Some((domains_part, target)) = rest.rsplit_once('/') else {
        return false;
    };
    let target = target.trim();
    let is_sinkhole_target = target.is_empty()
        || (clean.starts_with("address=/")
            && matches!(target, "#" | "0.0.0.0" | "127.0.0.1" | "::" | "::1"));
    if !is_sinkhole_target {
        return false;
    }

    let mut added = false;
    for raw_dom in domains_part.split('/').filter(|s| !s.is_empty()) {
        let candidate = raw_dom.strip_prefix("*.").unwrap_or(raw_dom);
        let candidate = candidate.strip_prefix('.').unwrap_or(candidate);
        if let Some(dom) = normalize_domain(candidate) {
            wildcard.insert(dom);
            added = true;
        }
    }
    added
}

fn parse_unbound_line(line: &str, wildcard: &mut BTreeSet<String>) -> bool {
    let clean = strip_inline_hash_comment(line).trim();
    let Some(rest) = clean.strip_prefix("local-zone:") else {
        return false;
    };
    let mut parts = rest.split_whitespace();
    let Some(zone_token) = parts.next() else {
        return false;
    };
    let action = parts.next().unwrap_or("always_nxdomain");
    let blocking_action = matches!(
        action.to_ascii_lowercase().as_str(),
        "always_nxdomain"
            | "always_refuse"
            | "always_null"
            | "redirect"
            | "static"
            | "refuse"
            | "deny"
    );
    if !blocking_action {
        return false;
    }
    if let Some(dom) = normalize_domain(zone_token) {
        wildcard.insert(dom);
        return true;
    }
    false
}

fn hosts_ip(raw: &str) -> Option<IpAddr> {
    let refanged = refang_dots(raw);
    let parsed = match refanged.split_once('%') {
        Some((address, scope)) if !scope.is_empty() => {
            let ip = address.parse::<std::net::Ipv6Addr>().ok()?;
            ip.is_unicast_link_local().then_some(IpAddr::V6(ip))?
        }
        _ => IpAddr::from_str(&refanged).ok()?,
    };
    Some(parsed.to_canonical())
}

fn looks_like_hosts_prefix(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    tokens.next().and_then(hosts_ip).is_some() && tokens.next().is_some()
}

fn parse_hosts_line(
    line: &str,
    exact: &mut BTreeSet<String>,
    stats: &mut SkipBreakdown,
) -> (bool, bool) {
    let mut parts = strip_whitespace_comment(line).split_whitespace();
    let Some(ip) = parts.next().and_then(hosts_ip) else {
        stats.reject_candidate(line);
        return (false, true);
    };
    let sinkhole = ip.is_unspecified() || ip.is_loopback();
    let boilerplate = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());

    let mut recognized = false;
    let mut rejected = false;
    for host in parts {
        let host = refang_dots(host);
        let canonical = host.trim_end_matches('.').to_ascii_lowercase();
        if (sinkhole || boilerplate) && is_reserved_noise(&canonical) {
            stats.reserved_local += 1;
            recognized = true;
        } else if sinkhole && let Some(domain) = normalize_domain(&host) {
            stats.duplicates += usize::from(!exact.insert(domain));
            recognized = true;
        } else {
            stats.reject_candidate(&host);
            rejected = true;
        }
    }
    if !recognized && !rejected {
        stats.malformed += 1;
        rejected = true;
    }
    (recognized, rejected)
}

fn parse_wildcard_line(line: &str, wildcard: &mut BTreeSet<String>) -> bool {
    let clean = refang_dots(strip_inline_comment(line).trim());
    let candidate = clean
        .strip_prefix("*.")
        .or_else(|| clean.strip_prefix('.'))
        .unwrap_or(&clean);
    if candidate.contains(char::is_whitespace) || candidate.contains('/') {
        return false;
    }
    if let Some(dom) = normalize_domain(candidate) {
        wildcard.insert(dom);
        return true;
    }
    false
}

fn has_url_scheme_or_path(line: &str) -> bool {
    let clean = strip_whitespace_comment(line);
    clean.contains(['/', '?']) || clean.contains("[.]") || clean.contains("(.)")
}

fn parse_url_line(line: &str, exact: &mut BTreeSet<String>) -> bool {
    let clean = strip_whitespace_comment(line).trim();
    if let Some(dom) = extract_domain_from_url(clean) {
        exact.insert(dom);
        return true;
    }
    false
}

fn parse_plain_domain_line(line: &str, exact: &mut BTreeSet<String>) -> bool {
    let clean = strip_inline_comment(line).trim();
    if clean.is_empty() || clean.contains(char::is_whitespace) {
        return false;
    }
    if let Some(dom) = normalize_domain(clean) {
        exact.insert(dom);
        return true;
    }
    false
}

fn strip_inline_hash_comment(line: &str) -> &str {
    strip_whitespace_comment(line)
        .split('#')
        .next()
        .unwrap_or(line)
}

fn strip_inline_comment(line: &str) -> &str {
    strip_whitespace_comment(line)
        .split(['#', ';'])
        .next()
        .unwrap_or(line)
        .trim_end()
}

fn strip_whitespace_comment(line: &str) -> &str {
    [" #", "\t#", " ;", "\t;", " //", "\t//", " !", "\t!"]
        .into_iter()
        .filter_map(|marker| line.find(marker))
        .min()
        .map_or(line, |index| &line[..index])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_line_formats_accurately_in_auto_mode() {
        let sample = concat!(
            "[Adblock Plus 2.0]\n",
            "! Title: Mixed Blocklist\n",
            "||adblock.example.com^$important\n",
            "||cdn.example.com/ads/banner.js\n",
            "@@||allow.example.com^\n",
            "local=/dnsmasq.example.org/\n",
            "address=/sink.example.org/0.0.0.0\n",
            "local-zone: \"unbound.example.net.\" always_nxdomain\n",
            "0.0.0.0 hosts1.example.com hosts2.example.com # inline comment\n",
            "127.0.0.1 localhost\n",
            "*.wild.example.test\n",
            "https://phish.example.org:8443/login/index.html\n",
            "plain.example.net\n",
            "Unrelated prose line with spaces\n"
        );
        let res = parse_lines(sample, ParserMode::Auto);
        assert!(res.wildcard_domains.contains("adblock.example.com"));
        assert!(!res.wildcard_domains.contains("cdn.example.com"));
        assert!(!res.wildcard_domains.contains("allow.example.com"));
        assert!(res.wildcard_domains.contains("dnsmasq.example.org"));
        assert!(res.wildcard_domains.contains("sink.example.org"));
        assert!(res.wildcard_domains.contains("unbound.example.net"));
        assert!(res.wildcard_domains.contains("wild.example.test"));
        assert!(res.exact_domains.contains("hosts1.example.com"));
        assert!(res.exact_domains.contains("hosts2.example.com"));
        assert!(res.exact_domains.contains("phish.example.org"));
        assert!(res.exact_domains.contains("plain.example.net"));
        assert_eq!(res.skipped_count, 3);
    }

    #[test]
    fn url_feeds_accept_spaces_in_paths_and_reject_malformed_authorities() {
        let sample = concat!(
            "download.example.com/Shared Files/file.html\n",
            "https://login.example.org/Account Review/index.html # inline comment\n",
            "https://not a host.example.net/Shared Files/index.html\n",
            "https://user name@auth.example.net/Shared Files/index.html\n",
            "https://192.0.2.10/Shared Files/file.html\n",
            "https://broken.example.net/Shared\tFiles/index.html\n",
        );
        for mode in [ParserMode::Auto, ParserMode::Urls] {
            let result = parse_lines(sample, mode);
            assert_eq!(result.detected_format, "URLS");
            assert_eq!(
                result.exact_domains,
                BTreeSet::from([
                    "download.example.com".to_owned(),
                    "login.example.org".to_owned()
                ])
            );
            assert_eq!(result.skipped_count, 4);
        }
    }

    #[test]
    fn preserves_paired_apex_and_wildcard_records() {
        let rpz = concat!(
            "$TTL 3600\n",
            "@ SOA localhost. root.localhost. 1 28800 3600 259200 3600\n",
            "  NS  localhost.\n",
            "both.example.com CNAME .\n",
            "*.both.example.com CNAME .\n",
            "apex-only.example.org CNAME .\n"
        );
        assert!(looks_like_rpz(rpz));
        let res = parse_rpz(rpz);
        assert_eq!(res.wildcard_count, 1);
        assert_eq!(res.exact_count, 2);
        assert!(res.wildcard_domains.contains("both.example.com"));
        assert!(res.exact_domains.contains("apex-only.example.org"));
    }
}
