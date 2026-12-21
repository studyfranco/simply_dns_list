//! Unified `AUTO` and explicit-mode DNS blocklist parser dispatcher.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::domain::RpzRules;

pub mod csv_parser;
pub mod html_guard;
pub mod json_parser;
pub mod line_parsers;

/// Supported upstream parser modes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParserMode {
    /// Automatic format detection (`CONTROLD`, `JSON`, `CSV`, `RPZ`, `ADBLOCK`, `DNSMASQ`, `UNBOUND`, `HOSTS`, `WILDCARD`, `URLS`, `DOMAINS`).
    #[default]
    Auto,
    /// Bare exact domains (`ads.example.com`).
    Domains,
    /// Wildcard domains (`*.ads.example.com` or `.ads.example.com`).
    Wildcard,
    /// `/etc/hosts` sinkhole lines (`0.0.0.0 ads.example.com`).
    Hosts,
    /// Adblock Plus / `AdGuard` DNS syntax (`||ads.example.com^`).
    Adblock,
    /// `dnsmasq` `local=/domain/` / `server=/domain/` / `address=/domain/0.0.0.0`.
    Dnsmasq,
    /// BIND Response Policy Zone (`CNAME .`).
    Rpz,
    /// Unbound `local-zone: "domain." always_nxdomain`.
    Unbound,
    /// Plain / defanged URL lists (`https://...`, `hxxp://...`, `ads.example.com/path`).
    Urls,
    /// RFC 4180 CSV with header-aware column selection.
    Csv,
    /// JSON array/object or newline-delimited JSONL.
    Json,
    /// Control D Custom Rules Folder JSON (`{"group": ..., "rules": [{"PK": ...}]}`).
    #[serde(rename = "CONTROLD", alias = "CONTROL_D", alias = "CONTROL-D")]
    ControlD,
}

impl ParserMode {
    /// Canonical uppercase mode identifier stored in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "AUTO",
            Self::Domains => "DOMAINS",
            Self::Wildcard => "WILDCARD",
            Self::Hosts => "HOSTS",
            Self::Adblock => "ADBLOCK",
            Self::Dnsmasq => "DNSMASQ",
            Self::Rpz => "RPZ",
            Self::Unbound => "UNBOUND",
            Self::Urls => "URLS",
            Self::Csv => "CSV",
            Self::Json => "JSON",
            Self::ControlD => "CONTROLD",
        }
    }
}

impl FromStr for ParserMode {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "AUTO" => Ok(Self::Auto),
            "DOMAINS" | "ONLYDOMAINS" => Ok(Self::Domains),
            "WILDCARD" => Ok(Self::Wildcard),
            "HOSTS" => Ok(Self::Hosts),
            "ADBLOCK" | "ABP" => Ok(Self::Adblock),
            "DNSMASQ" => Ok(Self::Dnsmasq),
            "RPZ" => Ok(Self::Rpz),
            "UNBOUND" => Ok(Self::Unbound),
            "URLS" | "URL" => Ok(Self::Urls),
            "CSV" => Ok(Self::Csv),
            "JSON" | "JSONL" => Ok(Self::Json),
            "CONTROLD" | "CONTROL_D" | "CONTROL-D" => Ok(Self::ControlD),
            other => Err(ParseError::InvalidParserMode(other.to_owned())),
        }
    }
}

/// Errors produced when validating or parsing an upstream feed payload.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Upstream returned an HTML/XML error or anti-bot challenge page instead of blocklist data.
    #[error(
        "[FLAG:HTML_OR_MARKUP] HTML/XML document or challenge page detected instead of DNS feed content"
    )]
    HtmlResponseDetected,
    /// Caller specified an unknown `parser_mode`.
    #[error("unsupported parser_mode '{0}'")]
    InvalidParserMode(String),
    /// Structured payload (`JSON` or `CSV`) failed syntactic parsing.
    #[error("malformed feed payload: {0}")]
    MalformedPayload(String),
}

pub(crate) fn is_feed_comment(line: &str) -> bool {
    line.starts_with(['#', '!', ';']) || line.starts_with("//")
}

/// Additional counters for rejected or duplicate feed entries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SkipBreakdown {
    /// IP literals without a DNS hostname.
    pub ip_literals: usize,
    /// Local or reserved hostnames.
    pub reserved_local: usize,
    /// Protected public suffixes removed after parsing.
    pub protected_suffixes: usize,
    /// Adblock rules that cannot be represented as DNS blocks.
    pub scoped_adblock: usize,
    /// Disabled Control D rules and rules whose action does not block.
    pub inactive_controld: usize,
    /// Invalid records and unsupported syntax.
    pub malformed: usize,
    /// Successfully parsed entries that were already present.
    pub duplicates: usize,
}

impl SkipBreakdown {
    fn merge(&mut self, other: &Self) {
        self.ip_literals += other.ip_literals;
        self.reserved_local += other.reserved_local;
        self.protected_suffixes += other.protected_suffixes;
        self.scoped_adblock += other.scoped_adblock;
        self.inactive_controld += other.inactive_controld;
        self.malformed += other.malformed;
        self.duplicates += other.duplicates;
    }

    fn reject_candidate(&mut self, raw: &str) {
        use crate::domain::{is_ip_candidate, is_reserved_noise, refang_dots};
        let refanged = refang_dots(raw);
        let candidate = refanged
            .trim()
            .trim_matches(['"', '\''])
            .trim_start_matches("*.")
            .trim_end_matches('.');
        if is_ip_candidate(candidate) {
            self.ip_literals += 1;
        } else if is_reserved_noise(&candidate.to_ascii_lowercase()) {
            self.reserved_local += 1;
        } else {
            self.malformed += 1;
        }
    }
}

/// Deduplicated result of parsing one upstream feed or inline manual list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseResult {
    /// Canonical lowercase exact domains. RPZ can include both apex and wildcard records.
    pub exact_domains: BTreeSet<String>,
    /// Canonical lowercase wildcard domains (`*.domain`).
    pub wildcard_domains: BTreeSet<String>,
    /// Number of unique exact domains.
    pub exact_count: usize,
    /// Number of unique wildcard domains.
    pub wildcard_count: usize,
    /// Number of non-comment lines/records skipped.
    pub skipped_count: usize,
    /// Optional diagnostic counts for individual outcomes.
    pub skip_breakdown: Option<SkipBreakdown>,
    pub(crate) rpz_rules: RpzRules,
    /// Per-category domain sets extracted from multi-category TAR archives (`>= 2` distinct non-empty categories).
    pub categories: BTreeMap<String, BTreeSet<String>>,
    /// Dominant or explicit format identifier (`"ADBLOCK"`, `"HOSTS"`, `"CSV"`, etc.).
    pub detected_format: String,
}

impl ParseResult {
    /// Finalizes domain sets and counts, keeping distinct apex and wildcard records for RPZ.
    #[must_use]
    pub fn finalize(
        mut exact_domains: BTreeSet<String>,
        wildcard_domains: BTreeSet<String>,
        skipped_count: usize,
        detected_format: &str,
    ) -> Self {
        let rpz_rules = if detected_format == "RPZ" {
            RpzRules {
                exact: exact_domains.clone(),
                wildcard: wildcard_domains.clone(),
            }
        } else {
            exact_domains.retain(|dom| !wildcard_domains.contains(dom));
            RpzRules::default()
        };
        let exact_count = exact_domains.len();
        let wildcard_count = wildcard_domains.len();
        Self {
            exact_domains,
            wildcard_domains,
            exact_count,
            wildcard_count,
            skipped_count,
            detected_format: detected_format.to_owned(),
            skip_breakdown: None,
            rpz_rules,
            categories: BTreeMap::new(),
        }
    }

    /// Total unique domains (`exact_count + wildcard_count`).
    #[must_use]
    pub const fn total_count(&self) -> usize {
        self.exact_count + self.wildcard_count
    }
}

/// Runs the HTML error-page guard and dispatches `text` to the selected or auto-detected parser.
///
/// # Errors
/// Returns [`ParseError`] for an HTML/XML response or malformed structured feed, including in `AUTO` mode.
pub fn parse_feed(
    text: &str,
    mode: ParserMode,
    parser_config_json: Option<&str>,
) -> Result<ParseResult, ParseError> {
    html_guard::reject_if_html(text)?;

    match mode {
        ParserMode::ControlD => json_parser::parse_controld_feed(text),
        ParserMode::Json => json_parser::parse_json_feed(text, parser_config_json),
        ParserMode::Csv => csv_parser::parse_csv_feed(text, parser_config_json),
        ParserMode::Rpz => Ok(line_parsers::parse_rpz(text)),
        ParserMode::Auto => {
            let trimmed = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
            if json_parser::looks_like_json_payload(trimmed) {
                return json_parser::parse_json_feed(trimmed, parser_config_json);
            }
            if csv_parser::looks_like_csv_with_header(trimmed) {
                return csv_parser::parse_csv_feed(trimmed, parser_config_json);
            }
            if line_parsers::looks_like_rpz(trimmed) {
                return Ok(line_parsers::parse_rpz(trimmed));
            }
            Ok(line_parsers::parse_lines(trimmed, ParserMode::Auto))
        }
        explicit_line_mode => Ok(line_parsers::parse_lines(text, explicit_line_mode)),
    }
}

/// Parses the verified logical files in an analyzed stream and merges their results.
///
/// # Errors
/// Returns [`ParseError`] when a logical file contains markup or malformed structured data.
pub fn parse_analyzed_stream(
    analyzed: &crate::stream_analyzer::AnalyzedStream,
    mode: ParserMode,
    parser_config_json: Option<&str>,
) -> Result<ParseResult, ParseError> {
    use crate::decompress::decode_text_lossy;
    use crate::stream_analyzer::ArchiveKind;

    let parse = |member: &[u8]| parse_feed(&decode_text_lossy(member), mode, parser_config_json);
    let is_tar = analyzed.kind == ArchiveKind::Tar;
    let mut members = selected_member_entries(analyzed, parser_config_json)?;
    let Some(first) = members.next() else {
        return parse(&[]);
    };
    let Some(second) = members.next() else {
        return parse(first.1);
    };

    let mut exact = BTreeSet::new();
    let mut wildcard = BTreeSet::new();
    let mut skipped = 0;
    let mut breakdown = SkipBreakdown::default();
    let mut detected = None;
    let mut rpz = RpzRules::default();
    let mut generic = BTreeSet::new();
    let mut categories: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (tar_path, member) in [first, second].into_iter().chain(members) {
        let res = parse(member)?;
        if res.total_count() > 0 {
            detected.get_or_insert_with(|| res.detected_format.clone());
        }
        let before = exact.len() + wildcard.len();
        let count = res.exact_count + res.wildcard_count;
        if is_tar && let Some(cat_slug) = tar_path.and_then(category_slug_from_tar_path) {
            let bucket = categories.entry(cat_slug).or_default();
            bucket.extend(res.exact_domains.iter().cloned());
            bucket.extend(res.wildcard_domains.iter().cloned());
        }
        if res.detected_format == "RPZ" {
            rpz.exact.extend(res.rpz_rules.exact);
            rpz.wildcard.extend(res.rpz_rules.wildcard);
        } else {
            generic.extend(res.exact_domains.union(&res.wildcard_domains).cloned());
        }
        exact.extend(res.exact_domains);
        wildcard.extend(res.wildcard_domains);
        breakdown.duplicates += before + count - exact.len() - wildcard.len();
        skipped += res.skipped_count;
        if let Some(member_stats) = res.skip_breakdown {
            breakdown.merge(&member_stats);
        } else {
            breakdown.malformed += res.skipped_count;
        }
    }

    categories.retain(|_, set| !set.is_empty());
    if categories.len() < 2 {
        categories.clear();
    }

    rpz.exact.retain(|domain| !generic.contains(domain));
    rpz.wildcard.retain(|domain| !generic.contains(domain));
    exact.retain(|domain| !wildcard.contains(domain) || rpz.exact.contains(domain));
    let result = ParseResult {
        exact_count: exact.len(),
        wildcard_count: wildcard.len(),
        exact_domains: exact,
        wildcard_domains: wildcard,
        skipped_count: skipped,
        skip_breakdown: Some(breakdown),
        detected_format: detected.unwrap_or_else(|| mode.as_str().to_owned()),
        rpz_rules: rpz,
        categories,
    };
    Ok(result)
}

fn category_slug_from_tar_path(path: &str) -> Option<String> {
    let parent_dir = path
        .trim_matches('/')
        .rsplit_once('/')
        .and_then(|(parent, _)| parent.rsplit('/').next())
        .map(str::trim)
        .filter(|dir| !dir.is_empty())?;
    Some(crate::formats::safe_slug(parent_dir))
}

fn selected_member_entries<'a>(
    analyzed: &'a crate::stream_analyzer::AnalyzedStream,
    config: Option<&str>,
) -> Result<impl Iterator<Item = (Option<&'a str>, &'a Vec<u8>)>, ParseError> {
    use crate::stream_analyzer::ArchiveKind;
    let config = config.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let selector = |key| {
        config
            .as_ref()?
            .get(key)?
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.trim_matches('/').to_owned())
    };
    let exact = (analyzed.kind == ArchiveKind::Tar)
        .then(|| selector("tar_member"))
        .flatten();
    let prefix = (analyzed.kind == ArchiveKind::Tar)
        .then(|| selector("archive_path_prefix"))
        .flatten();
    let matches = move |index: usize| match analyzed.tar_paths.get(index) {
        Some(path) => {
            exact.as_ref().is_none_or(|exact| path == exact)
                && prefix.as_ref().is_none_or(|prefix| {
                    path == prefix
                        || path
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                })
        }
        None => exact.is_none() && prefix.is_none(),
    };
    if !(0..analyzed.members.len()).any(&matches) && !analyzed.tar_paths.is_empty() {
        return Err(ParseError::MalformedPayload(
            "TAR selector matched no files".to_owned(),
        ));
    }
    Ok(analyzed
        .members
        .iter()
        .enumerate()
        .filter(move |(idx, _)| matches(*idx))
        .map(|(idx, member)| (analyzed.tar_paths.get(idx).map(String::as_str), member)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defanged_wildcards_keep_their_scope_in_structured_formats() -> Result<(), ParseError> {
        for (mode, feed) in [
            (
                ParserMode::Csv,
                "domain\n*[.]example[.]com\n*(.)example(.)test",
            ),
            (
                ParserMode::Json,
                r#"["*[.]example[.]com","*(.)example(.)test"]"#,
            ),
            (
                ParserMode::ControlD,
                r#"{"rules":[{"PK":"*[.]example[.]com","action":{"do":0,"status":1}},{"PK":"*(.)example(.)test","action":{"do":0,"status":1}}]}"#,
            ),
            (
                ParserMode::Rpz,
                "*[.]example[.]com CNAME .\n*(.)example(.)test CNAME .",
            ),
        ] {
            for selected in [mode, ParserMode::Auto] {
                let parsed = parse_feed(feed, selected, None)?;
                assert_eq!(
                    parsed.wildcard_domains,
                    BTreeSet::from(["example.com".to_owned(), "example.test".to_owned()]),
                    "{selected:?}"
                );
                assert_eq!((parsed.exact_count, parsed.skipped_count), (0, 0));
            }
        }
        Ok(())
    }

    #[test]
    fn auto_dispatches_json_csv_rpz_and_rejects_html() -> Result<(), Box<dyn std::error::Error>> {
        let html = "<html><body>403 Forbidden</body></html>";
        assert_eq!(
            parse_feed(html, ParserMode::Auto, None),
            Err(ParseError::HtmlResponseDetected)
        );

        let json = r#"[{"domain":"ads.example.com"},{"url":"https://track.example.org/p.js"}]"#;
        let parsed_json = parse_feed(json, ParserMode::Auto, None)?;
        assert_eq!(parsed_json.detected_format, "JSON");
        assert_eq!(parsed_json.total_count(), 2);

        let csv =
            "id,url,phish_detail_url\n1,https://bad.example.net/x,https://detail.example.com/1\n";
        let parsed_csv = parse_feed(csv, ParserMode::Auto, None)?;
        assert_eq!(parsed_csv.detected_format, "CSV");
        assert!(parsed_csv.exact_domains.contains("bad.example.net"));
        assert!(!parsed_csv.exact_domains.contains("detail.example.com"));

        for alias in ["CONTROLD", "CONTROL_D", "control-d"] {
            assert_eq!(ParserMode::from_str(alias)?, ParserMode::ControlD);
        }
        assert_eq!(ParserMode::ControlD.as_str(), "CONTROLD");

        let controld_payload = r#"{
            "group": { "group": "Example Threat Folder", "action": { "do": 0, "status": 1 } },
            "rules": [
                { "PK": "*.bad.example.com", "action": { "do": 0, "status": 1 } },
                { "PK": "allow.example.org", "action": { "do": 1, "status": 1 } }
            ]
        }"#;
        let auto_cd = parse_feed(controld_payload, ParserMode::Auto, None)?;
        assert_eq!(auto_cd.detected_format, "CONTROLD");
        assert_eq!(auto_cd.wildcard_count, 1);
        assert_eq!(auto_cd.exact_count, 0);
        assert_eq!(auto_cd.skipped_count, 1);
        assert!(auto_cd.wildcard_domains.contains("bad.example.com"));
        assert!(!auto_cd.wildcard_domains.contains("allow.example.org"));

        let explicit_cd = parse_feed(controld_payload, ParserMode::ControlD, None)?;
        assert_eq!(explicit_cd, auto_cd);
        Ok(())
    }

    #[test]
    fn multi_category_tar_extracts_normalized_parent_slugs() -> Result<(), ParseError> {
        use crate::stream_analyzer::{AnalyzedStream, ArchiveKind};

        let analyzed = AnalyzedStream {
            kind: ArchiveKind::Tar,
            tar_paths: vec![
                "dest/Game/domains".to_owned(),
                "dest/ADS/domains".to_owned(),
            ],
            members: vec![
                b"play.example.com\nsub.play.example.com\n".to_vec(),
                b"track.example.org\n".to_vec(),
            ],
        };

        let parsed = parse_analyzed_stream(&analyzed, ParserMode::Auto, None)?;
        assert_eq!(parsed.categories.len(), 2);
        assert_eq!(
            parsed.categories.get("game"),
            Some(&BTreeSet::from([
                "play.example.com".to_owned(),
                "sub.play.example.com".to_owned(),
            ]))
        );
        assert_eq!(
            parsed.categories.get("ads"),
            Some(&BTreeSet::from(["track.example.org".to_owned()]))
        );

        // Single-category TAR leaves categories empty for backwards compatibility.
        let single = AnalyzedStream {
            kind: ArchiveKind::Tar,
            tar_paths: vec!["onlycat/domains".to_owned(), "onlycat/feed.txt".to_owned()],
            members: vec![b"a.example.com\n".to_vec(), b"b.example.org\n".to_vec()],
        };
        let single_parsed = parse_analyzed_stream(&single, ParserMode::Auto, None)?;
        assert!(single_parsed.categories.is_empty());
        Ok(())
    }
}
