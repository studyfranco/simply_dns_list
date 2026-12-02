//! RFC 4180 header-aware CSV domain/URL parser.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{ParseError, ParseResult, SkipBreakdown, is_feed_comment};
use crate::domain::{extract_domain_from_url, normalize_domain, refang_dots};

const PREFERRED_THREAT_COLUMNS: &[&str] = &[
    "domain",
    "fqdn",
    "hostname",
    "host",
    "ioc_value",
    "ioc",
    "indicator",
    "url",
    "uri",
];

const IGNORED_METADATA_COLUMNS: &[&str] = &[
    "phish_detail_url",
    "urlhaus_link",
    "reference",
    "reporter",
    "details",
    "target",
    "id",
    "phish_id",
];

/// Checks whether `text` begins with a recognizable threat-feed CSV header row (including
/// `#`-prefixed headers used by `URLhaus`).
#[must_use]
pub fn looks_like_csv_with_header(text: &str) -> bool {
    !matches!(find_csv_header_and_body(text, None, None), Ok(None))
}

/// Parses an RFC 4180 CSV document, selecting the threat domain/URL column while ignoring
/// reference/detail columns such as `phish_detail_url` or `urlhaus_link`.
///
/// # Errors
/// Returns [`ParseError::MalformedPayload`] for invalid quoting or an unrecognized target column.
pub fn parse_csv_feed(
    text: &str,
    parser_config_json: Option<&str>,
) -> Result<ParseResult, ParseError> {
    let custom_col = extract_custom_column(parser_config_json);
    let mut exact_domains = BTreeSet::new();
    let mut wildcard_domains = BTreeSet::new();
    let mut stats = SkipBreakdown::default();

    if text.trim().is_empty() {
        return Ok(ParseResult {
            skip_breakdown: Some(stats),
            ..ParseResult::finalize(exact_domains, wildcard_domains, 0, "CSV")
        });
    }

    let selection = select_csv_input(text, custom_col.as_ref(), parser_config_json)?;
    let CsvInput {
        col_idx,
        type_idx,
        body,
        single_column,
    } = selection;

    for row_res in CsvRowIter::new(body) {
        let row = row_res?;
        if type_idx.is_some_and(|idx| {
            !row.get(idx).is_some_and(|cell| {
                matches!(
                    cell.trim().to_ascii_lowercase().as_str(),
                    "domain" | "hostname" | "fqdn" | "url" | "uri"
                )
            })
        }) {
            continue;
        }
        if single_column && row.len() != 1 {
            return Err(ParseError::MalformedPayload(
                "CSV with multiple columns requires a recognized header or column_index".to_owned(),
            ));
        }
        let Some(cell) = row.get(col_idx) else {
            stats.malformed += 1;
            continue;
        };
        let refanged = refang_dots(cell.trim());
        let trimmed = refanged.as_ref();
        if trimmed.is_empty() {
            continue;
        }
        let (domain, set) = if let Some(wild) = trimmed.strip_prefix("*.") {
            (normalize_domain(wild), &mut wildcard_domains)
        } else {
            (extract_domain_from_url(trimmed), &mut exact_domains)
        };
        if let Some(domain) = domain {
            stats.duplicates += usize::from(!set.insert(domain));
        } else {
            stats.reject_candidate(trimmed);
        }
    }

    let mut result = ParseResult::finalize(
        exact_domains,
        wildcard_domains,
        stats.malformed + stats.ip_literals + stats.reserved_local,
        "CSV",
    );
    result.skip_breakdown = Some(stats);
    Ok(result)
}

struct CsvInput<'a> {
    col_idx: usize,
    type_idx: Option<usize>,
    body: &'a str,
    single_column: bool,
}

fn select_csv_input<'a>(
    text: &'a str,
    custom: Option<&CustomColumn>,
    config: Option<&str>,
) -> Result<CsvInput<'a>, ParseError> {
    let has_header = config
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|value| value.get("has_header").and_then(Value::as_bool));
    if has_header != Some(false)
        && let Some(header) = find_csv_header_and_body(text, custom, has_header)?
    {
        return Ok(header);
    }
    let col_idx = match (custom, has_header) {
        (Some(CustomColumn::Index(idx)), Some(false) | None) => *idx,
        (None, Some(false) | None) => 0,
        _ => {
            return Err(ParseError::MalformedPayload(
                "CSV header is missing the configured or recognized threat column".to_owned(),
            ));
        }
    };
    Ok(CsvInput {
        col_idx,
        type_idx: None,
        body: text,
        single_column: custom.is_none(),
    })
}

enum CustomColumn {
    Index(usize),
    Name(String),
}

fn extract_custom_column(parser_config_json: Option<&str>) -> Option<CustomColumn> {
    let raw = parser_config_json?;
    let Value::Object(map) = serde_json::from_str::<Value>(raw).ok()? else {
        return None;
    };
    if let Some(idx) = map.get("column_index").and_then(Value::as_u64) {
        return usize::try_from(idx).ok().map(CustomColumn::Index);
    }
    if let Some(col_val) = map.get("column") {
        if let Some(idx) = col_val.as_u64() {
            return usize::try_from(idx).ok().map(CustomColumn::Index);
        }
        if let Some(s) = col_val.as_str() {
            let trimmed = s.trim();
            if let Ok(idx) = trimmed.parse::<usize>() {
                return Some(CustomColumn::Index(idx));
            }
            if !trimmed.is_empty() {
                return Some(CustomColumn::Name(trimmed.to_ascii_lowercase()));
            }
        }
    }
    None
}

fn find_csv_header_and_body<'a>(
    text: &'a str,
    custom: Option<&CustomColumn>,
    has_header: Option<bool>,
) -> Result<Option<CsvInput<'a>>, ParseError> {
    let mut rest = text.trim_start_matches('\u{feff}');
    while !rest.is_empty() {
        let line_end = rest.find(['\n', '\r']).unwrap_or(rest.len());
        let raw_line = rest[..line_end].trim();
        let record = rest.trim_start();
        rest = rest[line_end..].trim_start_matches(['\n', '\r']);
        if raw_line.is_empty() || (is_feed_comment(raw_line) && !raw_line.starts_with('#')) {
            continue;
        }
        let record = record.strip_prefix('#').map_or(record, str::trim_start);
        let mut rows = CsvRowIter::new(record);
        let cols = match rows.next() {
            Some(Ok(cols)) => cols,
            Some(Err(err))
                if has_header == Some(true)
                    || raw_line.split(',').any(|field| {
                        let name = field
                            .trim()
                            .trim_start_matches('#')
                            .trim()
                            .trim_matches('"');
                        PREFERRED_THREAT_COLUMNS
                            .iter()
                            .any(|key| name.eq_ignore_ascii_case(key))
                    }) =>
            {
                return Err(err);
            }
            _ if raw_line.starts_with('#') => continue,
            _ => return Ok(None),
        };
        let cleaned: Vec<_> = cols
            .iter()
            .map(|col| col.trim().to_ascii_lowercase())
            .collect();
        let find = |name: &str| cleaned.iter().position(|col| col == name);
        let default_col = PREFERRED_THREAT_COLUMNS
            .iter()
            .filter(|name| !IGNORED_METADATA_COLUMNS.contains(name))
            .find_map(|name| find(name));
        let configured_name = match custom {
            Some(CustomColumn::Name(name)) => find(name),
            _ => None,
        };
        if default_col.is_none() && configured_name.is_none() && has_header != Some(true) {
            if raw_line.starts_with('#') {
                continue;
            }
            return Ok(None);
        }
        let col_idx = match custom {
            Some(CustomColumn::Name(_)) => configured_name,
            Some(CustomColumn::Index(idx)) => (*idx < cols.len()).then_some(*idx),
            None => default_col,
        }
        .ok_or_else(|| {
            ParseError::MalformedPayload(
                "CSV header is missing the configured or recognized threat column".to_owned(),
            )
        })?;
        let type_idx = find("indicator").and(find("indicator type"));
        return Ok(Some(CsvInput {
            col_idx,
            type_idx,
            body: &record[rows.pos..],
            single_column: false,
        }));
    }
    Ok(None)
}

struct CsvRowIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    text: &'a str,
}

impl<'a> CsvRowIter<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
            text,
        }
    }
}

impl Iterator for CsvRowIter<'_> {
    type Item = Result<Vec<String>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.pos < self.bytes.len() {
            let rest = &self.text[self.pos..];
            let len = rest.find(['\r', '\n']).unwrap_or(rest.len());
            let line =
                rest[..len].trim_start_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}');
            if !line.is_empty() && !is_feed_comment(line) {
                break;
            }
            self.pos += len + usize::from(len < rest.len());
        }
        if self.pos >= self.bytes.len() {
            return None;
        }

        let mut fields = Vec::new();
        let mut current = String::new();
        let mut in_quotes = false;
        let mut field_was_quoted = false;

        let mut chars = self.text[self.pos..].char_indices().peekable();
        if chars.peek().is_some_and(|(_, ch)| *ch == '\u{feff}') {
            chars.next();
        }
        let mut consumed = self.bytes.len() - self.pos;

        while let Some((idx, ch)) = chars.next() {
            if in_quotes {
                if ch == '"' {
                    if chars.peek().is_some_and(|(_, next_ch)| *next_ch == '"') {
                        current.push('"');
                        let _ = chars.next();
                    } else {
                        in_quotes = false;
                    }
                } else {
                    current.push(ch);
                }
            } else {
                match ch {
                    '"' if current.trim().is_empty() && !field_was_quoted => {
                        current.clear();
                        in_quotes = true;
                        field_was_quoted = true;
                    }
                    '"' => {
                        self.pos = self.bytes.len();
                        return Some(Err(ParseError::MalformedPayload(
                            "CSV row contains unbalanced quotes".to_owned(),
                        )));
                    }
                    ',' => {
                        fields.push(std::mem::take(&mut current));
                        field_was_quoted = false;
                    }
                    '\r' => {
                        if chars.peek().is_some_and(|(_, next_ch)| *next_ch == '\n') {
                            let (_, nl) = chars.next().unwrap_or((idx, '\n'));
                            consumed = idx + ch.len_utf8() + nl.len_utf8();
                        } else {
                            consumed = idx + ch.len_utf8();
                        }
                        break;
                    }
                    '\n' => {
                        consumed = idx + ch.len_utf8();
                        break;
                    }
                    other if field_was_quoted && !other.is_whitespace() => {
                        self.pos = self.bytes.len();
                        return Some(Err(ParseError::MalformedPayload(
                            "unexpected text after closing CSV quote".to_owned(),
                        )));
                    }
                    other => current.push(other),
                }
            }
        }

        self.pos += consumed;
        if in_quotes {
            self.pos = self.bytes.len();
            return Some(Err(ParseError::MalformedPayload(
                "truncated CSV row with unbalanced quotes".to_owned(),
            )));
        }
        fields.push(current);
        Some(Ok(fields))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_phishtank_csv_picking_url_and_never_phish_detail_url()
    -> Result<(), Box<dyn std::error::Error>> {
        let csv = concat!(
            "phish_id,url,phish_detail_url,submission_time,verified,online,target\n",
            "991,\"http://phish.example.com/login?x=1,y=2\",http://phishtank.example.org/phish_detail.php?phish_id=991,2026-11-24T00:00:00+00:00,yes,yes,Other\n",
            "992,https://cred.example.net:8443/steal,http://phishtank.example.org/phish_detail.php?phish_id=992,2026-11-24T00:00:00+00:00,yes,yes,Other\n"
        );
        assert!(looks_like_csv_with_header(csv));
        let res = parse_csv_feed(csv, None)?;
        assert!(res.exact_domains.contains("phish.example.com"));
        assert!(res.exact_domains.contains("cred.example.net"));
        assert!(!res.exact_domains.contains("phishtank.example.org"));
        Ok(())
    }

    #[test]
    fn parses_urlhaus_hash_commented_csv_header() -> Result<(), Box<dyn std::error::Error>> {
        let urlhaus = concat!(
            "# URLhaus CSV export\n",
            "# Terms of use\n",
            "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n",
            "\"1\",\"2026-11-24 10:00:00\",\"http://dropper.example.test/m.bin\",\"online\",\"2026-11-24\",\"malware_download\",\"elf\",\"https://urlhaus.example.org/url/1/\",\"tester\"\n",
            "\"2\",\"2026-11-24 10:01:00\",\"http://192.0.2.99/a.sh\",\"online\",\"2026-11-24\",\"malware_download\",\"sh\",\"https://urlhaus.example.org/url/2/\",\"tester\"\n"
        );
        assert!(looks_like_csv_with_header(urlhaus));
        let res = parse_csv_feed(urlhaus, None)?;
        assert!(res.exact_domains.contains("dropper.example.test"));
        assert!(!res.exact_domains.contains("urlhaus.example.org"));
        assert_eq!(res.skipped_count, 1);
        Ok(())
    }
}
