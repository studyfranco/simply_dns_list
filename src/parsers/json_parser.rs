//! JSON, JSONL, and Control D Custom Rules Folder JSON threat-feed domain parser.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{ParseError, ParseResult, SkipBreakdown};
use crate::domain::{extract_domain_from_url, normalize_domain, refang_dots};

const DEFAULT_THREAT_KEYS: &[&str] = &[
    "domain",
    "fqdn",
    "hostname",
    "host",
    "ioc_value",
    "ioc",
    "url",
    "uri",
];

const WRAPPER_KEYS: &[&str] = &["data", "results", "items", "domains", "entries", "records"];

/// Parses a Control D Custom Rules Folder JSON payload (`{"group": ..., "rules": [{"PK": ...}]}`).
///
/// Only active `BLOCK` rules (`do == 0` and `status != 0` inside an enabled folder where
/// `group.action.status != 0`) are extracted into `wildcard_domains`; `BYPASS` (`1`), `SPOOF` (`2`),
/// `REDIRECT` (`3`), disabled rules, and malformed `PK` entries increment `skipped_count` and are
/// never added to the blocklist.
///
/// # Errors
/// Returns [`ParseError::MalformedPayload`] if `text` is not valid JSON or is not a JSON object
/// containing a `"rules"` array.
pub fn parse_controld_feed(text: &str) -> Result<ParseResult, ParseError> {
    let trimmed = strip_leading_comments(text);
    let root = serde_json::from_str::<Value>(trimmed)
        .map_err(|err| ParseError::MalformedPayload(format!("invalid Control D JSON: {err}")))?;
    let Value::Object(map) = &root else {
        return Err(ParseError::MalformedPayload(
            "Control D payload must be a JSON object".to_owned(),
        ));
    };
    let Some(rules) = map.get("rules").and_then(Value::as_array) else {
        return Err(ParseError::MalformedPayload(
            "Control D JSON object missing 'rules' array".to_owned(),
        ));
    };
    Ok(extract_controld_rules(map, rules))
}

fn looks_like_controld_object(map: &serde_json::Map<String, Value>) -> bool {
    let Some(rules) = map.get("rules").and_then(Value::as_array) else {
        return false;
    };
    map.contains_key("group")
        || rules
            .iter()
            .any(|item| item.as_object().is_some_and(|obj| obj.contains_key("PK")))
}

fn extract_controld_rules(map: &serde_json::Map<String, Value>, rules: &[Value]) -> ParseResult {
    let mut wildcard = BTreeSet::new();
    let mut stats = SkipBreakdown::default();
    if map
        .get("group")
        .and_then(|group| group.get("action"))
        .and_then(|action| action.get("status"))
        .and_then(Value::as_i64)
        == Some(0)
    {
        stats.inactive_controld = rules.len();
    } else {
        for rule in rules {
            let action = rule.get("action");
            let action_type = action
                .and_then(|value| value.get("do"))
                .and_then(Value::as_i64);
            let enabled = action
                .and_then(|value| value.get("status"))
                .and_then(|value| {
                    value
                        .as_i64()
                        .map(|n| n != 0)
                        .or_else(|| value.as_u64().map(|n| n != 0))
                });
            match (action_type, enabled, rule.get("PK").and_then(Value::as_str)) {
                (Some(0), Some(true), Some(raw_pk)) => {
                    let refanged = refang_dots(raw_pk.trim());
                    let trimmed = refanged.as_ref();
                    let candidate = trimmed.strip_prefix("*.").unwrap_or(trimmed);
                    if let Some(domain) = normalize_domain(candidate) {
                        stats.duplicates += usize::from(!wildcard.insert(domain));
                    } else {
                        stats.reject_candidate(trimmed);
                    }
                }
                (Some(1..=3), Some(_), Some(_)) | (Some(0), Some(false), Some(_)) => {
                    stats.inactive_controld += 1;
                }
                _ => stats.malformed += 1,
            }
        }
    }

    let skipped =
        stats.inactive_controld + stats.malformed + stats.ip_literals + stats.reserved_local;
    let mut result = ParseResult::finalize(BTreeSet::new(), wildcard, skipped, "CONTROLD");
    result.skip_breakdown = Some(stats);
    result
}

fn strip_leading_comments(text: &str) -> &str {
    let mut trimmed = text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}');
    while super::is_feed_comment(trimmed) {
        trimmed = trimmed
            .split_once(['\n', '\r'])
            .map_or("", |(_, rest)| rest.trim_start());
    }
    trimmed
}

/// Detects a JSON object or array after initial comments and distinguishes Adblock headers.
#[must_use]
pub fn looks_like_json_payload(text: &str) -> bool {
    let trimmed = strip_leading_comments(text);
    trimmed.starts_with('{')
        || trimmed.strip_prefix('[').is_some_and(|rest| {
            rest.trim_start().starts_with(['{', '[', '"', ']'])
                || serde_json::from_str::<Value>(
                    trimmed.split(['\n', '\r']).next().unwrap_or(trimmed),
                )
                .is_ok_and(|value| value.is_array())
        })
}

/// Parses JSON arrays, JSON objects (including Control D folders and keyed threat maps), or
/// newline-delimited JSONL.
///
/// # Errors
/// Returns [`ParseError::MalformedPayload`] if `text` is neither valid JSON nor valid JSONL.
pub fn parse_json_feed(
    text: &str,
    parser_config_json: Option<&str>,
) -> Result<ParseResult, ParseError> {
    let custom_field = extract_custom_field(parser_config_json);
    let mut exact_domains = BTreeSet::new();
    let mut wildcard_domains = BTreeSet::new();
    let mut stats = SkipBreakdown::default();

    let trimmed = strip_leading_comments(text);
    if trimmed.is_empty() {
        return Ok(json_result(exact_domains, wildcard_domains, stats));
    }

    if let Ok(root) = serde_json::from_str::<Value>(trimmed) {
        if custom_field.is_none()
            && let Value::Object(map) = &root
            && looks_like_controld_object(map)
            && let Some(rules) = map.get("rules").and_then(Value::as_array)
        {
            return Ok(extract_controld_rules(map, rules));
        }

        collect_from_value(
            &root,
            custom_field.as_deref(),
            &mut exact_domains,
            &mut wildcard_domains,
            &mut stats,
        );
        return Ok(json_result(exact_domains, wildcard_domains, stats));
    }

    if trimmed
        .split(['\n', '\r'])
        .filter(|line| !line.trim().is_empty())
        .nth(1)
        .is_none()
    {
        return Err(ParseError::MalformedPayload(
            "invalid JSON document".to_owned(),
        ));
    }

    // Every JSONL record must be a complete object or array.
    let mut parsed_any_line = false;
    for raw_line in trimmed.split(['\n', '\r']) {
        let line = raw_line.trim();
        if line.is_empty() || super::is_feed_comment(line) {
            continue;
        }
        let val = serde_json::from_str::<Value>(line).map_err(|_| {
            ParseError::MalformedPayload("truncated or malformed JSONL line".to_owned())
        })?;
        if !val.is_object() && !val.is_array() {
            return Err(ParseError::MalformedPayload(
                "JSONL line must be an object or array".to_owned(),
            ));
        }
        parsed_any_line = true;
        collect_from_value(
            &val,
            custom_field.as_deref(),
            &mut exact_domains,
            &mut wildcard_domains,
            &mut stats,
        );
    }

    if !parsed_any_line {
        return Err(ParseError::MalformedPayload(
            "payload is neither valid JSON nor JSONL".to_owned(),
        ));
    }

    Ok(json_result(exact_domains, wildcard_domains, stats))
}

fn json_result(
    exact: BTreeSet<String>,
    wildcard: BTreeSet<String>,
    stats: SkipBreakdown,
) -> ParseResult {
    let skipped = stats.ip_literals + stats.reserved_local + stats.scoped_adblock + stats.malformed;
    let mut parsed = ParseResult::finalize(exact, wildcard, skipped, "JSON");
    parsed.skip_breakdown = Some(stats);
    parsed
}

fn extract_custom_field(parser_config_json: Option<&str>) -> Option<String> {
    let raw = parser_config_json?;
    let Value::Object(map) = serde_json::from_str::<Value>(raw).ok()? else {
        return None;
    };
    for key in ["field", "json_field", "path", "json_path"] {
        if let Some(val) = map.get(key).and_then(Value::as_str) {
            let clean = val
                .trim()
                .trim_start_matches("$.")
                .trim_start_matches("$[*].")
                .trim();
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn collect_from_value(
    value: &Value,
    custom_field: Option<&str>,
    exact: &mut BTreeSet<String>,
    wildcard: &mut BTreeSet<String>,
    stats: &mut SkipBreakdown,
) {
    match value {
        Value::String(s) if custom_field.is_none() => record_candidate(s, exact, wildcard, stats),
        Value::Array(items) => {
            for item in items {
                collect_from_value(item, custom_field, exact, wildcard, stats);
            }
        }
        Value::Object(map) => {
            if let Some(field_path) = custom_field {
                if let Some(target) = resolve_dot_path(value, field_path) {
                    collect_from_value(target, None, exact, wildcard, stats);
                } else {
                    stats.malformed += 1;
                }
                return;
            }

            // Prefer explicit threat-indicator fields and ignore metadata/detail URLs.
            let mut matched_threat_key = false;
            for &key in DEFAULT_THREAT_KEYS {
                if let Some(val) = map.get(key) {
                    matched_threat_key = true;
                    if let Some(s) = val.as_str() {
                        record_candidate(s, exact, wildcard, stats);
                    }
                }
            }
            if matched_threat_key {
                return;
            }

            // Recurse into standard wrapper arrays (`data`, `results`, `items`, etc.).
            for &wrapper in WRAPPER_KEYS {
                if let Some(inner) = map.get(wrapper) {
                    collect_from_value(inner, custom_field, exact, wildcard, stats);
                    return;
                }
            }

            // Keyed map fallback (e.g., ThreatFox `{"12345": [{"ioc_value": "..."}]}`): recurse into
            // array/object children only, never arbitrary metadata strings.
            for child in map.values() {
                if is_threat_record(child)
                    || child
                        .as_array()
                        .is_some_and(|items| items.iter().any(is_threat_record))
                {
                    collect_from_value(child, custom_field, exact, wildcard, stats);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn is_threat_record(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| DEFAULT_THREAT_KEYS.iter().any(|key| map.contains_key(*key)))
}

fn resolve_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('.').filter(|s| !s.is_empty()) {
        current = current.get(segment)?;
    }
    Some(current)
}

fn record_candidate(
    raw: &str,
    exact: &mut BTreeSet<String>,
    wildcard: &mut BTreeSet<String>,
    stats: &mut SkipBreakdown,
) {
    let refanged = refang_dots(raw.trim());
    let trimmed = refanged.as_ref();
    if trimmed.is_empty() {
        return;
    }
    let (domain, set) = if let Some(rest) = trimmed.strip_prefix("*.") {
        (normalize_domain(rest), wildcard)
    } else if trimmed.starts_with("||") {
        let Some(domain) = super::line_parsers::adblock_domain(trimmed) else {
            stats.scoped_adblock += 1;
            return;
        };
        (Some(domain), wildcard)
    } else {
        (extract_domain_from_url(trimmed), exact)
    };
    if let Some(domain) = domain {
        stats.duplicates += usize::from(!set.insert(domain));
    } else {
        stats.reject_candidate(trimmed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn parses_phishtank_and_threatfox_shaped_json_ignoring_detail_urls() -> TestResult {
        let phishtank_json = r#"[
            {
                "phish_id": "101",
                "url": "https://login-verify.example.com/auth",
                "phish_detail_url": "http://phishtank.example.org/phish_detail.php?phish_id=101"
            }
        ]"#;
        let res = parse_json_feed(phishtank_json, None)?;
        assert!(res.exact_domains.contains("login-verify.example.com"));
        assert!(!res.exact_domains.contains("phishtank.example.org"));

        let threatfox_json = r#"{
            "1001": [
                { "ioc_value": "c2.example.net", "ioc_type": "domain" },
                { "ioc_value": "http://192.0.2.50:8080/bot", "ioc_type": "url" }
            ]
        }"#;
        let tf = parse_json_feed(threatfox_json, None)?;
        assert!(tf.exact_domains.contains("c2.example.net"));
        assert_eq!(tf.skipped_count, 1);
        Ok(())
    }

    #[test]
    fn controld_folder_extracts_active_blocks_and_skips_non_block_or_disabled() -> TestResult {
        let folder = r#"{
            "group": {
                "group": "Example Threat Folder",
                "action": { "do": 0, "status": 1 }
            },
            "rules": [
                { "PK": "bad.example.com", "action": { "do": 0, "status": 1 } },
                { "PK": "*.wild.example.org", "action": { "do": 0, "status": -1 } },
                { "PK": "WILD.EXAMPLE.ORG", "action": { "do": 0, "status": 1 } },
                { "PK": "no-action.example.test" },
                { "PK": "no-do.example.test", "action": { "status": 1 } },
                { "PK": "no-status.example.test", "action": { "do": 0 } },
                { "PK": "string-do.example.test", "action": { "do": "0", "status": 1 } },
                { "PK": "float-do.example.test", "action": { "do": 0.0, "status": 1 } },
                { "PK": "float-status.example.test", "action": { "do": 0, "status": 1.0 } },
                { "PK": "bool-status.example.test", "action": { "do": 0, "status": true } },
                { "PK": "array-action.example.test", "action": [{ "do": 0, "status": 1 }] },
                { "PK": "bypass.example.net", "action": { "do": 1, "status": 1 } },
                { "PK": "spoof.example.test", "action": { "do": 2, "status": 1 } },
                { "PK": "redirect.example.com", "action": { "do": 3, "status": 1 } },
                { "PK": "disabled.example.org", "action": { "do": 0, "status": 0 } },
                { "PK": "192.0.2.99", "action": { "do": 0, "status": 1 } }
            ]
        }"#;

        let explicit = parse_controld_feed(folder)?;
        assert_eq!(explicit.detected_format, "CONTROLD");
        assert_eq!(explicit.exact_count, 0);
        assert_eq!(explicit.wildcard_count, 2);
        assert_eq!(explicit.skipped_count, 13);
        assert_eq!(
            explicit.skip_breakdown,
            Some(SkipBreakdown {
                ip_literals: 1,
                inactive_controld: 4,
                malformed: 8,
                duplicates: 1,
                ..SkipBreakdown::default()
            })
        );
        assert!(explicit.wildcard_domains.contains("bad.example.com"));
        assert!(explicit.wildcard_domains.contains("wild.example.org"));
        assert!(!explicit.wildcard_domains.contains("bypass.example.net"));
        assert!(!explicit.wildcard_domains.contains("spoof.example.test"));
        assert!(!explicit.wildcard_domains.contains("redirect.example.com"));
        assert!(!explicit.wildcard_domains.contains("disabled.example.org"));

        let auto_json = parse_json_feed(folder, None)?;
        assert_eq!(auto_json, explicit);
        Ok(())
    }

    #[test]
    fn controld_disabled_group_and_malformed_inputs_behave_strictly() -> TestResult {
        let disabled_group = r#"{
            "group": {
                "group": "Paused Folder",
                "action": { "do": 0, "status": 0 }
            },
            "rules": [
                { "PK": "bad.example.com", "action": { "do": 0, "status": 1 } },
                { "PK": "more.example.org", "action": { "do": 0, "status": 1 } }
            ]
        }"#;
        let paused = parse_controld_feed(disabled_group)?;
        assert_eq!(paused.detected_format, "CONTROLD");
        assert_eq!(paused.total_count(), 0);
        assert_eq!(paused.skipped_count, 2);
        assert_eq!(
            paused.skip_breakdown,
            Some(SkipBreakdown {
                inactive_controld: 2,
                ..SkipBreakdown::default()
            })
        );

        assert!(matches!(
            parse_controld_feed("not valid json"),
            Err(ParseError::MalformedPayload(_))
        ));
        assert!(matches!(
            parse_controld_feed(r#"[{"domain":"ads.example.com"}]"#),
            Err(ParseError::MalformedPayload(_))
        ));
        assert!(matches!(
            parse_controld_feed(r#"{"domains":["ads.example.com"]}"#),
            Err(ParseError::MalformedPayload(_))
        ));
        Ok(())
    }
}
