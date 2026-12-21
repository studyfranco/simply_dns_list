//! SSRF-safe feed fetcher, Last-Known-Good snapshot persistence, dry-run `test-fetch`, and
//! background group/exclusion refresh scheduler.

use std::collections::{BTreeSet, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{StreamExt as _, stream};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, QueryFilter, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cache::SourceDomainSnapshot;
use crate::crypto::sha256_hex;
use crate::decompress::{
    DecompressError, canonical_snapshot_with_categories, decode_snapshot_gzip,
    decompress_snapshot_gzip, gzip_canonical,
};
use crate::entities::{
    exclusion_entry, exclusion_group, exclusion_snapshot, exclusion_source,
    exclusion_source_snapshot, list_group, list_source,
    prelude::{
        ExclusionEntry, ExclusionGroup, ExclusionSnapshot, ExclusionSource,
        ExclusionSourceSnapshot, ListGroup, ListSource, SourceSnapshot, SyncLog,
    },
    source_snapshot, sync_log,
};
use crate::error::AppError;
use crate::parsers::{ParseResult, ParserMode, SkipBreakdown, parse_analyzed_stream, parse_feed};
use crate::retry::{backoff_with_jitter, is_transient_status, parse_retry_after};
use crate::state::AppState;
use crate::stream_analyzer::{AnalyzedStream, stream_and_analyze_response};

const MAX_REDIRECTS: usize = 5;
const MAX_FETCH_RETRIES: u32 = 2;
const RETRY_BASE_DELAY: Duration = Duration::from_millis(250);
const SAMPLE_LIMIT: usize = 50;
const MAX_SCHEDULED_REFRESHES: usize = 4;

/// Returns `true` if `ip` belongs to a loopback, private, link-local, CGNAT, multicast, broadcast,
/// documentation, or reserved range blocked by SSRF protections.
#[must_use]
pub fn is_ssrf_blocked_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
                || v4.octets()[0] == 0
                || v4.octets()[..3] == [192, 0, 0]
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || segs[..6] == [0, 0, 0, 0, 0, 0]
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
                || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0)
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010)
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || segs[0] == 0x2002
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1)
        }
    }
}

/// Validates an outbound feed URL against scheme and SSRF IP/DNS restrictions.
///
/// # Errors
/// Returns an error message when the URL scheme is not `http`/`https`, host is missing, or DNS
/// resolves to a blocked address while `allow_private` is `false`.
pub async fn validate_feed_url(url_str: &str, allow_private: bool) -> Result<reqwest::Url, String> {
    let parsed = parse_feed_url(url_str, allow_private)?;
    if !allow_private && let Some(url::Host::Domain(host)) = parsed.host() {
        resolve_feed_host(host, false).await.map_err(|_| {
            "blocked source URL: DNS lookup failed or returned a restricted/private address"
                .to_owned()
        })?;
    }
    Ok(parsed)
}

fn parse_feed_url(url_str: &str, allow_private: bool) -> Result<reqwest::Url, String> {
    let trimmed = url_str.trim();
    if trimmed.chars().any(char::is_control) {
        return Err(
            "invalid source URL: must not contain control characters or newlines".to_owned(),
        );
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid source URL: {e}"))?;
    validate_feed_target(&parsed, allow_private)?;
    Ok(parsed)
}

fn validate_feed_target(url: &reqwest::Url, allow_private: bool) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err("blocked source URL: only http and https schemes are permitted".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(
            "blocked source URL: embedded userinfo credentials are not permitted".to_owned(),
        );
    }
    let ip = match url.host() {
        None => return Err("blocked source URL: missing host".to_owned()),
        Some(url::Host::Domain(_)) => return Ok(()),
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
    };
    if !allow_private && is_ssrf_blocked_ip(ip) {
        return Err(format!(
            "blocked source URL: target IP '{ip}' is in a restricted/private range"
        ));
    }
    Ok(())
}

pub(crate) struct FeedResolver {
    pub(crate) allow_private: bool,
}

impl reqwest::dns::Resolve for FeedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        Box::pin(async move {
            let addrs = resolve_feed_host(name.as_str(), allow_private).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

async fn resolve_feed_host(host: &str, allow_private: bool) -> io::Result<Vec<SocketAddr>> {
    // Reqwest connects to these addresses directly and retains the URL hostname for HTTP and TLS.
    let addrs = tokio::net::lookup_host((host, 0)).await?.collect();
    validate_feed_addresses(addrs, allow_private)
}

fn validate_feed_addresses(
    addrs: Vec<SocketAddr>,
    allow_private: bool,
) -> io::Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "host resolved to no addresses",
        ));
    }
    if !allow_private && let Some(blocked) = addrs.iter().find(|addr| is_ssrf_blocked_ip(addr.ip()))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "host resolved to restricted/private address '{}'",
                blocked.ip()
            ),
        ));
    }
    Ok(addrs)
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn url_origin_key(url: &reqwest::Url) -> (&str, Option<&str>, Option<u16>) {
    (url.scheme(), url.host_str(), url.port_or_known_default())
}

/// Resolves a redirect `Location` against `current_url`, rejecting HTTPS-to-HTTP downgrades and
/// validating the destination against scheme and SSRF rules.
///
/// # Errors
/// Returns an error message if `location` is malformed, downgrades HTTPS to HTTP, or fails SSRF checks.
pub async fn resolve_redirect_url(
    current_url: &reqwest::Url,
    location: &str,
    allow_private: bool,
) -> Result<reqwest::Url, String> {
    let next_url = parse_redirect_url(current_url, location, allow_private)?;
    validate_feed_url(next_url.as_str(), allow_private).await
}

fn parse_redirect_url(
    current_url: &reqwest::Url,
    location: &str,
    allow_private: bool,
) -> Result<reqwest::Url, String> {
    if location.chars().any(char::is_control) {
        return Err("invalid redirect Location: must not contain control characters".to_owned());
    }
    let next_url = current_url
        .join(location)
        .map_err(|e| format!("invalid redirect Location: {e}"))?;
    if current_url.scheme() == "https" && next_url.scheme() != "https" {
        return Err("blocked redirect: refusing HTTPS-to-HTTP downgrade".to_owned());
    }
    validate_feed_target(&next_url, allow_private)?;
    Ok(next_url)
}

fn is_forbidden_custom_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("upgrade")
}

fn validate_header_value_str(label: &str, value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!(
            "{label} must not contain control characters or newlines"
        ));
    }
    reqwest::header::HeaderValue::from_str(value)
        .map(|_| ())
        .map_err(|e| format!("{label} is not a valid HTTP header value: {e}"))
}

/// Validates optional `user_agent` and `parser_config_json` HTTP header settings against CRLF,
/// control-character injection, invalid HTTP header syntax, and framing/host overrides.
///
/// # Errors
/// Returns an error message when any header name or value is unsafe or malformed.
pub fn validate_fetch_headers_config(
    explicit_ua: Option<&str>,
    parser_config_json: Option<&str>,
) -> Result<(), String> {
    ExtraFetchHeaders::from_options(explicit_ua, parser_config_json).map(|_| ())
}

pub(crate) fn validate_single_auth_header(name: &str, value: &str) -> Result<String, String> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err("auth_header_name must not be empty".to_owned());
    }
    let header_name = reqwest::header::HeaderName::from_bytes(trimmed_name.as_bytes())
        .map_err(|e| format!("invalid auth_header_name '{trimmed_name}': {e}"))?;
    if is_forbidden_custom_header(header_name.as_str())
        || header_name == reqwest::header::IF_NONE_MATCH
        || header_name == reqwest::header::IF_MODIFIED_SINCE
    {
        return Err(format!("custom header '{header_name}' is not permitted"));
    }
    let trimmed_value = value.trim();
    if trimmed_value.is_empty() {
        return Err("auth_header_value must not be empty".to_owned());
    }
    validate_header_value_str(header_name.as_str(), trimmed_value)?;
    Ok(trimmed_name.to_owned())
}

pub(crate) fn validate_exclusion_parser_settings(
    config: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(trimmed) = config.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    if !trimmed.starts_with('{') {
        return Err("parser_config_json must be a valid JSON object".to_owned());
    }
    let map = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(trimmed)
        .map_err(|_| "parser_config_json must be a valid JSON object".to_owned())?;
    if map.contains_key("headers") || map.contains_key("user_agent") {
        return Err(
            "use auth_header_name and auth_header_value instead of embedding headers in parser_config_json"
                .to_owned(),
        );
    }
    RemoteSourceOptions::from_config(Some(trimmed))?;
    Ok((!map.is_empty()).then(|| serde_json::Value::Object(map).to_string()))
}

#[derive(Default)]
struct OriginHeaders(reqwest::header::HeaderMap);

impl<'de> Deserialize<'de> for OriginHeaders {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error as _, MapAccess, Visitor};
        struct HeadersVisitor;
        impl<'de> Visitor<'de> for HeadersVisitor {
            type Value = OriginHeaders;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object with unique HTTP header names and string values")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                use reqwest::header::{HeaderName, HeaderValue};
                let mut headers = reqwest::header::HeaderMap::new();
                while let Some((raw_name, value)) = map.next_entry::<String, String>()? {
                    let name =
                        HeaderName::from_bytes(raw_name.as_bytes()).map_err(M::Error::custom)?;
                    if headers.contains_key(&name) {
                        return Err(M::Error::custom(format!(
                            "duplicate custom header '{name}'"
                        )));
                    }
                    if is_forbidden_custom_header(name.as_str()) {
                        return Err(M::Error::custom(format!(
                            "custom header '{name}' is not permitted"
                        )));
                    }
                    validate_header_value_str(name.as_str(), &value).map_err(M::Error::custom)?;
                    headers.insert(
                        name,
                        HeaderValue::from_str(value.trim()).map_err(M::Error::custom)?,
                    );
                }
                Ok(OriginHeaders(headers))
            }
        }
        deserializer.deserialize_map(HeadersVisitor)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ExtraFetchHeaders {
    user_agent: String,
    headers: OriginHeaders,
}

impl ExtraFetchHeaders {
    fn from_options(
        explicit_ua: Option<&str>,
        parser_config_json: Option<&str>,
    ) -> Result<Self, String> {
        let parse = |raw: &str| {
            if !raw.starts_with('{') {
                return Err("parser_config_json must be a JSON object".to_owned());
            }
            serde_json::from_str::<Self>(raw)
                .map_err(|_| "Invalid custom outbound header settings".to_owned())
        };
        let mut config = parser_config_json
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(parse)
            .transpose()?
            .unwrap_or_default();
        validate_header_value_str("parser_config_json.user_agent", &config.user_agent)?;
        if let Some(value) = explicit_ua {
            validate_header_value_str("user_agent", value)?;
        }
        let headers = &mut config.headers.0;
        let custom_ua = headers.remove(reqwest::header::USER_AGENT);
        if let Some(agent) = [
            explicit_ua,
            Some(config.user_agent.as_str()),
            custom_ua.as_ref().and_then(|ua| ua.to_str().ok()),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        {
            let agent =
                reqwest::header::HeaderValue::from_str(agent).map_err(|err| err.to_string())?;
            headers.insert(reqwest::header::USER_AGENT, agent);
        }
        headers.remove(reqwest::header::IF_NONE_MATCH);
        headers.remove(reqwest::header::IF_MODIFIED_SINCE);
        Ok(config)
    }
}

enum RemoteFetchOutcome {
    NotModified,
    Downloaded {
        http_status: u16,
        etag: Option<String>,
        last_modified: Option<String>,
        analyzed: AnalyzedStream,
    },
}

#[derive(Default)]
struct ConditionalHeaders<'a> {
    etag: Option<&'a str>,
    last_modified: Option<&'a str>,
}

struct FetchRemoteParams<'a> {
    state: &'a AppState,
    initial_url: reqwest::Url,
    extra: &'a ExtraFetchHeaders,
    conditional: ConditionalHeaders<'a>,
    timeout: Duration,
}

fn build_hop_request(
    http: &reqwest::Client,
    url: &reqwest::Url,
    extra: &ExtraFetchHeaders,
    conditional: &ConditionalHeaders<'_>,
    same_origin: bool,
) -> Result<(reqwest::Request, bool), reqwest::Error> {
    use reqwest::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};

    let mut req = http.get(url.clone());
    let mut sent_validator = false;
    if same_origin {
        req = req.headers(extra.headers.0.clone());
        for (name, value) in [
            (
                IF_NONE_MATCH,
                conditional.etag.filter(|value| valid_etag(value)),
            ),
            (IF_MODIFIED_SINCE, conditional.last_modified),
        ] {
            if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                req = req.header(name, value);
                sent_validator = true;
            }
        }
    }
    Ok((req.build()?, sent_validator))
}

fn valid_etag(value: &str) -> bool {
    let value = value.strip_prefix("W/").unwrap_or(value);
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|opaque| {
            opaque
                .bytes()
                .all(|byte| byte == b'!' || (0x23..=0x7e).contains(&byte))
        })
}

fn follow_redirect_hop(
    resp: &reqwest::Response,
    current_url: &reqwest::Url,
    redirects: usize,
    allow_private: bool,
) -> Result<reqwest::Url, FetchError> {
    let code = Some(resp.status().as_u16());
    if redirects >= MAX_REDIRECTS {
        return Err((
            code,
            format!("too many redirects (exceeded {MAX_REDIRECTS} hops)"),
        ));
    }
    let Some(loc) = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err((
            code,
            format!("redirect status {} missing Location header", resp.status()),
        ));
    };
    parse_redirect_url(current_url, loc, allow_private).map_err(|e| (code, e))
}

type FetchError = (Option<u16>, String);

enum HopOutcome {
    Complete(RemoteFetchOutcome),
    Redirect(reqwest::Url),
    Retry {
        status: Option<u16>,
        delay: Option<Duration>,
        reason: &'static str,
    },
}

async fn fetch_remote_bytes(
    params: FetchRemoteParams<'_>,
) -> Result<RemoteFetchOutcome, FetchError> {
    let started = tokio::time::Instant::now();
    let timeout = params.timeout;
    tokio::time::timeout(timeout, fetch_remote_with_retries(params, started))
        .await
        .map_err(|_| (None, "upstream fetch exceeded total deadline".to_owned()))?
}

async fn fetch_remote_with_retries(
    params: FetchRemoteParams<'_>,
    started: tokio::time::Instant,
) -> Result<RemoteFetchOutcome, FetchError> {
    let initial_origin = url_origin_key(&params.initial_url);
    let mut current_url = params.initial_url.clone();
    let mut redirects = 0;
    let mut attempt = 0;
    loop {
        let same_origin = url_origin_key(&current_url) == initial_origin;
        match fetch_hop(&params, &current_url, redirects, attempt, same_origin).await? {
            HopOutcome::Complete(outcome) => return Ok(outcome),
            HopOutcome::Redirect(next_url) => {
                current_url = next_url;
                redirects += 1;
                attempt = 0;
            }
            HopOutcome::Retry {
                status,
                delay,
                reason,
            } => {
                attempt += 1;
                let delay = delay.unwrap_or_else(|| backoff_with_jitter(RETRY_BASE_DELAY, attempt));
                if delay >= params.timeout.saturating_sub(started.elapsed()) {
                    return Err((
                        status,
                        "upstream retry delay exceeds remaining fetch deadline".to_owned(),
                    ));
                }
                tracing::debug!(
                    hop = redirects,
                    status,
                    attempt,
                    ?delay,
                    reason,
                    "Retrying upstream feed"
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn fetch_hop(
    params: &FetchRemoteParams<'_>,
    url: &reqwest::Url,
    redirects: usize,
    attempt: u32,
    same_origin: bool,
) -> Result<HopOutcome, FetchError> {
    let client = &params.state.http_client;
    let config = &params.state.config;
    let no_validators = ConditionalHeaders::default();
    // Validators belong to the configured resource, including its path.
    let conditional = if redirects == 0 {
        &params.conditional
    } else {
        &no_validators
    };
    let (request, sent_validator) =
        build_hop_request(client, url, params.extra, conditional, same_origin).map_err(|err| {
            (
                None,
                format!("Invalid upstream request: {}", err.without_url()),
            )
        })?;
    let permits = params
        .state
        .feed_host_permits(url.host_str().unwrap_or_default());
    let _permit = permits
        .acquire()
        .await
        .map_err(|_| (None, "upstream host request queue closed".to_owned()))?;
    let can_retry = attempt < MAX_FETCH_RETRIES;
    let response = match client.execute(request).await {
        Ok(response) => response,
        Err(err)
            if can_retry
                && (err.is_timeout() || err.is_connect() || err.is_request() || err.is_body()) =>
        {
            return Ok(HopOutcome::Retry {
                status: None,
                delay: None,
                reason: "transport",
            });
        }
        Err(err) => return Err((None, format!("HTTP request failed: {}", err.without_url()))),
    };
    let status = response.status().as_u16();
    match status {
        304 if sent_validator => Ok(HopOutcome::Complete(RemoteFetchOutcome::NotModified)),
        304 => Err((
            Some(304),
            "unexpected 304 Not Modified without conditional headers".to_owned(),
        )),
        200 => match download_feed_body(response, config.max_decompressed_bytes, redirects == 0)
            .await
        {
            Ok(downloaded) => Ok(HopOutcome::Complete(downloaded)),
            Err(err) if err.is_retryable() && can_retry => Ok(HopOutcome::Retry {
                status: Some(status),
                delay: None,
                reason: "response body",
            }),
            Err(err) => Err((Some(status), err.to_string())),
        },
        _ if is_redirect_status(response.status()) => {
            follow_redirect_hop(&response, url, redirects, config.allow_private_feed_targets)
                .map(HopOutcome::Redirect)
        }
        _ if is_transient_status(status) && can_retry => {
            let delay = match status {
                429 | 503 => response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| parse_retry_after(value, time::OffsetDateTime::now_utc())),
                _ => None,
            };
            Ok(HopOutcome::Retry {
                status: Some(status),
                delay,
                reason: "HTTP status",
            })
        }
        _ => Err((
            Some(status),
            format!("upstream returned non-200 status {}", response.status()),
        )),
    }
}

async fn download_feed_body(
    response: reqwest::Response,
    max_decompressed_bytes: u64,
    retain_validators: bool,
) -> Result<RemoteFetchOutcome, DecompressError> {
    let status = response.status().as_u16();
    let validator = |header| {
        if !retain_validators {
            return None;
        }
        response
            .headers()
            .get(header)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let etag = validator(reqwest::header::ETAG).filter(|value| valid_etag(value));
    let last_modified = validator(reqwest::header::LAST_MODIFIED);
    let analyzed = stream_and_analyze_response(response, max_decompressed_bytes).await?;
    Ok(RemoteFetchOutcome::Downloaded {
        http_status: status,
        etag,
        last_modified,
        analyzed,
    })
}

/// Input parameters for `POST /api/sources/test-fetch`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestFetchRequest {
    /// Optional remote URL to fetch and parse.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Optional inline content sample to parse directly without network I/O.
    #[serde(default)]
    pub manual_content: Option<String>,
    /// Parser mode (`"AUTO"` by default).
    #[serde(default)]
    pub parser_mode: Option<String>,
    /// Optional JSON parser/header config.
    #[serde(default)]
    pub parser_config_json: Option<String>,
    /// Optional write-only HTTP header map.
    #[serde(default)]
    pub outbound_headers: Option<Box<serde_json::value::RawValue>>,
    /// Optional custom `User-Agent`.
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response returned by `POST /api/sources/test-fetch`.
#[derive(Clone, Debug, Serialize)]
pub struct TestFetchResponse {
    /// Upstream HTTP status code when `source_url` was fetched.
    pub http_status: Option<u16>,
    /// Detected or explicit format identifier.
    pub detected_format: Option<String>,
    /// Unique exact domains parsed.
    pub exact_domains_count: usize,
    /// Unique wildcard domains parsed.
    pub wildcard_domains_count: usize,
    /// Total unique domains (`exact + wildcard`).
    pub total_domains_count: usize,
    /// Skipped non-comment lines/records.
    pub skipped_lines_count: usize,
    /// Optional parser-specific outcome counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_breakdown: Option<SkipBreakdown>,
    /// Elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Up to 50 sample exact domains.
    pub exact_sample: Vec<String>,
    /// Up to 50 sample wildcard domains.
    pub wildcard_sample: Vec<String>,
    /// Diagnostic error string when fetching or parsing failed, or an empty remote feed was rejected.
    pub error: Option<String>,
}

/// Executes a stateless dry-run fetch and/or parse without persisting any snapshot.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if neither `source_url` nor `manual_content` is supplied,
/// `parser_mode` is invalid, or `source_url` fails URL/SSRF validation.
pub async fn test_fetch_dry_run(
    state: &AppState,
    req: TestFetchRequest,
) -> Result<TestFetchResponse, AppError> {
    let mode = match req
        .parser_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            ParserMode::from_str(raw).map_err(|e| AppError::InvalidInput(e.to_string()))?
        }
        None => ParserMode::Auto,
    };

    let options = RemoteSourceOptions::from_config(req.parser_config_json.as_deref())
        .map_err(AppError::InvalidInput)?;
    let started = Instant::now();
    if let Some(url_str) = req
        .source_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_fetch_headers_config(req.user_agent.as_deref(), req.parser_config_json.as_deref())
            .map_err(AppError::InvalidInput)?;
        let settings =
            crate::credentials::split_parser_settings(req.parser_config_json.as_deref())?;
        let raw =
            crate::credentials::merge_headers(settings.headers, req.outbound_headers.as_deref())?;
        let extra = ExtraFetchHeaders::from_options(req.user_agent.as_deref(), raw.as_deref())
            .map_err(AppError::InvalidInput)?;
        let timeout = Duration::from_secs(state.config.fetch_timeout_seconds);
        let validated = match tokio::time::timeout(
            timeout.saturating_sub(started.elapsed()),
            validate_feed_url(url_str, state.config.allow_private_feed_targets),
        )
        .await
        {
            Ok(result) => result.map_err(AppError::InvalidInput)?,
            Err(_) => {
                return Ok(empty_error_test_response(
                    None,
                    "upstream DNS validation exceeded total fetch deadline".to_owned(),
                    started.elapsed(),
                ));
            }
        };
        match fetch_remote_bytes(FetchRemoteParams {
            state,
            initial_url: validated,
            extra: &extra,
            conditional: ConditionalHeaders::default(),
            timeout: timeout.saturating_sub(started.elapsed()),
        })
        .await
        {
            Ok(RemoteFetchOutcome::Downloaded {
                http_status,
                analyzed,
                ..
            }) => {
                let parsed =
                    parse_analyzed_stream(&analyzed, mode, req.parser_config_json.as_deref());
                Ok(test_response_with_policy(
                    state,
                    &options,
                    Some(http_status),
                    parsed,
                    started.elapsed(),
                ))
            }
            Ok(RemoteFetchOutcome::NotModified) => Ok(empty_error_test_response(
                Some(304),
                "unexpected 304 Not Modified".to_owned(),
                started.elapsed(),
            )),
            Err((status, err_msg)) => Ok(empty_error_test_response(
                status,
                err_msg,
                started.elapsed(),
            )),
        }
    } else if let Some(manual) = req.manual_content.as_deref() {
        let parsed = parse_feed(manual, mode, req.parser_config_json.as_deref());
        Ok(test_response_with_policy(
            state,
            &options,
            None,
            parsed,
            started.elapsed(),
        ))
    } else {
        Err(AppError::InvalidInput(
            "provide either source_url or manual_content".to_owned(),
        ))
    }
}

fn test_response_with_policy(
    state: &AppState,
    options: &RemoteSourceOptions,
    http_status: Option<u16>,
    parsed: Result<ParseResult, crate::parsers::ParseError>,
    elapsed: Duration,
) -> TestFetchResponse {
    let parsed = parsed.map(|result| filter_protected_suffixes(state, result));
    let validation_error = parsed.as_ref().ok().and_then(|result| {
        let count = result.total_count();
        options.check_min_domains(count).err().or_else(|| {
            http_status.and_then(|_| remote_empty_payload_error(count, options.allow_empty))
        })
    });
    let mut response = build_test_response_from_parse(http_status, parsed, elapsed);
    response.error = response.error.or(validation_error);
    response
}

fn build_test_response_from_parse(
    http_status: Option<u16>,
    parsed: Result<ParseResult, crate::parsers::ParseError>,
    elapsed: Duration,
) -> TestFetchResponse {
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    match parsed {
        Ok(res) => TestFetchResponse {
            http_status,
            detected_format: Some(res.detected_format.clone()),
            exact_domains_count: res.exact_count,
            wildcard_domains_count: res.wildcard_count,
            total_domains_count: res.total_count(),
            skipped_lines_count: res.skipped_count,
            skip_breakdown: res.skip_breakdown,
            duration_ms,
            exact_sample: res.exact_domains.into_iter().take(SAMPLE_LIMIT).collect(),
            wildcard_sample: res
                .wildcard_domains
                .into_iter()
                .take(SAMPLE_LIMIT)
                .collect(),
            error: None,
        },
        Err(err) => empty_error_test_response(http_status, err.to_string(), elapsed),
    }
}

fn empty_error_test_response(
    http_status: Option<u16>,
    error: String,
    elapsed: Duration,
) -> TestFetchResponse {
    TestFetchResponse {
        http_status,
        detected_format: None,
        exact_domains_count: 0,
        wildcard_domains_count: 0,
        total_domains_count: 0,
        skipped_lines_count: 0,
        skip_breakdown: None,
        duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        exact_sample: Vec::new(),
        wildcard_sample: Vec::new(),
        error: Some(error),
    }
}

/// Summary outcome returned after refreshing a source, group, or exclusion group.
#[derive(Clone, Debug, Serialize)]
pub struct SyncExecutionSummary {
    /// `"SUCCESS"`, `"NOT_MODIFIED"`, `"HELD"`, `"DEGRADED"`, or `"FAILED"`.
    pub status: String,
    /// Detected format, if applicable.
    pub detected_format: Option<String>,
    /// Active exact domain count after refresh.
    pub exact_domains_count: i64,
    /// Active wildcard domain count after refresh.
    pub wildcard_domains_count: i64,
    /// Active total domain count (`exact + wildcard`).
    pub total_domains_count: i64,
    /// Skipped lines count from latest parse.
    pub skipped_lines_count: i64,
    /// Elapsed wall-clock duration in milliseconds.
    pub duration_ms: i64,
    /// Diagnostic error message if degraded or failed.
    pub error_message: Option<String>,
}

/// Refreshes a single source and retains any existing snapshot on failure.
/// Records the result in sync logs and reconciles group counts and compiled feeds.
///
/// # Errors
/// Returns [`AppError`] if the source does not exist, is being edited, or persistence fails.
pub async fn sync_single_source(
    state: &AppState,
    source_id: Uuid,
    trigger_type: &str,
) -> Result<SyncExecutionSummary, AppError> {
    let _refresh = state.source_refreshes.claim(source_id)?;
    sync_claimed_source(state, source_id, trigger_type).await
}

// Also used by source edits that already hold the same resource reservation.
pub(crate) async fn sync_claimed_source(
    state: &AppState,
    source_id: Uuid,
    trigger_type: &str,
) -> Result<SyncExecutionSummary, AppError> {
    let started = Instant::now();
    let src = ListSource::find_by_id(source_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let existing_snap = SourceSnapshot::find_by_id(source_id).one(&state.db).await?;
    let config = src.parser_config_json.as_deref();
    let mode = ParserMode::from_str(&src.parser_mode).unwrap_or(ParserMode::Auto);

    let outcome = match RemoteSourceOptions::from_config(config) {
        Ok(options) if src.source_kind == "MANUAL" => {
            let manual = src.manual_content.as_deref().unwrap_or("");
            parse_feed(manual, mode, config)
                .map_err(|err| err.to_string())
                .and_then(|parsed| {
                    options.check_min_domains(effective_parsed_count(state, &parsed))?;
                    SourceFetchStage::parsed(
                        parsed,
                        None,
                        None,
                        state.config.max_decompressed_bytes,
                    )
                })
        }
        Ok(options) if options.hold => Ok(SourceFetchStage::Held(None)),
        Ok(options) => {
            fetch_and_parse_remote_source(state, &src, mode, existing_snap.as_ref(), &options).await
        }
        Err(error) => Err(error),
    };

    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let now = crate::timestamps::now_utc();
    let group_id = src.group_id;
    let target_name = src.name.clone();

    let summary = match outcome {
        Ok(SourceFetchStage::NotModified) => {
            state.dns_cache.retry_dirty_recompile(&state.db).await?;
            record_source_not_modified(&state.db, src, duration_ms, now).await?
        }
        Ok(SourceFetchStage::Held(reason)) => {
            update_source_sync_status(&state.db, &src, "HELD", reason.clone(), now).await?;
            source_status_summary(&src, "HELD", reason, duration_ms)
        }
        Ok(SourceFetchStage::Parsed {
            parsed,
            canonical,
            etag,
            last_modified,
        }) => {
            persist_valid_source_snapshot(
                state,
                PersistSourceSnapshotArgs {
                    src,
                    previous_digest: existing_snap
                        .as_ref()
                        .map(|snap| snap.content_sha256.as_str()),
                    canonical,
                    parsed: *parsed,
                    etag,
                    last_modified,
                    duration_ms,
                    now,
                },
            )
            .await?
        }
        Err(err_msg) => {
            record_source_failure(
                &state.db,
                src,
                existing_snap.as_ref(),
                err_msg,
                duration_ms,
                now,
            )
            .await?
        }
    };

    refresh_group_cached_counts(state, group_id).await?;
    write_sync_log(
        &state.db,
        SyncLogTarget {
            group_id: Some(group_id),
            source_id: Some(source_id),
            exclusion_group_id: None,
            trigger_type,
            target_name: &target_name,
        },
        &summary,
        now,
    )
    .await?;

    Ok(summary)
}

async fn update_current_source(
    db: &impl ConnectionTrait,
    src: &list_source::Model,
    active: list_source::ActiveModel,
) -> Result<(), AppError> {
    let updated = ListSource::update_many()
        .set(active)
        .filter(list_source::Column::Id.eq(src.id))
        .filter(list_source::Column::UpdatedAt.eq(src.updated_at))
        .exec(db)
        .await?;
    if updated.rows_affected != 1 {
        return Err(AppError::Conflict(
            "Source changed while its refresh was running".to_owned(),
        ));
    }
    Ok(())
}

async fn record_source_not_modified(
    db: &DatabaseConnection,
    src: list_source::Model,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
) -> Result<SyncExecutionSummary, AppError> {
    update_source_sync_status(db, &src, "NOT_MODIFIED", None, now).await?;
    Ok(source_status_summary(
        &src,
        "NOT_MODIFIED",
        None,
        duration_ms,
    ))
}

async fn update_source_sync_status(
    db: &DatabaseConnection,
    src: &list_source::Model,
    status: &str,
    error: Option<String>,
    now: time::PrimitiveDateTime,
) -> Result<(), AppError> {
    update_current_source(
        db,
        src,
        list_source::ActiveModel {
            last_status: Set(Some(status.to_owned())),
            last_error: Set(error),
            last_synced_at: Set(Some(now)),
            updated_at: Set(now),
            ..Default::default()
        },
    )
    .await
}

fn source_status_summary(
    src: &list_source::Model,
    status: &str,
    error_message: Option<String>,
    duration_ms: i64,
) -> SyncExecutionSummary {
    SyncExecutionSummary {
        status: status.to_owned(),
        detected_format: src.last_detected_format.clone(),
        exact_domains_count: src.last_exact_count,
        wildcard_domains_count: src.last_wildcard_count,
        total_domains_count: src.last_exact_count.saturating_add(src.last_wildcard_count),
        skipped_lines_count: 0,
        duration_ms,
        error_message,
    }
}

async fn record_source_failure(
    db: &DatabaseConnection,
    src: list_source::Model,
    existing_snap: Option<&source_snapshot::Model>,
    err_msg: String,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
) -> Result<SyncExecutionSummary, AppError> {
    let status = if existing_snap.is_some() {
        "DEGRADED"
    } else {
        "FAILED"
    };
    update_source_sync_status(db, &src, status, Some(err_msg.clone()), now).await?;
    let mut summary = source_status_summary(&src, status, Some(err_msg), duration_ms);
    summary.exact_domains_count = existing_snap.map_or(0, |snapshot| snapshot.exact_count);
    summary.wildcard_domains_count = existing_snap.map_or(0, |snapshot| snapshot.wildcard_count);
    summary.total_domains_count = summary
        .exact_domains_count
        .saturating_add(summary.wildcard_domains_count);
    Ok(summary)
}

enum SourceFetchStage {
    NotModified,
    Held(Option<String>),
    Parsed {
        parsed: Box<ParseResult>,
        canonical: String,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

impl SourceFetchStage {
    fn parsed(
        parsed: ParseResult,
        etag: Option<String>,
        last_modified: Option<String>,
        max_bytes: u64,
    ) -> Result<Self, String> {
        let canonical = canonical_snapshot_with_categories(
            &parsed.exact_domains,
            &parsed.wildcard_domains,
            &parsed.rpz_rules,
            &parsed.categories,
            max_bytes,
        )
        .map_err(|err| err.to_string())?;
        Ok(Self::Parsed {
            parsed: Box::new(parsed),
            canonical,
            etag,
            last_modified,
        })
    }
}

async fn fetch_and_parse_remote_source(
    state: &AppState,
    src: &list_source::Model,
    mode: ParserMode,
    existing: Option<&source_snapshot::Model>,
    options: &RemoteSourceOptions,
) -> Result<SourceFetchStage, String> {
    let open = |stored| {
        crate::credentials::open(&state.cipher, stored)
            .map_err(|_| "Could not open stored upstream request settings".to_owned())
    };
    let url_str = open(src.source_url.as_deref())?
        .ok_or_else(|| "remote source has no source_url".to_owned())?;
    let validated = parse_feed_url(&url_str, state.config.allow_private_feed_targets)?;
    let headers = open(src.outbound_headers_sealed.as_deref())?;
    let user_agent = open(src.user_agent.as_deref())?;
    let extra = ExtraFetchHeaders::from_options(user_agent.as_deref(), headers.as_deref())?;
    let cond = if existing.is_some() {
        ConditionalHeaders {
            etag: src.etag.as_deref(),
            last_modified: src.last_modified.as_deref(),
        }
    } else {
        ConditionalHeaders::default()
    };

    match fetch_remote_bytes(FetchRemoteParams {
        state,
        initial_url: validated,
        extra: &extra,
        conditional: cond,
        timeout: Duration::from_secs(state.config.fetch_timeout_seconds),
    })
    .await
    {
        Ok(RemoteFetchOutcome::NotModified) => {
            if options.min_domains.is_some_and(|minimum| minimum > 0)
                && let Some(snapshot) = existing
            {
                options.check_min_domains(effective_snapshot_count(state, snapshot)?)?;
            }
            Ok(SourceFetchStage::NotModified)
        }
        Ok(RemoteFetchOutcome::Downloaded {
            etag,
            last_modified,
            analyzed,
            ..
        }) => {
            let parsed = parse_analyzed_stream(&analyzed, mode, src.parser_config_json.as_deref())
                .map_err(|err| err.to_string())?;
            let count = effective_parsed_count(state, &parsed);
            options.check_min_domains(count)?;
            if let Some(error) = remote_empty_payload_error(count, options.allow_empty) {
                return Err(error);
            }
            if let Some(reason) = effective_shrink_reason(state, options, count, existing)? {
                return Ok(SourceFetchStage::Held(Some(reason)));
            }
            SourceFetchStage::parsed(
                parsed,
                etag,
                last_modified,
                state.config.max_decompressed_bytes,
            )
        }
        Err((_, err_msg)) => Err(err_msg),
    }
}

#[derive(Default)]
struct RemoteSourceOptions {
    allow_empty: bool,
    allow_shrink: bool,
    hold: bool,
    min_domain_ratio: Option<f64>,
    min_domains: Option<usize>,
}

impl RemoteSourceOptions {
    fn from_config(config: Option<&str>) -> Result<Self, String> {
        let options = config
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(serde_json::from_str::<serde_json::Map<String, serde_json::Value>>)
            .transpose()
            .map_err(|_| "Invalid source parser settings".to_owned())?;
        let enabled = |key| {
            options
                .as_ref()
                .and_then(|value| value.get(key))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        };
        Ok(Self {
            min_domains: options.as_ref().and_then(|value| value.get("min_domains"))
                .map(|value| {
                    value.as_u64().and_then(|count| usize::try_from(count).ok()).ok_or_else(|| {
                        "parser_config_json.min_domains must be a non-negative integer within range".to_owned()
                    })
                })
                .transpose()?,
            allow_empty: enabled("allow_empty"),
            allow_shrink: enabled("allow_shrink"),
            hold: enabled("hold"),
            min_domain_ratio: options
                .as_ref()
                .and_then(|value| value.get("min_domain_ratio"))
                .and_then(serde_json::Value::as_f64),
        })
    }

    fn check_min_domains(&self, count: usize) -> Result<(), String> {
        if let Some(minimum) = self.min_domains.filter(|&minimum| count < minimum) {
            return Err(format!(
                "found {count} valid domains, below min_domains ({minimum})"
            ));
        }
        Ok(())
    }

    fn shrink_reason(&self, count: usize, previous: i64) -> Option<String> {
        self.shrank_too_far(count, previous).then(|| {
            format!("upstream dropped from {previous} to {count} domains; preserving Last-Known-Good snapshot")
        })
    }

    fn shrank_too_far(&self, count: usize, previous: i64) -> bool {
        if self.allow_shrink || (count == 0 && self.allow_empty) || previous < 10 {
            return false;
        }
        let min_ratio = self
            .min_domain_ratio
            .filter(|ratio| (0.0..=1.0).contains(ratio))
            .unwrap_or(0.1);
        let current = f64::from(u32::try_from(count).unwrap_or(u32::MAX));
        let baseline = f64::from(u32::try_from(previous).unwrap_or(u32::MAX));
        current < baseline * min_ratio
    }
}

pub(crate) fn validate_source_parser_settings(config: Option<&str>) -> Result<(), String> {
    RemoteSourceOptions::from_config(config).map(|_| ())
}

fn effective_count<'a>(state: &AppState, domains: impl Iterator<Item = &'a String>) -> usize {
    domains
        .filter(|domain| {
            crate::domain::is_exportable_domain(domain, &state.config.protected_suffixes)
        })
        .count()
}

fn effective_parsed_count(state: &AppState, parsed: &ParseResult) -> usize {
    effective_count(
        state,
        parsed.exact_domains.iter().chain(&parsed.wildcard_domains),
    )
}

fn filter_protected_suffixes(state: &AppState, mut parsed: ParseResult) -> ParseResult {
    let valid = |domain: &String| {
        crate::domain::is_exportable_domain(domain, &state.config.protected_suffixes)
    };
    let previous = parsed.total_count();
    parsed.exact_domains.retain(valid);
    parsed.wildcard_domains.retain(valid);
    parsed.rpz_rules.exact.retain(valid);
    parsed.rpz_rules.wildcard.retain(valid);
    for domains in parsed.categories.values_mut() {
        domains.retain(valid);
    }
    parsed.categories.retain(|_, domains| !domains.is_empty());
    if parsed.categories.len() < 2 {
        parsed.categories.clear();
    }
    parsed.exact_count = parsed.exact_domains.len();
    parsed.wildcard_count = parsed.wildcard_domains.len();
    let dropped = previous - parsed.total_count();
    if dropped != 0 {
        parsed.skipped_count += dropped;
        parsed
            .skip_breakdown
            .get_or_insert_default()
            .protected_suffixes += dropped;
    }
    parsed
}

fn effective_shrink_reason(
    state: &AppState,
    options: &RemoteSourceOptions,
    count: usize,
    existing: Option<&source_snapshot::Model>,
) -> Result<Option<String>, String> {
    let Some(snapshot) = existing else {
        return Ok(None);
    };
    // Stored counts include protected suffixes. When the raw total indicates a
    // possible shrink, compare with the prior snapshot under the same export policy.
    if !options.shrank_too_far(
        count,
        snapshot.exact_count.saturating_add(snapshot.wildcard_count),
    ) {
        return Ok(None);
    }
    let previous = effective_snapshot_count(state, snapshot)?;
    Ok(options.shrink_reason(count, i64::try_from(previous).unwrap_or(i64::MAX)))
}

fn effective_snapshot_count(
    state: &AppState,
    snapshot: &source_snapshot::Model,
) -> Result<usize, String> {
    let (exact, wildcard, _) = decode_snapshot_gzip(
        &snapshot.snapshot_gzip,
        state.config.max_decompressed_bytes,
        Some(&snapshot.content_sha256),
    )
    .map_err(|err| err.to_string())?;
    Ok(effective_count(state, exact.iter().chain(&wildcard)))
}

fn remote_empty_payload_error(total_count: usize, allow_empty: bool) -> Option<String> {
    (total_count == 0 && !allow_empty).then(|| {
        "upstream returned 0 valid domains; verify the feed URL and parser settings or explicitly enable allow_empty".to_owned()
    })
}

struct PersistSourceSnapshotArgs<'a> {
    src: list_source::Model,
    previous_digest: Option<&'a str>,
    canonical: String,
    parsed: ParseResult,
    etag: Option<String>,
    last_modified: Option<String>,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
}

async fn persist_valid_source_snapshot(
    state: &AppState,
    args: PersistSourceSnapshotArgs<'_>,
) -> Result<SyncExecutionSummary, AppError> {
    let sha256 = sha256_hex(args.canonical.as_bytes());
    let changed = args.previous_digest != Some(sha256.as_str());
    let gzip = changed
        .then(|| gzip_canonical(&args.canonical))
        .transpose()
        .map_err(|err| {
            tracing::error!("Failed to compress source snapshot: {err}");
            AppError::Internal
        })?;
    let exact_count = i64::try_from(args.parsed.exact_count).unwrap_or(i64::MAX);
    let wildcard_count = i64::try_from(args.parsed.wildcard_count).unwrap_or(i64::MAX);
    let skipped_count = i64::try_from(args.parsed.skipped_count).unwrap_or(i64::MAX);
    let source_id = args.src.id;
    let txn = state.db.begin().await?;
    let detected_format = args.parsed.detected_format.clone();
    let active_src = list_source::ActiveModel {
        etag: Set(args.etag),
        last_modified: Set(args.last_modified),
        last_status: Set(Some("SUCCESS".to_owned())),
        last_error: Set(None),
        last_detected_format: Set(Some(detected_format.clone())),
        last_exact_count: Set(exact_count),
        last_wildcard_count: Set(wildcard_count),
        last_skipped_count: Set(skipped_count),
        last_synced_at: Set(Some(args.now)),
        updated_at: Set(args.now),
        ..Default::default()
    };
    update_current_source(&txn, &args.src, active_src).await?;
    if let Some(gzip_bytes) = gzip {
        let snap_active = source_snapshot::ActiveModel {
            source_id: Set(source_id),
            exact_count: Set(exact_count),
            wildcard_count: Set(wildcard_count),
            snapshot_gzip: Set(gzip_bytes),
            content_sha256: Set(sha256),
            captured_at: Set(args.now),
        };
        if args.previous_digest.is_some() {
            snap_active.update(&txn).await?;
        } else {
            snap_active.insert(&txn).await?;
        }
    }
    txn.commit().await?;

    if changed {
        let categories = args
            .parsed
            .categories
            .into_iter()
            .map(|(cat, set)| (cat, Arc::new(set.into_iter().collect())))
            .collect();
        let snapshot = SourceDomainSnapshot {
            exact: Arc::new(args.parsed.exact_domains.into_iter().collect()),
            wildcard: Arc::new(args.parsed.wildcard_domains.into_iter().collect()),
            rpz_rules: Arc::new(args.parsed.rpz_rules),
            categories: Arc::new(categories),
        };
        state
            .dns_cache
            .store_source_snapshot(&state.db, source_id, snapshot)
            .await?;
    } else {
        state.dns_cache.retry_dirty_recompile(&state.db).await?;
    }

    Ok(SyncExecutionSummary {
        status: "SUCCESS".to_owned(),
        detected_format: Some(detected_format),
        exact_domains_count: exact_count,
        wildcard_domains_count: wildcard_count,
        total_domains_count: exact_count.saturating_add(wildcard_count),
        skipped_lines_count: skipped_count,
        duration_ms: args.duration_ms,
        error_message: None,
    })
}

/// Recomputes and persists `cached_exact_count` and `cached_wildcard_count` on `list_groups`.
///
/// # Errors
/// Returns [`AppError`] on database read/write errors.
pub async fn refresh_group_cached_counts(state: &AppState, group_id: Uuid) -> Result<(), AppError> {
    let _update = state.group_count_update.lock().await;
    let Some(group) = ListGroup::find_by_id(group_id).one(&state.db).await? else {
        return Ok(());
    };
    let active_sources: Vec<Uuid> = ListSource::find()
        .filter(list_source::Column::GroupId.eq(group_id))
        .filter(list_source::Column::IsActive.eq(true))
        .all(&state.db)
        .await?
        .into_iter()
        .map(|s| s.id)
        .collect();
    let (exact_c, wild_c) = state.dns_cache.compute_group_counts(&active_sources).await;
    let mut active_group: list_group::ActiveModel = group.into();
    active_group.cached_exact_count = Set(exact_c);
    active_group.cached_wildcard_count = Set(wild_c);
    active_group.update(&state.db).await?;
    Ok(())
}

/// Refreshes every active source in `group_id` concurrently, updates `last_refreshed_at` and
/// `next_refresh_at`, and returns the group-level summary.
///
/// # Errors
/// Returns [`AppError`] if the group does not exist or database updates fail.
pub async fn sync_group(
    state: &AppState,
    group_id: Uuid,
    trigger_type: &str,
) -> Result<SyncExecutionSummary, AppError> {
    if ListGroup::find_by_id(group_id)
        .one(&state.db)
        .await?
        .is_none()
    {
        return Err(AppError::NotFound);
    }
    let _refresh = state.group_refreshes.claim(group_id)?;
    sync_claimed_group(state, group_id, trigger_type).await
}

async fn sync_claimed_group(
    state: &AppState,
    group_id: Uuid,
    trigger_type: &str,
) -> Result<SyncExecutionSummary, AppError> {
    let started = Instant::now();
    let sources = ListSource::find()
        .filter(list_source::Column::GroupId.eq(group_id))
        .filter(list_source::Column::IsActive.eq(true))
        .all(&state.db)
        .await?;

    let handles: Vec<_> = sources
        .iter()
        .map(|src| {
            let st = state.clone();
            let sid = src.id;
            let trig = trigger_type.to_owned();
            tokio::spawn(async move { sync_single_source(&st, sid, &trig).await })
        })
        .collect();

    let mut errors = Vec::new();
    let mut any_ok = sources.is_empty();
    let mut total_skipped = 0i64;
    for handle in handles {
        match handle.await {
            Ok(Ok(res)) => {
                total_skipped = total_skipped.saturating_add(res.skipped_lines_count);
                if matches!(res.status.as_str(), "SUCCESS" | "NOT_MODIFIED")
                    || (res.status == "HELD" && res.error_message.is_none())
                {
                    any_ok = true;
                } else if let Some(err) = res.error_message {
                    errors.push(err);
                }
            }
            Ok(Err(err)) => errors.push(err.to_string()),
            Err(join_err) => errors.push(format!("source refresh task panicked: {join_err}")),
        }
    }

    refresh_group_cached_counts(state, group_id).await?;
    let schedule_update = state.group_schedule_update.lock().await;
    let refreshed_group = ListGroup::find_by_id(group_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let exact_c = refreshed_group.cached_exact_count;
    let wild_c = refreshed_group.cached_wildcard_count;
    let now = crate::timestamps::now_utc();
    let next_refresh = next_scheduled_refresh(
        refreshed_group.is_active,
        Some(refreshed_group.refresh_interval_seconds),
        Some(now),
        now,
    );

    let mut active_group: list_group::ActiveModel = refreshed_group.into();
    active_group.last_refreshed_at = Set(Some(now));
    active_group.next_refresh_at = Set(next_refresh);
    active_group.updated_at = Set(now);
    active_group.update(&state.db).await?;
    drop(schedule_update);

    let status = if errors.is_empty() {
        "SUCCESS"
    } else if any_ok || exact_c > 0 || wild_c > 0 {
        "DEGRADED"
    } else {
        "FAILED"
    };

    Ok(SyncExecutionSummary {
        status: status.to_owned(),
        detected_format: None,
        exact_domains_count: exact_c,
        wildcard_domains_count: wild_c,
        total_domains_count: exact_c.saturating_add(wild_c),
        skipped_lines_count: total_skipped,
        duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
        error_message: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
    })
}

/// Refreshes a single `exclusion_sources` row, preserving its Last-Known-Good snapshot in
/// `exclusion_source_snapshots` on failure, updating `exclusion_groups.cached_count`, recording
/// `sync_logs`, and recompiling `DnsCache`.
///
/// # Errors
/// Returns [`AppError`] if the exclusion source does not exist, is already refreshing, or DB fails.
pub async fn sync_single_exclusion_source(
    state: &AppState,
    exclusion_source_id: Uuid,
    trigger_type: &str,
) -> Result<SyncExecutionSummary, AppError> {
    let _refresh = state
        .exclusion_source_refreshes
        .claim(exclusion_source_id)?;
    sync_claimed_exclusion_source(state, exclusion_source_id, trigger_type, true).await
}

async fn sync_claimed_exclusion_source(
    state: &AppState,
    exclusion_source_id: Uuid,
    trigger_type: &str,
    recompute_parent: bool,
) -> Result<SyncExecutionSummary, AppError> {
    let started = Instant::now();
    let src = ExclusionSource::find_by_id(exclusion_source_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let existing_snap = ExclusionSourceSnapshot::find_by_id(exclusion_source_id)
        .one(&state.db)
        .await?;
    let config = src.parser_config_json.as_deref();
    let mode = ParserMode::from_str(&src.parser_mode).unwrap_or(ParserMode::Auto);

    let outcome = match RemoteSourceOptions::from_config(config) {
        Ok(mut options) => {
            options.allow_empty = options.allow_empty || src.allow_empty;
            if options.hold {
                Ok(SourceFetchStage::Held(None))
            } else {
                fetch_and_parse_exclusion_source(
                    state,
                    &src,
                    mode,
                    existing_snap.as_ref(),
                    &options,
                )
                .await
            }
        }
        Err(error) => Err(error),
    };

    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let now = crate::timestamps::now_utc();
    let group_id = src.exclusion_group_id;
    let target_name = src.name.clone();

    let summary = match outcome {
        Ok(SourceFetchStage::Parsed {
            parsed,
            canonical,
            etag,
            last_modified,
        }) => {
            persist_valid_exclusion_source_snapshot(
                state,
                PersistExclusionSourceArgs {
                    src,
                    previous_digest: existing_snap
                        .as_ref()
                        .map(|snap| snap.content_sha256.as_str()),
                    canonical,
                    parsed: *parsed,
                    etag,
                    last_modified,
                    duration_ms,
                    now,
                    recompute_parent,
                },
            )
            .await?
        }
        result => {
            record_non_parsed_exclusion_source(
                state,
                NonParsedExclusionSourceArgs {
                    src: &src,
                    existing_snap: existing_snap.as_ref(),
                    result,
                    duration_ms,
                    now,
                    recompute_parent,
                },
            )
            .await?
        }
    };

    write_sync_log(
        &state.db,
        SyncLogTarget {
            group_id: None,
            source_id: None,
            exclusion_group_id: Some(group_id),
            trigger_type,
            target_name: &target_name,
        },
        &summary,
        now,
    )
    .await?;

    Ok(summary)
}

struct NonParsedExclusionSourceArgs<'a> {
    src: &'a exclusion_source::Model,
    existing_snap: Option<&'a exclusion_source_snapshot::Model>,
    result: Result<SourceFetchStage, String>,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
    recompute_parent: bool,
}

async fn record_non_parsed_exclusion_source(
    state: &AppState,
    args: NonParsedExclusionSourceArgs<'_>,
) -> Result<SyncExecutionSummary, AppError> {
    let has_lkg = args.existing_snap.is_some();
    let retained = args.existing_snap.map_or(0, |snap| snap.domains_count);
    let (status, error_message) = match args.result {
        Ok(SourceFetchStage::NotModified) => {
            state.dns_cache.retry_dirty_recompile(&state.db).await?;
            ("NOT_MODIFIED", None)
        }
        Ok(SourceFetchStage::Held(reason)) => ("HELD", reason),
        Err(err_msg) => (if has_lkg { "DEGRADED" } else { "FAILED" }, Some(err_msg)),
        Ok(SourceFetchStage::Parsed { .. }) => return Err(AppError::Internal),
    };
    update_current_exclusion_source(
        &state.db,
        args.src,
        exclusion_source::ActiveModel {
            last_status: Set(Some(status.to_owned())),
            last_error: Set(error_message.clone()),
            cached_count: Set(retained),
            last_synced_at: Set(Some(args.now)),
            updated_at: Set(args.now),
            ..Default::default()
        },
    )
    .await?;
    if args.recompute_parent {
        let _ = recompute_exclusion_group_cached_count(
            &state.db,
            args.src.exclusion_group_id,
            state.config.max_decompressed_bytes,
            &state.config.protected_suffixes,
        )
        .await?;
    }
    Ok(SyncExecutionSummary {
        status: status.to_owned(),
        detected_format: None,
        exact_domains_count: retained,
        wildcard_domains_count: 0,
        total_domains_count: retained,
        skipped_lines_count: 0,
        duration_ms: args.duration_ms,
        error_message,
    })
}

async fn update_current_exclusion_source(
    db: &impl ConnectionTrait,
    src: &exclusion_source::Model,
    active: exclusion_source::ActiveModel,
) -> Result<(), AppError> {
    let updated = ExclusionSource::update_many()
        .set(active)
        .filter(exclusion_source::Column::Id.eq(src.id))
        .filter(exclusion_source::Column::UpdatedAt.eq(src.updated_at))
        .exec(db)
        .await?;
    if updated.rows_affected != 1 {
        return Err(AppError::Conflict(
            "Exclusion source changed while its refresh was running".to_owned(),
        ));
    }
    Ok(())
}

async fn fetch_and_parse_exclusion_source(
    state: &AppState,
    src: &exclusion_source::Model,
    mode: ParserMode,
    existing: Option<&exclusion_source_snapshot::Model>,
    options: &RemoteSourceOptions,
) -> Result<SourceFetchStage, String> {
    let url_str = crate::credentials::open(&state.cipher, Some(&src.source_url))
        .map_err(|_| "Could not open stored exclusion source URL".to_owned())?
        .ok_or_else(|| "exclusion source has no source_url".to_owned())?;
    let validated = parse_feed_url(&url_str, state.config.allow_private_feed_targets)?;

    let mut extra = ExtraFetchHeaders::default();
    if let (Some(raw_name), Some(sealed_val)) = (
        src.auth_header_name.as_deref(),
        src.auth_header_value_encrypted.as_deref(),
    ) {
        let opened_val = crate::credentials::open(&state.cipher, Some(sealed_val))
            .map_err(|_| "Could not open stored exclusion auth header".to_owned())?
            .unwrap_or_default();
        let valid_name = validate_single_auth_header(raw_name, &opened_val)?;
        let header_name = reqwest::header::HeaderName::from_bytes(valid_name.as_bytes())
            .map_err(|e| e.to_string())?;
        let header_val =
            reqwest::header::HeaderValue::from_str(opened_val.trim()).map_err(|e| e.to_string())?;
        extra.headers.0.insert(header_name, header_val);
    }

    let cond = if existing.is_some() {
        ConditionalHeaders {
            etag: src.etag.as_deref(),
            last_modified: src.last_modified.as_deref(),
        }
    } else {
        ConditionalHeaders::default()
    };

    match fetch_remote_bytes(FetchRemoteParams {
        state,
        initial_url: validated,
        extra: &extra,
        conditional: cond,
        timeout: Duration::from_secs(state.config.fetch_timeout_seconds),
    })
    .await
    {
        Ok(RemoteFetchOutcome::NotModified) => {
            if options.min_domains.is_some_and(|minimum| minimum > 0)
                && let Some(snapshot) = existing
            {
                let count = effective_exclusion_source_snapshot_count(state, snapshot)?;
                options.check_min_domains(count)?;
            }
            Ok(SourceFetchStage::NotModified)
        }
        Ok(RemoteFetchOutcome::Downloaded {
            etag,
            last_modified,
            analyzed,
            ..
        }) => {
            let parsed = parse_analyzed_stream(&analyzed, mode, src.parser_config_json.as_deref())
                .map_err(|err| err.to_string())?;
            let mut parsed = filter_protected_suffixes(state, parsed);
            parsed.categories.clear();
            let count = parsed.exact_domains.union(&parsed.wildcard_domains).count();
            options.check_min_domains(count)?;
            if let Some(error) = remote_empty_payload_error(count, options.allow_empty) {
                return Err(error);
            }
            if let Some(reason) = exclusion_source_shrink_reason(state, options, count, existing)? {
                return Ok(SourceFetchStage::Held(Some(reason)));
            }
            SourceFetchStage::parsed(
                parsed,
                etag,
                last_modified,
                state.config.max_decompressed_bytes,
            )
        }
        Err((_, err_msg)) => Err(err_msg),
    }
}

fn effective_exclusion_source_snapshot_count(
    state: &AppState,
    snapshot: &exclusion_source_snapshot::Model,
) -> Result<usize, String> {
    let (exact, wildcard, _) = decode_snapshot_gzip(
        &snapshot.snapshot_gzip,
        state.config.max_decompressed_bytes,
        Some(&snapshot.content_sha256),
    )
    .map_err(|err| err.to_string())?;
    let unique: HashSet<_> = exact.iter().chain(&wildcard).collect();
    Ok(effective_count(state, unique.into_iter()))
}

fn exclusion_source_shrink_reason(
    state: &AppState,
    options: &RemoteSourceOptions,
    count: usize,
    existing: Option<&exclusion_source_snapshot::Model>,
) -> Result<Option<String>, String> {
    let Some(snapshot) = existing.filter(|snap| options.shrank_too_far(count, snap.domains_count))
    else {
        return Ok(None);
    };
    let previous = effective_exclusion_source_snapshot_count(state, snapshot)?;
    Ok(options.shrink_reason(count, i64::try_from(previous).unwrap_or(i64::MAX)))
}

struct PersistExclusionSourceArgs<'a> {
    src: exclusion_source::Model,
    previous_digest: Option<&'a str>,
    canonical: String,
    parsed: ParseResult,
    etag: Option<String>,
    last_modified: Option<String>,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
    recompute_parent: bool,
}

async fn persist_valid_exclusion_source_snapshot(
    state: &AppState,
    args: PersistExclusionSourceArgs<'_>,
) -> Result<SyncExecutionSummary, AppError> {
    let sha256 = sha256_hex(args.canonical.as_bytes());
    let changed = args.previous_digest != Some(sha256.as_str());
    let gzip = changed
        .then(|| gzip_canonical(&args.canonical))
        .transpose()
        .map_err(|err| {
            tracing::error!("Failed to compress exclusion source snapshot: {err}");
            AppError::Internal
        })?;

    let exact_count = i64::try_from(args.parsed.exact_count).unwrap_or(i64::MAX);
    let wildcard_count = i64::try_from(args.parsed.wildcard_count).unwrap_or(i64::MAX);
    let skipped_count = i64::try_from(args.parsed.skipped_count).unwrap_or(i64::MAX);
    let detected_format = args.parsed.detected_format.clone();
    let remote = crate::cache::ExclusionRemoteSnapshot::from_domains(
        args.parsed.exact_domains,
        args.parsed.wildcard_domains,
    );
    let domains_count = i64::try_from(remote.len()).unwrap_or(i64::MAX);
    let source_id = args.src.id;
    let group_id = args.src.exclusion_group_id;

    let txn = state.db.begin().await?;
    let active_src = exclusion_source::ActiveModel {
        etag: Set(args.etag),
        last_modified: Set(args.last_modified),
        last_status: Set(Some("SUCCESS".to_owned())),
        last_error: Set(None),
        cached_count: Set(domains_count),
        last_synced_at: Set(Some(args.now)),
        updated_at: Set(args.now),
        ..Default::default()
    };
    update_current_exclusion_source(&txn, &args.src, active_src).await?;
    if let Some(gzip_bytes) = gzip {
        let snap_active = exclusion_source_snapshot::ActiveModel {
            exclusion_source_id: Set(source_id),
            snapshot_gzip: Set(gzip_bytes),
            content_sha256: Set(sha256),
            domains_count: Set(domains_count),
            updated_at: Set(args.now),
        };
        if args.previous_digest.is_some() {
            snap_active.update(&txn).await?;
        } else {
            snap_active.insert(&txn).await?;
        }
    }
    if args.recompute_parent {
        let _ = recompute_exclusion_group_cached_count(
            &txn,
            group_id,
            state.config.max_decompressed_bytes,
            &state.config.protected_suffixes,
        )
        .await?;
    }
    txn.commit().await?;

    if changed {
        state
            .dns_cache
            .set_scoped_exclusion_source_snapshot(&state.db, source_id, remote)
            .await?;
    } else if args.recompute_parent {
        state.dns_cache.retry_dirty_recompile(&state.db).await?;
    }

    Ok(SyncExecutionSummary {
        status: "SUCCESS".to_owned(),
        detected_format: Some(detected_format),
        exact_domains_count: exact_count,
        wildcard_domains_count: wildcard_count,
        total_domains_count: domains_count,
        skipped_lines_count: skipped_count,
        duration_ms: args.duration_ms,
        error_message: None,
    })
}

/// Refreshes an `exclusion_groups` row's optional legacy `source_url` AND all active
/// `exclusion_sources`, preserving Last-Known-Good snapshots on failure, updating `cached_count`,
/// recording `sync_logs`, and recompiling `DnsCache`.
///
/// # Errors
/// Returns [`AppError`] if the exclusion group does not exist or database updates fail.
pub async fn sync_exclusion_group(
    state: &AppState,
    exclusion_group_id: Uuid,
) -> Result<SyncExecutionSummary, AppError> {
    let _refresh = state.exclusion_refreshes.claim(exclusion_group_id)?;
    let group = ExclusionGroup::find_by_id(exclusion_group_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    sync_claimed_exclusion_group(state, group).await
}

async fn sync_claimed_exclusion_group(
    state: &AppState,
    group: exclusion_group::Model,
) -> Result<SyncExecutionSummary, AppError> {
    let started = Instant::now();
    let exclusion_group_id = group.id;
    let active_sources = ExclusionSource::find()
        .filter(exclusion_source::Column::ExclusionGroupId.eq(exclusion_group_id))
        .filter(exclusion_source::Column::IsActive.eq(true))
        .all(&state.db)
        .await?;
    let legacy_url = crate::credentials::open(&state.cipher, group.source_url.as_deref())?;

    if legacy_url.is_none() && active_sources.is_empty() {
        let (_, total) = recompute_exclusion_group_cached_count(
            &state.db,
            exclusion_group_id,
            state.config.max_decompressed_bytes,
            &state.config.protected_suffixes,
        )
        .await?;
        return finalize_manual_only_exclusion(state, group, total, started.elapsed()).await;
    }

    if active_sources.is_empty()
        && let Some(url_str) = legacy_url.as_deref()
    {
        return sync_legacy_only_exclusion_group(state, group, url_str, started).await;
    }

    let mut acc = ExclusionGroupSyncAccumulator::default();
    if let Some(url_str) = legacy_url.as_deref() {
        acc.run_legacy_url(state, &group, url_str).await?;
    }
    acc.run_child_sources(state, &active_sources).await;

    let now = crate::timestamps::now_utc();
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let target_name = group.name.clone();
    let (_, total_cached) = recompute_exclusion_group_cached_count(
        &state.db,
        exclusion_group_id,
        state.config.max_decompressed_bytes,
        &state.config.protected_suffixes,
    )
    .await?;

    let status = acc.aggregate_status();
    let error_message = (!acc.errors.is_empty()).then(|| acc.errors.join("; "));
    let next_refresh = exclusion_schedule_with_sources(&group, true, Some(now), now);
    let mut active_group: exclusion_group::ActiveModel = group.into();
    if let Some((etag, last_modified)) = acc.legacy_etag_update {
        active_group.etag = Set(etag);
        active_group.last_modified = Set(last_modified);
    }
    active_group.cached_count = Set(total_cached);
    active_group.last_status = Set(Some(status.to_owned()));
    active_group.last_error = Set(error_message.clone());
    active_group.last_synced_at = Set(Some(now));
    active_group.next_refresh_at = Set(next_refresh);
    active_group.updated_at = Set(now);
    active_group.update(&state.db).await?;

    state.dns_cache.recompile_all_from_db(&state.db).await?;

    let summary = SyncExecutionSummary {
        status: status.to_owned(),
        detected_format: None,
        exact_domains_count: total_cached,
        wildcard_domains_count: 0,
        total_domains_count: total_cached,
        skipped_lines_count: acc.total_skipped,
        duration_ms,
        error_message,
    };

    write_sync_log(
        &state.db,
        SyncLogTarget {
            group_id: None,
            source_id: None,
            exclusion_group_id: Some(exclusion_group_id),
            trigger_type: "EXCLUSION_SYNC",
            target_name: &target_name,
        },
        &summary,
        now,
    )
    .await?;

    Ok(summary)
}

#[derive(Default)]
struct ExclusionGroupSyncAccumulator {
    errors: Vec<String>,
    ok_count: usize,
    success_count: usize,
    held_count: usize,
    non_not_modified_count: usize,
    total_skipped: i64,
    legacy_etag_update: Option<(Option<String>, Option<String>)>,
}

impl ExclusionGroupSyncAccumulator {
    async fn run_legacy_url(
        &mut self,
        state: &AppState,
        group: &exclusion_group::Model,
        url_str: &str,
    ) -> Result<(), AppError> {
        let existing_snap = ExclusionSnapshot::find_by_id(group.id)
            .one(&state.db)
            .await?;
        let now_legacy = crate::timestamps::now_utc();
        match fetch_remote_exclusion(state, group, url_str, existing_snap.as_ref()).await {
            Ok(SourceFetchStage::Parsed {
                parsed,
                canonical,
                etag,
                last_modified,
            }) => {
                self.total_skipped = self
                    .total_skipped
                    .saturating_add(i64::try_from(parsed.skipped_count).unwrap_or(0));
                save_legacy_exclusion_snapshot_only(
                    state,
                    group.id,
                    existing_snap.is_some(),
                    &canonical,
                    *parsed,
                    now_legacy,
                )
                .await?;
                self.legacy_etag_update = Some((etag, last_modified));
                self.ok_count += 1;
                self.success_count += 1;
                self.non_not_modified_count += 1;
            }
            Ok(SourceFetchStage::NotModified) => {
                self.ok_count += 1;
            }
            Ok(SourceFetchStage::Held(reason)) => {
                self.ok_count += 1;
                self.held_count += 1;
                self.non_not_modified_count += 1;
                if let Some(msg) = reason {
                    self.errors.push(msg);
                }
            }
            Err(err) => {
                self.non_not_modified_count += 1;
                if existing_snap.is_some() {
                    self.ok_count += 1;
                }
                self.errors.push(err);
            }
        }
        Ok(())
    }

    async fn run_child_sources(
        &mut self,
        state: &AppState,
        active_sources: &[exclusion_source::Model],
    ) {
        let handles: Vec<_> = active_sources
            .iter()
            .map(|src| {
                let st = state.clone();
                let sid = src.id;
                tokio::spawn(async move {
                    let _claim = st.exclusion_source_refreshes.claim(sid)?;
                    sync_claimed_exclusion_source(&st, sid, "EXCLUSION_SYNC", false).await
                })
            })
            .collect();

        for handle in handles {
            match handle.await {
                Ok(Ok(res)) => {
                    self.total_skipped = self.total_skipped.saturating_add(res.skipped_lines_count);
                    match res.status.as_str() {
                        "SUCCESS" => {
                            self.ok_count += 1;
                            self.success_count += 1;
                            self.non_not_modified_count += 1;
                        }
                        "NOT_MODIFIED" => {
                            self.ok_count += 1;
                        }
                        "HELD" => {
                            self.ok_count += 1;
                            self.held_count += 1;
                            self.non_not_modified_count += 1;
                            if let Some(err) = res.error_message {
                                self.errors.push(err);
                            }
                        }
                        "DEGRADED" => {
                            self.ok_count += 1;
                            self.non_not_modified_count += 1;
                            if let Some(err) = res.error_message {
                                self.errors.push(err);
                            }
                        }
                        _ => {
                            self.non_not_modified_count += 1;
                            if let Some(err) = res.error_message {
                                self.errors.push(err);
                            }
                        }
                    }
                }
                Ok(Err(err)) => {
                    self.non_not_modified_count += 1;
                    self.errors.push(err.to_string());
                }
                Err(join_err) => {
                    self.non_not_modified_count += 1;
                    self.errors
                        .push(format!("exclusion source refresh panicked: {join_err}"));
                }
            }
        }
    }

    fn aggregate_status(&self) -> &'static str {
        if self.errors.is_empty() {
            if self.non_not_modified_count == 0 {
                "NOT_MODIFIED"
            } else if self.held_count > 0 && self.success_count == 0 {
                "HELD"
            } else {
                "SUCCESS"
            }
        } else if self.ok_count > 0 {
            "DEGRADED"
        } else {
            "FAILED"
        }
    }
}

async fn save_legacy_exclusion_snapshot_only(
    state: &AppState,
    exclusion_group_id: Uuid,
    snapshot_exists: bool,
    canonical: &str,
    parsed: ParseResult,
    now: time::PrimitiveDateTime,
) -> Result<(), AppError> {
    let gzip_bytes = gzip_canonical(canonical).map_err(|err| {
        tracing::error!("Failed to compress exclusion snapshot: {err}");
        AppError::Internal
    })?;
    let remote = crate::cache::ExclusionRemoteSnapshot::from_domains(
        parsed.exact_domains,
        parsed.wildcard_domains,
    );
    let remote_count_i64 = i64::try_from(remote.len()).unwrap_or(i64::MAX);
    let snap = exclusion_snapshot::ActiveModel {
        exclusion_group_id: Set(exclusion_group_id),
        entry_count: Set(remote_count_i64),
        snapshot_gzip: Set(gzip_bytes),
        captured_at: Set(now),
    };
    if snapshot_exists {
        snap.update(&state.db).await?;
    } else {
        snap.insert(&state.db).await?;
    }
    state
        .dns_cache
        .set_scoped_exclusion_snapshot(&state.db, exclusion_group_id, remote)
        .await
}

async fn sync_legacy_only_exclusion_group(
    state: &AppState,
    group: exclusion_group::Model,
    url_str: &str,
    started: Instant,
) -> Result<SyncExecutionSummary, AppError> {
    let exclusion_group_id = group.id;
    let existing_snap = ExclusionSnapshot::find_by_id(exclusion_group_id)
        .one(&state.db)
        .await?;
    let has_lkg = existing_snap.is_some();
    let remote_res = fetch_remote_exclusion(state, &group, url_str, existing_snap.as_ref()).await;
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let now = crate::timestamps::now_utc();
    let target_name = group.name.clone();

    let summary = match remote_res {
        Ok(SourceFetchStage::Parsed {
            parsed,
            canonical,
            etag,
            last_modified,
        }) => {
            persist_exclusion_snapshot(
                state,
                PersistExclusionArgs {
                    group,
                    snapshot_exists: has_lkg,
                    canonical,
                    parsed: *parsed,
                    etag,
                    last_modified,
                    duration_ms,
                    now,
                },
            )
            .await?
        }
        result => {
            let (status, error) = match result {
                Ok(SourceFetchStage::NotModified) => {
                    state.dns_cache.retry_dirty_recompile(&state.db).await?;
                    ("NOT_MODIFIED", None)
                }
                Ok(SourceFetchStage::Held(reason)) => ("HELD", reason),
                Err(error) => (if has_lkg { "DEGRADED" } else { "FAILED" }, Some(error)),
                Ok(SourceFetchStage::Parsed { .. }) => return Err(AppError::Internal),
            };
            let (_, retained) = recompute_exclusion_group_cached_count(
                &state.db,
                exclusion_group_id,
                state.config.max_decompressed_bytes,
                &state.config.protected_suffixes,
            )
            .await?;
            record_exclusion_status(&state.db, group, retained, status, error, duration_ms, now)
                .await?
        }
    };

    write_sync_log(
        &state.db,
        SyncLogTarget {
            group_id: None,
            source_id: None,
            exclusion_group_id: Some(exclusion_group_id),
            trigger_type: "EXCLUSION_SYNC",
            target_name: &target_name,
        },
        &summary,
        now,
    )
    .await?;

    Ok(summary)
}

async fn finalize_manual_only_exclusion(
    state: &AppState,
    group: exclusion_group::Model,
    manual_count_i64: i64,
    elapsed: Duration,
) -> Result<SyncExecutionSummary, AppError> {
    let now = crate::timestamps::now_utc();
    let mut active: exclusion_group::ActiveModel = group.into();
    active.cached_count = Set(manual_count_i64);
    active.last_status = Set(Some("SUCCESS".to_owned()));
    active.last_error = Set(None);
    active.last_synced_at = Set(Some(now));
    active.next_refresh_at = Set(None);
    active.updated_at = Set(now);
    active.update(&state.db).await?;
    state.dns_cache.recompile_all_from_db(&state.db).await?;
    Ok(SyncExecutionSummary {
        status: "SUCCESS".to_owned(),
        detected_format: None,
        exact_domains_count: manual_count_i64,
        wildcard_domains_count: 0,
        total_domains_count: manual_count_i64,
        skipped_lines_count: 0,
        duration_ms: i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
        error_message: None,
    })
}

async fn record_exclusion_status(
    db: &DatabaseConnection,
    group: exclusion_group::Model,
    total: i64,
    status: &str,
    error_message: Option<String>,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
) -> Result<SyncExecutionSummary, AppError> {
    let next_refresh = exclusion_schedule_with_sources(&group, false, Some(now), now);
    let mut active: exclusion_group::ActiveModel = group.into();
    active.cached_count = Set(total);
    active.last_status = Set(Some(status.to_owned()));
    active.last_error = Set(error_message.clone());
    active.last_synced_at = Set(Some(now));
    active.next_refresh_at = Set(next_refresh);
    active.updated_at = Set(now);
    active.update(db).await?;
    Ok(SyncExecutionSummary {
        status: status.to_owned(),
        detected_format: None,
        exact_domains_count: total,
        wildcard_domains_count: 0,
        total_domains_count: total,
        skipped_lines_count: 0,
        duration_ms,
        error_message,
    })
}

async fn fetch_remote_exclusion(
    state: &AppState,
    group: &exclusion_group::Model,
    url_str: &str,
    existing: Option<&exclusion_snapshot::Model>,
) -> Result<SourceFetchStage, String> {
    let validated = parse_feed_url(url_str, state.config.allow_private_feed_targets)?;
    let extra = ExtraFetchHeaders::default();
    let cond = if existing.is_some() {
        ConditionalHeaders {
            etag: group.etag.as_deref(),
            last_modified: group.last_modified.as_deref(),
        }
    } else {
        ConditionalHeaders::default()
    };
    match fetch_remote_bytes(FetchRemoteParams {
        state,
        initial_url: validated,
        extra: &extra,
        conditional: cond,
        timeout: Duration::from_secs(state.config.fetch_timeout_seconds),
    })
    .await
    {
        Ok(RemoteFetchOutcome::NotModified) => Ok(SourceFetchStage::NotModified),
        Ok(RemoteFetchOutcome::Downloaded {
            etag,
            last_modified,
            analyzed,
            ..
        }) => {
            let parsed = parse_analyzed_stream(&analyzed, ParserMode::Auto, None)
                .map_err(|err| err.to_string())?;
            let mut parsed = filter_protected_suffixes(state, parsed);
            parsed.categories.clear();
            let count = parsed.exact_domains.union(&parsed.wildcard_domains).count();
            if let Some(error) = remote_empty_payload_error(count, group.allow_empty) {
                return Err(error);
            }
            let options = RemoteSourceOptions {
                allow_empty: group.allow_empty,
                ..RemoteSourceOptions::default()
            };
            if let Some(reason) = exclusion_shrink_reason(state, &options, count, existing)? {
                return Ok(SourceFetchStage::Held(Some(reason)));
            }
            SourceFetchStage::parsed(
                parsed,
                etag,
                last_modified,
                state.config.max_decompressed_bytes,
            )
        }
        Err((_, err)) => Err(err),
    }
}

fn exclusion_shrink_reason(
    state: &AppState,
    options: &RemoteSourceOptions,
    count: usize,
    existing: Option<&exclusion_snapshot::Model>,
) -> Result<Option<String>, String> {
    let Some(snapshot) = existing.filter(|snap| options.shrank_too_far(count, snap.entry_count))
    else {
        return Ok(None);
    };
    // Older snapshots can include protected suffixes. Compare both sides under the current policy.
    let (exact, wildcard) =
        decompress_snapshot_gzip(&snapshot.snapshot_gzip, state.config.max_decompressed_bytes)
            .map_err(|err| err.to_string())?;
    let unique: HashSet<_> = exact.iter().chain(&wildcard).collect();
    let previous = effective_count(state, unique.into_iter());
    Ok(options.shrink_reason(count, i64::try_from(previous).unwrap_or(i64::MAX)))
}

pub(crate) async fn recompute_exclusion_group_cached_count(
    db: &impl ConnectionTrait,
    exclusion_group_id: Uuid,
    limit: u64,
    protected_suffixes: &BTreeSet<String>,
) -> Result<(usize, i64), AppError> {
    let entries = ExclusionEntry::find()
        .filter(exclusion_entry::Column::ExclusionGroupId.eq(exclusion_group_id))
        .all(db)
        .await?;
    let manual_len = entries.len();
    let mut domains: BTreeSet<String> = entries
        .into_iter()
        .map(|entry| entry.domain)
        .filter(|dom| crate::domain::is_exportable_domain(dom, protected_suffixes))
        .collect();

    let group = ExclusionGroup::find_by_id(exclusion_group_id)
        .one(db)
        .await?;
    if group.as_ref().is_some_and(|g| g.source_url.is_some())
        && let Some(snapshot) = ExclusionSnapshot::find_by_id(exclusion_group_id)
            .one(db)
            .await?
    {
        let (exact, wildcard) =
            decompress_snapshot_gzip(&snapshot.snapshot_gzip, limit).map_err(|err| {
                tracing::error!(%err, "Failed to read exclusion snapshot for counting");
                AppError::Internal
            })?;
        domains.extend(
            exact
                .into_iter()
                .chain(wildcard)
                .filter(|dom| crate::domain::is_exportable_domain(dom, protected_suffixes)),
        );
    }

    let active_source_ids: Vec<Uuid> = ExclusionSource::find()
        .filter(exclusion_source::Column::ExclusionGroupId.eq(exclusion_group_id))
        .filter(exclusion_source::Column::IsActive.eq(true))
        .all(db)
        .await?
        .into_iter()
        .map(|src| src.id)
        .collect();

    if !active_source_ids.is_empty() {
        let source_snaps = ExclusionSourceSnapshot::find()
            .filter(exclusion_source_snapshot::Column::ExclusionSourceId.is_in(active_source_ids))
            .all(db)
            .await?;
        for snap in source_snaps {
            let (exact, wildcard, _) = decode_snapshot_gzip(
                &snap.snapshot_gzip,
                limit,
                Some(&snap.content_sha256),
            )
            .map_err(|err| {
                tracing::error!(%err, "Failed to read exclusion source snapshot for counting");
                AppError::Internal
            })?;
            domains.extend(
                exact
                    .into_iter()
                    .chain(wildcard)
                    .filter(|dom| crate::domain::is_exportable_domain(dom, protected_suffixes)),
            );
        }
    }

    let total = i64::try_from(domains.len()).unwrap_or(i64::MAX);
    if let Some(existing_group) = group {
        let mut active: exclusion_group::ActiveModel = existing_group.into();
        active.cached_count = Set(total);
        active.update(db).await?;
    }
    Ok((manual_len, total))
}

struct PersistExclusionArgs {
    group: exclusion_group::Model,
    snapshot_exists: bool,
    canonical: String,
    parsed: ParseResult,
    etag: Option<String>,
    last_modified: Option<String>,
    duration_ms: i64,
    now: time::PrimitiveDateTime,
}

async fn persist_exclusion_snapshot(
    state: &AppState,
    args: PersistExclusionArgs,
) -> Result<SyncExecutionSummary, AppError> {
    let gzip_bytes = gzip_canonical(&args.canonical).map_err(|err| {
        tracing::error!("Failed to compress exclusion snapshot: {err}");
        AppError::Internal
    })?;
    let remote = crate::cache::ExclusionRemoteSnapshot::from_domains(
        args.parsed.exact_domains,
        args.parsed.wildcard_domains,
    );
    let remote_count_i64 = i64::try_from(remote.len()).unwrap_or(i64::MAX);
    let excl_id = args.group.id;

    let snap = exclusion_snapshot::ActiveModel {
        exclusion_group_id: Set(excl_id),
        entry_count: Set(remote_count_i64),
        snapshot_gzip: Set(gzip_bytes),
        captured_at: Set(args.now),
    };
    let txn = state.db.begin().await?;
    if args.snapshot_exists {
        snap.update(&txn).await?;
    } else {
        snap.insert(&txn).await?;
    }

    let skipped = i64::try_from(args.parsed.skipped_count).unwrap_or(i64::MAX);
    let detected = args.parsed.detected_format;

    let next_refresh =
        exclusion_schedule_with_sources(&args.group, false, Some(args.now), args.now);
    let mut active: exclusion_group::ActiveModel = args.group.into();
    active.etag = Set(args.etag);
    active.last_modified = Set(args.last_modified);
    active.last_status = Set(Some("SUCCESS".to_owned()));
    active.last_error = Set(None);
    active.last_synced_at = Set(Some(args.now));
    active.next_refresh_at = Set(next_refresh);
    active.updated_at = Set(args.now);
    active.update(&txn).await?;
    let (_, total_count) = recompute_exclusion_group_cached_count(
        &txn,
        excl_id,
        state.config.max_decompressed_bytes,
        &state.config.protected_suffixes,
    )
    .await?;
    txn.commit().await?;

    state
        .dns_cache
        .set_scoped_exclusion_snapshot(&state.db, excl_id, remote)
        .await?;

    Ok(SyncExecutionSummary {
        status: "SUCCESS".to_owned(),
        detected_format: Some(detected),
        exact_domains_count: total_count,
        wildcard_domains_count: 0,
        total_domains_count: total_count,
        skipped_lines_count: skipped,
        duration_ms: args.duration_ms,
        error_message: None,
    })
}

struct SyncLogTarget<'a> {
    group_id: Option<Uuid>,
    source_id: Option<Uuid>,
    exclusion_group_id: Option<Uuid>,
    trigger_type: &'a str,
    target_name: &'a str,
}

async fn write_sync_log(
    db: &DatabaseConnection,
    target: SyncLogTarget<'_>,
    summary: &SyncExecutionSummary,
    created_at: time::PrimitiveDateTime,
) -> Result<(), AppError> {
    let row = sync_log::ActiveModel {
        id: Set(Uuid::new_v4()),
        group_id: Set(target.group_id),
        source_id: Set(target.source_id),
        exclusion_group_id: Set(target.exclusion_group_id),
        trigger_type: Set(target.trigger_type.to_owned()),
        target_name: Set(target.target_name.to_owned()),
        status: Set(summary.status.clone()),
        detected_format: Set(summary.detected_format.clone()),
        exact_domains_count: Set(summary.exact_domains_count),
        wildcard_domains_count: Set(summary.wildcard_domains_count),
        total_domains_count: Set(summary.total_domains_count),
        skipped_lines_count: Set(summary.skipped_lines_count),
        duration_ms: Set(summary.duration_ms),
        error_message: Set(summary.error_message.clone()),
        created_at: Set(created_at),
    };
    SyncLog::insert(row).exec(db).await?;
    Ok(())
}

/// Spawns the periodic background scheduler checking due `list_groups` and remote `exclusion_groups`.
#[must_use]
pub fn spawn_scheduler_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(Duration::from_secs(state.config.scheduler_tick_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(err) = run_scheduler_pass(&state).await {
                tracing::error!("Background scheduler pass failed: {err}");
            }
        }
    })
}

pub(crate) fn next_scheduled_refresh(
    is_active: bool,
    interval: Option<i32>,
    last_refresh: Option<time::PrimitiveDateTime>,
    now: time::PrimitiveDateTime,
) -> Option<time::PrimitiveDateTime> {
    interval.filter(|_| is_active).map(|seconds| {
        last_refresh.map_or(now, |last| {
            last.saturating_add(time::Duration::seconds(i64::from(seconds)))
        })
    })
}

pub(crate) fn exclusion_schedule_with_sources(
    group: &exclusion_group::Model,
    has_active_sources: bool,
    last_refresh: Option<time::PrimitiveDateTime>,
    now: time::PrimitiveDateTime,
) -> Option<time::PrimitiveDateTime> {
    let has_remote = group.source_url.is_some() || has_active_sources;
    let interval = group
        .refresh_interval_seconds
        .filter(|seconds| *seconds >= 60)
        .or_else(|| has_active_sources.then_some(3600));
    next_scheduled_refresh(group.is_active && has_remote, interval, last_refresh, now)
}

fn group_is_due(group: &list_group::Model, now: time::PrimitiveDateTime) -> bool {
    group.is_active && group.next_refresh_at.is_none_or(|next| next <= now)
}

fn exclusion_is_due(
    group: &exclusion_group::Model,
    has_active_sources: bool,
    now: time::PrimitiveDateTime,
) -> bool {
    exclusion_schedule_with_sources(group, has_active_sources, group.last_synced_at, now)
        .is_some_and(|next| group.next_refresh_at.unwrap_or(next) <= now)
}

#[derive(Clone, Copy, Debug)]
enum ScheduledRefresh {
    Group(Uuid),
    Exclusion(Uuid),
}

impl ScheduledRefresh {
    async fn run(self, state: &AppState) -> Result<(), AppError> {
        match self {
            Self::Group(id) => {
                let _refresh = state.group_refreshes.claim(id)?;
                if let Some(group) = ListGroup::find_by_id(id).one(&state.db).await?
                    && group_is_due(&group, crate::timestamps::now_utc())
                {
                    sync_claimed_group(state, id, "SCHEDULER").await?;
                }
            }
            Self::Exclusion(id) => {
                let _refresh = state.exclusion_refreshes.claim(id)?;
                if let Some(group) = ExclusionGroup::find_by_id(id).one(&state.db).await? {
                    let has_active_sources = ExclusionSource::find()
                        .filter(exclusion_source::Column::ExclusionGroupId.eq(id))
                        .filter(exclusion_source::Column::IsActive.eq(true))
                        .one(&state.db)
                        .await?
                        .is_some();
                    if exclusion_is_due(&group, has_active_sources, crate::timestamps::now_utc()) {
                        sync_claimed_exclusion_group(state, group).await?;
                    }
                }
            }
        }
        Ok(())
    }
}

async fn run_scheduler_pass(state: &AppState) -> Result<(), AppError> {
    if let Err(err) = state.dns_cache.retry_dirty_recompile(&state.db).await {
        tracing::warn!(%err, "Cache reconciliation will be retried");
    }
    let now = crate::timestamps::now_utc();
    let groups = ListGroup::find()
        .filter(list_group::Column::IsActive.eq(true))
        .all(&state.db)
        .await?;
    let excl_groups = ExclusionGroup::find()
        .filter(exclusion_group::Column::IsActive.eq(true))
        .all(&state.db)
        .await?;
    let groups_with_active_sources: HashSet<Uuid> = ExclusionSource::find()
        .filter(exclusion_source::Column::IsActive.eq(true))
        .all(&state.db)
        .await?
        .into_iter()
        .map(|src| src.exclusion_group_id)
        .collect();
    let due_groups = groups
        .into_iter()
        .filter(|group| group_is_due(group, now))
        .map(|group| ScheduledRefresh::Group(group.id));
    let due_exclusions = excl_groups
        .into_iter()
        .filter(|group| {
            let has_active = groups_with_active_sources.contains(&group.id);
            (group.source_url.is_some() || has_active) && exclusion_is_due(group, has_active, now)
        })
        .map(|group| ScheduledRefresh::Exclusion(group.id));
    stream::select(stream::iter(due_groups), stream::iter(due_exclusions))
        .for_each_concurrent(MAX_SCHEDULED_REFRESHES, |job| async move {
            if let Err(err) = job.run(state).await {
                tracing::error!(?job, "Scheduled refresh failed: {err}");
            }
        })
        .await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn blocks_ssrf_targets_and_allows_explicit_test_opt_in() {
        for blocked in [
            "http://127.0.0.1/list.txt",
            "http://[::1]/list.txt",
            "http://192.0.2.10/list.txt",
            "http://[2001:db8::1]/list.txt",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_feed_url(blocked, false).await.is_err(),
                "{blocked} must be blocked"
            );
        }
        assert!(
            validate_feed_url("http://127.0.0.1/list.txt", true)
                .await
                .is_ok()
        );
        assert!(validate_feed_url("file:///etc/passwd", true).await.is_err());

        // Check special-use ranges locally without using them as fetch targets.
        for ip in [
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(169, 254, 0, 0),
            Ipv4Addr::new(100, 64, 0, 0),
        ] {
            assert!(is_ssrf_blocked_ip(ip.into()));
        }
        let last_documentation_ip = Ipv4Addr::new(192, 0, 2, 255);
        let next_ip = Ipv4Addr::from_bits(last_documentation_ip.to_bits() + 1);
        assert!(!is_ssrf_blocked_ip(next_ip.into()));
    }

    #[tokio::test]
    async fn connector_validates_dns_answers_and_retains_the_http_hostname() -> TestResult {
        let server = MockServer::start().await;
        let db = crate::db::connect("sqlite::memory:").await?;
        let cipher = Arc::new(crate::crypto::SecretCipher::Plaintext);
        let strict = AppState::new(db.clone(), Arc::default(), Arc::clone(&cipher))?;
        let allowed = AppState::new(
            db,
            Arc::new(crate::config::RuntimeConfig {
                allow_private_feed_targets: true,
                ..Default::default()
            }),
            cipher,
        )?;
        let host = format!("localhost:{}", server.address().port());
        let url = format!("http://{host}/feed.txt");
        Mock::expect(
            Mock::given(method("GET"))
                .and(path("/feed.txt"))
                .and(header("host", host.as_str()))
                .respond_with(ResponseTemplate::new(200)),
            1,
        )
        .mount(&server)
        .await;

        // Exercise the client directly to verify that the connector enforces its own policy.
        assert!(
            strict
                .http_client
                .get(&url)
                .send()
                .await
                .expect_err("blocked DNS address")
                .is_connect()
        );
        assert_eq!(
            allowed.http_client.get(&url).send().await?.status(),
            reqwest::StatusCode::OK
        );
        server.verify().await;
        Ok(())
    }

    async fn test_state() -> TestResult<AppState> {
        let db = crate::db::connect("sqlite::memory:").await?;
        crate::db::run_migrations(&db).await?;
        let cfg = crate::config::RuntimeConfig {
            fetch_timeout_seconds: 10,
            allow_private_feed_targets: true,
            ..crate::config::RuntimeConfig::default()
        };
        Ok(AppState::new(
            db,
            Arc::new(cfg),
            Arc::new(crate::crypto::SecretCipher::Plaintext),
        )?)
    }

    async fn insert_group(state: &AppState, name: &str) -> TestResult<Uuid> {
        let now = crate::timestamps::now_utc();
        let group_id = Uuid::new_v4();
        list_group::ActiveModel {
            id: Set(group_id),
            name: Set(name.to_owned()),
            description: Set(None),
            refresh_interval_seconds: Set(3600),
            is_active: Set(true),
            last_refreshed_at: Set(None),
            next_refresh_at: Set(None),
            cached_exact_count: Set(0),
            cached_wildcard_count: Set(0),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&state.db)
        .await?;
        Ok(group_id)
    }

    async fn insert_remote_source(
        state: &AppState,
        group_id: Uuid,
        url: String,
    ) -> TestResult<Uuid> {
        let now = crate::timestamps::now_utc();
        let source_id = Uuid::new_v4();
        list_source::ActiveModel {
            id: Set(source_id),
            group_id: Set(group_id),
            name: Set("upstream".to_owned()),
            source_kind: Set("REMOTE_URL".to_owned()),
            source_url: Set(Some(state.cipher.seal(&url)?)),
            manual_content: Set(None),
            parser_mode: Set("AUTO".to_owned()),
            parser_config_json: Set(None),
            outbound_origin_digest: Set(None),
            outbound_headers_sealed: Set(None),
            user_agent: Set(None),
            is_active: Set(true),
            etag: Set(None),
            last_modified: Set(None),
            last_status: Set(None),
            last_error: Set(None),
            last_detected_format: Set(None),
            last_exact_count: Set(0),
            last_wildcard_count: Set(0),
            last_skipped_count: Set(0),
            last_synced_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&state.db)
        .await?;
        Ok(source_id)
    }

    #[tokio::test]
    async fn scheduler_finishes_fast_groups_and_allowlists_while_a_group_is_stalled() -> TestResult
    {
        use axum::{Router, routing::get};
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let slow_route = {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            move || async move {
                started.notify_one();
                release.notified().await;
                "slow.example.com\n"
            }
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .route("/slow", get(slow_route))
            .route("/fast", get(|| async { "fast.example.com\n" }))
            .route("/allow", get(|| async { "allowed.example.com\n" }));
        let upstream = tokio::spawn(async move { axum::serve(listener, app).await });

        let state = test_state().await?;
        let slow = insert_group(&state, "slow").await?;
        let fast = insert_group(&state, "fast").await?;
        insert_remote_source(&state, slow, format!("{base}/slow")).await?;
        insert_remote_source(&state, fast, format!("{base}/fast")).await?;
        let now = crate::timestamps::now_utc();
        let allowlist = exclusion_group::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set("allowlist".to_owned()),
            is_global: Set(true),
            is_active: Set(true),
            source_url: Set(Some(state.cipher.seal(&format!("{base}/allow"))?)),
            refresh_interval_seconds: Set(Some(3600)),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        }
        .insert(&state.db)
        .await?;

        let scheduler_state = state.clone();
        let pass = tokio::spawn(async move { run_scheduler_pass(&scheduler_state).await });
        tokio::time::timeout(Duration::from_secs(3), async {
            started.notified().await;
            loop {
                let fast_group = ListGroup::find_by_id(fast)
                    .one(&state.db)
                    .await?
                    .ok_or("fast group")?;
                let allowance = ExclusionSnapshot::find_by_id(allowlist.id)
                    .one(&state.db)
                    .await?;
                if fast_group.last_refreshed_at.is_some() && allowance.is_some() {
                    assert_eq!(fast_group.cached_exact_count, 1);
                    assert_eq!(allowance.map(|snapshot| snapshot.entry_count), Some(1));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
        let slow_group = ListGroup::find_by_id(slow)
            .one(&state.db)
            .await?
            .ok_or("slow group")?;
        assert_eq!(slow_group.last_refreshed_at, None);

        release.notify_one();
        pass.await??;
        upstream.abort();
        Ok(())
    }

    #[tokio::test]
    async fn handles_conditional_304_and_preserves_source_snapshot_on_bad_responses() -> TestResult
    {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/feed.txt"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"v1\"")
                    .set_body_string("ads.example.com\n*.wild.example.org\n"),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;

        let state = test_state().await?;
        let group_id = insert_group(&state, "test-group").await?;
        let source_id =
            insert_remote_source(&state, group_id, format!("{}/feed.txt", server.uri())).await?;

        // 1. Initial sync -> SUCCESS
        let first = sync_single_source(&state, source_id, "MANUAL").await?;
        assert_eq!(first.status, "SUCCESS");
        assert_eq!(first.exact_domains_count, 1);
        assert_eq!(first.wildcard_domains_count, 1);

        // 2. Conditional 304 Not Modified -> NOT_MODIFIED
        Mock::given(method("GET"))
            .and(path("/feed.txt"))
            .and(header("if-none-match", "\"v1\""))
            .respond_with(ResponseTemplate::new(304))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        let second = sync_single_source(&state, source_id, "MANUAL").await?;
        assert_eq!(second.status, "NOT_MODIFIED");
        assert_eq!(second.total_domains_count, 2);

        let initial = SourceSnapshot::find_by_id(source_id)
            .one(&state.db)
            .await?
            .ok_or("stored snapshot")?;
        for (status, body, diagnostic) in bad_upstream_responses() {
            server.reset().await;
            Mock::given(method("GET"))
                .and(path("/feed.txt"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .mount(&server)
                .await;
            let degraded = sync_single_source(&state, source_id, "MANUAL").await?;
            assert_eq!(degraded.status, "DEGRADED");
            assert_eq!(degraded.total_domains_count, 2);
            assert!(
                degraded
                    .error_message
                    .as_deref()
                    .is_some_and(|message| message.contains(diagnostic))
            );
            let stored = SourceSnapshot::find_by_id(source_id).one(&state.db).await?;
            assert_eq!(stored.as_ref(), Some(&initial));
            assert_eq!(state.dns_cache.unique_cached_domains_count().await, 2);
        }
        Ok(())
    }

    /// Upstream responses that must never replace a non-empty Last-Known-Good snapshot.
    fn bad_upstream_responses() -> [(u16, &'static str, &'static str); 11] {
        [
            (202, "other.example.test\n", "non-200 status 202"),
            (204, "", "non-200 status 204"),
            (206, "other.example.test\n", "non-200 status 206"),
            (404, "Not Found", "non-200 status 404"),
            (410, "Gone", "non-200 status 410"),
            (429, "Too Many Requests", "429"),
            (500, "Internal Server Error", "non-200 status 500"),
            (200, "", "0 valid domains"),
            (200, "# Empty feed\n", "0 valid domains"),
            (200, "<!DOCTYPE html><html>Error</html>", "HTML/XML"),
            (
                200,
                concat!(
                    "<!DOCTYPE html>\n<html lang=\"en\" data-color-mode=\"auto\">\n",
                    "<head><meta charset=\"utf-8\"><title>list.txt at main</title></head>\n",
                    "<body><div class=\"repository-content\">blob wrapper</div></body></html>\n",
                ),
                "HTML/XML",
            ),
        ]
    }

    #[tokio::test]
    async fn preserves_exclusion_snapshot_on_bad_responses() -> TestResult {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/allow.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("allowed.example.com\n"))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        let state = test_state().await?;
        let now = crate::timestamps::now_utc();
        let group = exclusion_group::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set("remote-allowlist".to_owned()),
            is_global: Set(true),
            is_active: Set(true),
            source_url: Set(Some(
                state.cipher.seal(&format!("{}/allow.txt", server.uri()))?,
            )),
            refresh_interval_seconds: Set(Some(3600)),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        }
        .insert(&state.db)
        .await?;

        let first = sync_exclusion_group(&state, group.id).await?;
        assert_eq!(first.status, "SUCCESS");
        assert_eq!(first.total_domains_count, 1);
        let initial = ExclusionSnapshot::find_by_id(group.id)
            .one(&state.db)
            .await?
            .ok_or("stored exclusion snapshot")?;

        for (status, body, diagnostic) in bad_upstream_responses() {
            server.reset().await;
            Mock::given(method("GET"))
                .and(path("/allow.txt"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .mount(&server)
                .await;
            let degraded = sync_exclusion_group(&state, group.id).await?;
            assert_eq!(degraded.status, "DEGRADED", "status {status} body {body:?}");
            assert_eq!(degraded.total_domains_count, 1);
            assert!(
                degraded
                    .error_message
                    .as_deref()
                    .is_some_and(|message| message.contains(diagnostic)),
                "status {status}: {:?}",
                degraded.error_message
            );
            let stored = ExclusionSnapshot::find_by_id(group.id)
                .one(&state.db)
                .await?;
            assert_eq!(stored.as_ref(), Some(&initial));
        }
        Ok(())
    }

    #[tokio::test]
    async fn blocks_all_transitional_ssrf_ranges_userinfo_crlf_and_redirect_hops() -> TestResult {
        use std::net::Ipv6Addr;

        for blocked_v6 in [
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
            Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 1),
            Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0x7f00, 1),
            Ipv6Addr::new(0x2002, 0x7f00, 1, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
        ] {
            assert!(
                is_ssrf_blocked_ip(IpAddr::V6(blocked_v6)),
                "expected IPv6 {blocked_v6} to be blocked"
            );
        }

        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/feed.txt",
            "http://[::ffff:127.0.0.1]/feed.txt",
            "http://[::127.0.0.1]/feed.txt",
            "http://[2002:7f00:1::1]/feed.txt",
            "https://user:pass@feeds.example.org/list.txt",
            "https://feeds.example.org/\r\nX-Injected: 1",
        ] {
            assert!(
                validate_feed_url(bad_url, false).await.is_err(),
                "expected {bad_url:?} to be rejected"
            );
        }

        assert!(validate_fetch_headers_config(Some("good-ua/1.0"), None).is_ok());
        assert!(validate_fetch_headers_config(Some("bad-ua\r\nX: 1"), None).is_err());
        assert!(
            validate_fetch_headers_config(None, Some(r#"{"headers":{"Host":"169.254.169.254"}}"#))
                .is_err()
        );
        assert!(
            validate_fetch_headers_config(None, Some(r#"{"headers":{"X-Test":"bad\r\nval"}}"#))
                .is_err()
        );

        let initial = reqwest::Url::parse("https://feeds.example.org/list.txt")?;
        for status in [301u16, 302, 307, 308] {
            for target in [
                "http://127.0.0.1/secret",
                "https://127.0.0.1/secret",
                "https://[::1]/secret",
                "https://169.254.169.254/latest",
                "https://[::ffff:127.0.0.1]/secret",
                "https://user:pass@other.example.org/secret",
            ] {
                assert!(
                    resolve_redirect_url(&initial, target, false).await.is_err(),
                    "status {status} redirect to {target} must be blocked"
                );
            }
        }

        // Verify live HTTP redirect hop (301/302/307/308) -> loopback makes 0 hits to target.
        let loopback_target = MockServer::start().await;
        Mock::expect(
            Mock::given(method("GET"))
                .and(path("/secret"))
                .respond_with(ResponseTemplate::new(200).set_body_string("leaked.example.com\n")),
            0,
        )
        .mount(&loopback_target)
        .await;

        let db = crate::db::connect("sqlite::memory:").await?;
        let cipher = Arc::new(crate::crypto::SecretCipher::Plaintext);
        let strict = AppState::new(db, Arc::default(), cipher)?;
        let http_initial = reqwest::Url::parse("http://feeds.example.org/list.txt")?;
        for status in [301u16, 302, 307, 308] {
            let resp = reqwest::Response::from(
                axum::http::Response::builder()
                    .status(status)
                    .header("Location", format!("{}/secret", loopback_target.uri()))
                    .body("")?,
            );
            assert!(follow_redirect_hop(&resp, &http_initial, 0, false).is_err());
        }
        let port = loopback_target.address().port();
        assert!(
            strict
                .http_client
                .get(format!("http://localhost:{port}/secret"))
                .send()
                .await
                .is_err()
        );
        Ok(())
    }
    #[tokio::test]
    async fn identical_normalized_payload_keeps_snapshot_and_wildcard_etag_is_ignored() -> TestResult
    {
        let server = MockServer::start().await;
        let state = test_state().await?;
        let group = insert_group(&state, "identical").await?;
        let source = insert_remote_source(&state, group, format!("{}/same", server.uri())).await?;
        let mut original = None;
        for (body, new_etag, expected_validator) in [
            ("same.example.com\n", "\"v1\"", None),
            ("# Changed comment\rSAME.EXAMPLE.COM\r", "*", Some("\"v1\"")),
            ("same.example.com\n", "W/\"v2\"", None),
        ] {
            server.reset().await;
            Mock::expect(
                Mock::given(path("/same")).respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("ETag", new_etag)
                        .set_body_string(body),
                ),
                1,
            )
            .mount(&server)
            .await;
            let summary = sync_single_source(&state, source, "MANUAL").await?;
            assert_eq!(summary.status, "SUCCESS");
            let snapshot = SourceSnapshot::find_by_id(source)
                .one(&state.db)
                .await?
                .ok_or("snapshot")?;
            assert_eq!(&snapshot, original.get_or_insert_with(|| snapshot.clone()));
            let requests = server.received_requests().await.ok_or("requests")?;
            let request = requests.first().ok_or("request")?;
            assert_eq!(
                request
                    .headers
                    .get("if-none-match")
                    .and_then(|value| value.to_str().ok()),
                expected_validator
            );
        }
        let stored = ListSource::find_by_id(source)
            .one(&state.db)
            .await?
            .ok_or("source")?;
        assert_eq!(stored.etag.as_deref(), Some("W/\"v2\""));
        Ok(())
    }

    #[tokio::test]
    async fn held_source_does_not_fetch_and_stale_write_cannot_restore_validators() -> TestResult {
        let server = MockServer::start().await;
        let state = test_state().await?;
        let group = insert_group(&state, "held").await?;
        let source_id =
            insert_remote_source(&state, group, format!("{}/active", server.uri())).await?;
        Mock::expect(
            Mock::given(path("/active"))
                .respond_with(ResponseTemplate::new(200).set_body_string("held.example.org\n")),
            1,
        )
        .mount(&server)
        .await;
        assert_eq!(
            sync_single_source(&state, source_id, "MANUAL")
                .await?
                .status,
            "SUCCESS"
        );
        let prior = ListSource::find_by_id(source_id)
            .one(&state.db)
            .await?
            .ok_or("source")?;
        let mut edit: list_source::ActiveModel = prior.clone().into();
        edit.parser_config_json = Set(Some(r#"{"hold":true}"#.to_owned()));
        edit.updated_at = Set(prior.updated_at + time::Duration::seconds(1));
        edit.update(&state.db).await?;
        let stale_update = update_current_source(
            &state.db,
            &prior,
            list_source::ActiveModel {
                etag: Set(Some("\"stale\"".to_owned())),
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(stale_update, Err(AppError::Conflict(_))));
        let held = sync_single_source(&state, source_id, "MANUAL").await?;
        assert_eq!(held.status, "HELD");
        assert_eq!(held.total_domains_count, 1);
        assert_eq!(held.error_message, None);
        server.verify().await;
        Ok(())
    }

    #[tokio::test]
    async fn total_deadline_covers_redirect_and_retry() -> TestResult {
        let server = MockServer::start().await;
        let state = test_state().await?;
        Mock::given(path("/redirect"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "/delay")
                    .set_delay(Duration::from_millis(260)),
            )
            .mount(&server)
            .await;
        Mock::expect(
            Mock::given(path("/delay"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1")),
            1,
        )
        .mount(&server)
        .await;
        let extra = ExtraFetchHeaders::default();
        let result = fetch_remote_bytes(FetchRemoteParams {
            state: &state,
            initial_url: format!("{}/redirect", server.uri()).parse()?,
            extra: &extra,
            conditional: ConditionalHeaders::default(),
            timeout: Duration::from_millis(900),
        })
        .await;
        assert!(
            matches!(result, Err((Some(429), msg)) if msg.contains("remaining fetch deadline"))
        );
        server.verify().await;
        Ok(())
    }

    #[test]
    fn rejects_edge_controls_and_case_insensitive_duplicate_headers() {
        assert!(validate_fetch_headers_config(Some("\rsynthetic-agent"), None).is_err());
        assert!(validate_fetch_headers_config(None, Some(r#"{"user_agent":"agent\n"}"#)).is_err());
        assert!(
            validate_fetch_headers_config(None, Some(r#"{"headers":{"X-Feed":"a","x-feed":"b"}}"#))
                .is_err()
        );
        assert!(
            validate_fetch_headers_config(None, Some(r#"{"headers":{"X-Feed":"a","X-Feed":"b"}}"#))
                .is_err()
        );
        assert!(valid_etag("\"\""));
        assert!(valid_etag("W/\"v2\""));
        assert!(!valid_etag("*"));
        assert!(!valid_etag("\"too many spaces\""));
    }
}
