//! Public tokenized DNS blocklist feed routes (`/feed/v1/{token}/...`).

use std::str::FromStr;

use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::Deserialize;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset, Weekday};

use crate::api::support::verify_endpoint_owner_permissions;
use crate::bound_ips;
use crate::config::resolve_client_ip;
use crate::crypto::{constant_time_str_eq, sha256_hex};
use crate::entities::{export_endpoint, prelude::ExportEndpoint};
use crate::error::AppError;
use crate::extract::{StrictPath, StrictQuery};
use crate::formats::{FeedVariant, OutputFormat};
use crate::state::AppState;

/// Optional query-string overrides for tokenized feeds.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedQuery {
    /// Output format tag override.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional feed mode (`"list"` default, or `"standalone"` on `onlydomains` / `wildcard`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Whether a Squid ACL should prefix each domain with a dot.
    pub leading_dot: Option<bool>,
    /// Optional comma-separated category filter for `squid`, `squiddot`, and `squidguard`.
    #[serde(default)]
    pub category: Option<String>,
}

/// Handles GET requests for the default list, companion `exceptions.txt`, or a format-tagged filename.
///
/// # Errors
/// Returns an error on an unknown token, inactive endpoint, IP/RBAC denial, or invalid format.
pub async fn serve_feed_leaf(
    State(state): State<AppState>,
    StrictPath((token, leaf)): StrictPath<(String, String)>,
    query: Result<StrictQuery<FeedQuery>, AppError>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    serve_feed_inner(&state, &token, None, &leaf, query, addr, &headers).await
}

/// Handles GET requests for a format tag followed by `list.<ext>` or `exceptions.txt`.
///
/// # Errors
/// Returns an error on an unknown token, inactive endpoint, IP/RBAC denial, or invalid format.
pub async fn serve_feed_tagged(
    State(state): State<AppState>,
    StrictPath((token, tag, leaf)): StrictPath<(String, String, String)>,
    query: Result<StrictQuery<FeedQuery>, AppError>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    serve_feed_inner(&state, &token, Some(&tag), &leaf, query, addr, &headers).await
}

fn split_leaf(leaf: &str) -> Option<(&str, &str)> {
    leaf.strip_suffix(".tar.gz")
        .map(|stem| (stem, "tar.gz"))
        .or_else(|| leaf.rsplit_once('.'))
}

fn require_format_extension(path_tag: Option<&str>, extension: &str) -> Result<(), AppError> {
    if !matches!(extension, "txt" | "json" | "acl" | "domains" | "tar.gz")
        || path_tag
            .and_then(|tag| OutputFormat::from_str(tag).ok())
            .is_some_and(|format| !format.accepts_extension(extension))
    {
        Err(AppError::NotFound)
    } else {
        Ok(())
    }
}

fn rate_limit_exceeded_response(remaining: std::time::Duration) -> Response {
    let retry_after = remaining.as_millis().div_ceil(1000).max(1);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("Retry-After", retry_after.to_string())],
        "Rate limit exceeded for public feed endpoint\n",
    )
        .into_response()
}

fn resolve_requested_format(
    path_tag: Option<&str>,
    query_format: Option<&str>,
    default_format: &str,
) -> Result<OutputFormat, String> {
    if let Some(tag) = path_tag {
        let path_fmt = OutputFormat::from_str(tag)?;
        if let Some(q_fmt) = query_format.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed_q = OutputFormat::from_str(q_fmt)?;
            if parsed_q != path_fmt {
                return Err("conflicting format in path and query string".to_owned());
            }
        }
        return Ok(path_fmt);
    }

    let format_str = query_format
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_format);
    OutputFormat::from_str(format_str)
}

const MAX_CATEGORY_FILTERS: usize = 64;
const MAX_CATEGORY_LEN: usize = 92; // Matches USTAR key limit (100 - "/domains".len()).

fn parse_category_filter(raw: &str) -> Result<Vec<String>, AppError> {
    let mut selected = std::collections::BTreeSet::new();
    let mut count = 0usize;
    for part in raw.split(',') {
        count += 1;
        if count > MAX_CATEGORY_FILTERS {
            return Err(AppError::InvalidInput(format!(
                "category query parameter supports at most {MAX_CATEGORY_FILTERS} entries"
            )));
        }
        let trimmed = part.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_CATEGORY_LEN
            || trimmed.contains("..")
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(AppError::InvalidInput(
                "category query parameter must contain non-empty comma-separated category names"
                    .to_owned(),
            ));
        }
        selected.insert(trimmed.to_ascii_lowercase());
    }
    if selected.is_empty() {
        return Err(AppError::InvalidInput(
            "category query parameter must not be empty".to_owned(),
        ));
    }
    Ok(selected.into_iter().collect())
}

fn resolve_target_and_variant(
    route_tag: Option<&str>,
    leaf: &str,
    default_format: &str,
    query: Result<StrictQuery<FeedQuery>, AppError>,
) -> Result<(OutputFormat, FeedVariant, Option<Vec<String>>), AppError> {
    let (stem, extension) = split_leaf(leaf).ok_or(AppError::NotFound)?;
    let (is_exceptions, path_tag) = if let Some(tag) = route_tag {
        match stem {
            "list" => (false, Some(tag)),
            "exceptions" => (true, Some(tag)),
            _ => return Err(AppError::NotFound),
        }
    } else {
        match stem {
            "list" => (false, None),
            "exceptions" => (true, None),
            other => (false, Some(other)),
        }
    };

    if is_exceptions {
        if extension != "txt" {
            return Err(AppError::NotFound);
        }
        let StrictQuery(query) = query?;
        let format = resolve_requested_format(path_tag, query.format.as_deref(), default_format)
            .map_err(AppError::InvalidInput)?;
        if !format.supports_companion_or_standalone() {
            return Err(AppError::NotFound);
        }
        if query.mode.is_some() {
            return Err(AppError::InvalidInput(
                "mode query parameter is not supported on exceptions.txt".to_owned(),
            ));
        }
        if query.leading_dot.is_some() {
            return Err(AppError::InvalidInput(
                "leading_dot applies to squid and squiddot".to_owned(),
            ));
        }
        if query.category.is_some() {
            return Err(AppError::InvalidInput(
                "category query parameter is not supported on exceptions.txt".to_owned(),
            ));
        }
        return Ok((format, FeedVariant::Exceptions, None));
    }

    require_format_extension(path_tag, extension)?;
    let StrictQuery(query) = query?;
    let format = resolve_requested_format(path_tag, query.format.as_deref(), default_format)
        .map_err(AppError::InvalidInput)?;
    if !format.accepts_extension(extension) {
        return Err(AppError::NotFound);
    }
    let leading_dot = match (format, query.leading_dot) {
        (OutputFormat::Squid, Some(value)) => value,
        (_, None) | (OutputFormat::SquidDot, Some(true)) => false,
        (OutputFormat::SquidDot, Some(false)) => {
            return Err(AppError::InvalidInput(
                "squiddot requires leading dots".to_owned(),
            ));
        }
        (_, Some(_)) => {
            return Err(AppError::InvalidInput(
                "leading_dot applies to squid and squiddot".to_owned(),
            ));
        }
    };

    let selected_categories = if let Some(raw_category) = query.category.as_deref() {
        if !format.is_squid_family() {
            return Err(AppError::InvalidInput(
                "category query parameter applies only to squid, squiddot, and squidguard"
                    .to_owned(),
            ));
        }
        Some(parse_category_filter(raw_category)?)
    } else {
        None
    };

    let variant = match query.mode.as_deref().map(str::trim) {
        None | Some("list") => FeedVariant::List { leading_dot },
        Some("standalone") => {
            if format.supports_companion_or_standalone() {
                FeedVariant::Standalone
            } else {
                return Err(AppError::InvalidInput(
                    "mode=standalone applies only to onlydomains and wildcard".to_owned(),
                ));
            }
        }
        Some(other) => {
            return Err(AppError::InvalidInput(format!(
                "unsupported mode '{other}'; expected 'list' or 'standalone'"
            )));
        }
    };
    Ok((format, variant, selected_categories))
}

async fn serve_feed_inner(
    state: &AppState,
    token: &str,
    route_tag: Option<&str>,
    leaf: &str,
    query: Result<StrictQuery<FeedQuery>, AppError>,
    addr: std::net::SocketAddr,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let trusted_proxies = state.config.trusted_proxies.resolved().await;
    let client_ip = resolve_client_ip(addr.ip(), headers, &trusted_proxies);

    let admission = match state.rate_limiter.reserve_probe(client_ip) {
        Ok(admission) => admission,
        Err(remaining) => return Ok(rate_limit_exceeded_response(remaining)),
    };

    let digest = sha256_hex(token.as_bytes());
    let Some(ep) = ExportEndpoint::find()
        .filter(export_endpoint::Column::TokenDigest.eq(&digest))
        .one(&state.db)
        .await?
        .filter(|found| constant_time_str_eq(&found.token_digest, &digest))
    else {
        return Err(AppError::NotFound);
    };

    if !ep.is_active {
        return Err(AppError::Forbidden(
            "Export endpoint is disabled".to_owned(),
        ));
    }

    if let Some(raw_bound) = ep.bound_ips.as_deref().filter(|s| !s.trim().is_empty()) {
        let entries = bound_ips::parse_bound_ips(raw_bound).map_err(|_| {
            tracing::error!("Invalid bound_ips stored for endpoint {}", ep.id);
            AppError::Internal
        })?;
        if !bound_ips::is_allowed(&entries, client_ip, &state.dns_resolver).await {
            return Err(AppError::Forbidden(
                "Client IP not allowed for this endpoint".to_owned(),
            ));
        }
    }

    verify_endpoint_owner_permissions(state, &ep).await?;
    let (format, variant, selected_categories) =
        resolve_target_and_variant(route_tag, leaf, &ep.default_format, query)?;
    admission.authorize();

    if let Err(remaining) = state
        .rate_limiter
        .check_and_record_endpoint(client_ip, ep.id, format)
    {
        return Ok(rate_limit_exceeded_response(remaining));
    }

    state.dns_cache.retry_dirty_recompile(&state.db).await?;

    let (rendered, slug) = if let Some(cats) = selected_categories.as_deref() {
        if let Some(download) = state
            .dns_cache
            .get_feed_download_filtered(ep.id, format, variant, cats)
            .await?
        {
            download
        } else {
            state.dns_cache.recompile_all_from_db(&state.db).await?;
            state
                .dns_cache
                .get_feed_download_filtered(ep.id, format, variant, cats)
                .await?
                .ok_or(AppError::NotFound)?
        }
    } else if let Some(download) = state
        .dns_cache
        .get_feed_download(ep.id, format, variant)
        .await?
    {
        download
    } else {
        state.dns_cache.recompile_all_from_db(&state.db).await?;
        state
            .dns_cache
            .get_feed_download(ep.id, format, variant)
            .await?
            .ok_or(AppError::NotFound)?
    };

    download_response(&rendered, &slug, headers)
}

fn download_response(
    rendered: &crate::formats::RenderedFeed,
    slug: &str,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let format = rendered.format;
    let mut response_headers = HeaderMap::new();
    insert_header(&mut response_headers, header::ETAG, &rendered.etag)?;
    insert_header(
        &mut response_headers,
        header::LAST_MODIFIED,
        &format_http_date(rendered.last_modified),
    )?;
    response_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    response_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );

    if headers.contains_key(header::IF_NONE_MATCH) {
        if if_none_match_matches(headers, &rendered.etag) {
            return Ok((StatusCode::NOT_MODIFIED, response_headers).into_response());
        }
    } else if let Some(ims) = parse_if_modified_since(headers)
        && ims >= rendered.last_modified
    {
        return Ok((StatusCode::NOT_MODIFIED, response_headers).into_response());
    }

    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(format.content_type()),
    );
    insert_header(
        &mut response_headers,
        "X-DNS-Domains-Count",
        &rendered.domain_count.to_string(),
    )?;
    if format.is_squid_family() {
        let disposition = if format == OutputFormat::SquidGuard {
            "attachment"
        } else {
            "inline"
        };
        let filename = format!(
            "{disposition}; filename=\"{slug}.{}\"",
            format.file_extension()
        );
        insert_header(
            &mut response_headers,
            header::CONTENT_DISPOSITION,
            &filename,
        )?;
    }

    let body = if let Some(gzip) = rendered
        .gzip_body
        .as_ref()
        .filter(|_| accepts_gzip(headers))
    {
        response_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        gzip.clone()
    } else {
        rendered.response_body()
    };

    Ok((response_headers, body).into_response())
}

fn insert_header(
    headers: &mut HeaderMap,
    name: impl axum::http::header::IntoHeaderName,
    value: &str,
) -> Result<(), AppError> {
    headers.insert(name, value.parse().map_err(|_| AppError::Internal)?);
    Ok(())
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let etag = etag.strip_prefix("W/").unwrap_or(etag).as_bytes();
    headers.get_all(header::IF_NONE_MATCH).iter().any(|value| {
        let mut quoted = false;
        value
            .as_bytes()
            .split(|&byte| {
                // Entity tags can contain commas inside the opaque quoted value.
                if byte == b'"' {
                    quoted = !quoted;
                }
                byte == b',' && !quoted
            })
            .any(|item| {
                let item = item.trim_ascii();
                item == b"*" || item.strip_prefix(b"W/").unwrap_or(item) == etag
            })
    })
}

fn parse_if_modified_since(headers: &HeaderMap) -> Option<OffsetDateTime> {
    let raw = headers.get(header::IF_MODIFIED_SINCE)?.to_str().ok()?;
    parse_http_date(raw)
}

/// Formats an [`OffsetDateTime`] as an RFC 7231 IMF-fixdate string in GMT (`Sun, 06 Nov 1994 08:49:37 GMT`).
#[must_use]
pub fn format_http_date(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    let wd = match utc.weekday() {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    };
    let month = match utc.month() {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    format!(
        "{wd}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        utc.day(),
        utc.year(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// Parses an HTTP-date (RFC 7231 IMF-fixdate, RFC 850 obsolete date, or ANSI C `asctime()`) into UTC.
#[must_use]
pub fn parse_http_date(raw: &str) -> Option<OffsetDateTime> {
    let s = raw.trim();
    if let Some((wd_str, rest)) = s.split_once(", ") {
        if let Some(without_gmt) = rest.strip_suffix(" GMT") {
            if without_gmt.contains('-') {
                return parse_rfc850_date(wd_str, without_gmt);
            }
            return parse_imf_fixdate(wd_str, without_gmt);
        }
        return None;
    }
    parse_asctime_date(s)
}

fn parse_imf_fixdate(wd_str: &str, rest: &str) -> Option<OffsetDateTime> {
    let weekday = parse_short_weekday(wd_str)?;
    let bytes = rest.as_bytes();
    // "06 Nov 1994 08:49:37" -> 20 bytes
    if bytes.len() != 20 || bytes[2] != b' ' || bytes[6] != b' ' || bytes[11] != b' ' {
        return None;
    }
    let day = parse_two_digits(&bytes[0..2])?;
    let month = parse_month(std::str::from_utf8(&bytes[3..6]).ok()?)?;
    let year = parse_four_digits(&bytes[7..11])?;
    let time = parse_hms(&bytes[12..20])?;
    build_verified_utc(year, month, day, time, weekday)
}

fn parse_rfc850_date(wd_str: &str, rest: &str) -> Option<OffsetDateTime> {
    let weekday = parse_long_weekday(wd_str)?;
    let bytes = rest.as_bytes();
    // "06-Nov-94 08:49:37" -> 18 bytes
    if bytes.len() != 18 || bytes[2] != b'-' || bytes[6] != b'-' || bytes[9] != b' ' {
        return None;
    }
    let day = parse_two_digits(&bytes[0..2])?;
    let month = parse_month(std::str::from_utf8(&bytes[3..6]).ok()?)?;
    let yy = i32::from(parse_two_digits(&bytes[7..9])?);
    let time = parse_hms(&bytes[10..18])?;

    // RFC 9110 Section 5.6.7: interpret a 2-digit year more than 50 years in the future
    // as the most recent past century.
    let current_year = OffsetDateTime::now_utc().year();
    let century = current_year.div_euclid(100) * 100;
    let mut year = century + yy;
    if year > current_year + 50 {
        year -= 100;
    }
    build_verified_utc(year, month, day, time, weekday)
}

fn parse_asctime_date(s: &str) -> Option<OffsetDateTime> {
    let bytes = s.as_bytes();
    // "Sun Nov  6 08:49:37 1994" -> 24 bytes
    if bytes.len() != 24
        || bytes[3] != b' '
        || bytes[7] != b' '
        || bytes[10] != b' '
        || bytes[19] != b' '
    {
        return None;
    }
    let weekday = parse_short_weekday(std::str::from_utf8(&bytes[0..3]).ok()?)?;
    let month = parse_month(std::str::from_utf8(&bytes[4..7]).ok()?)?;
    let day = if bytes[8] == b' ' {
        if !bytes[9].is_ascii_digit() {
            return None;
        }
        bytes[9] - b'0'
    } else {
        parse_two_digits(&bytes[8..10])?
    };
    let time = parse_hms(&bytes[11..19])?;
    let year = parse_four_digits(&bytes[20..24])?;
    build_verified_utc(year, month, day, time, weekday)
}

fn build_verified_utc(
    year: i32,
    month: Month,
    day: u8,
    time: Time,
    expected_weekday: Weekday,
) -> Option<OffsetDateTime> {
    let date = Date::from_calendar_date(year, month, day).ok()?;
    if date.weekday() != expected_weekday {
        return None;
    }
    Some(PrimitiveDateTime::new(date, time).assume_utc())
}

fn parse_short_weekday(s: &str) -> Option<Weekday> {
    match s {
        "Mon" => Some(Weekday::Monday),
        "Tue" => Some(Weekday::Tuesday),
        "Wed" => Some(Weekday::Wednesday),
        "Thu" => Some(Weekday::Thursday),
        "Fri" => Some(Weekday::Friday),
        "Sat" => Some(Weekday::Saturday),
        "Sun" => Some(Weekday::Sunday),
        _ => None,
    }
}

fn parse_long_weekday(s: &str) -> Option<Weekday> {
    match s {
        "Monday" => Some(Weekday::Monday),
        "Tuesday" => Some(Weekday::Tuesday),
        "Wednesday" => Some(Weekday::Wednesday),
        "Thursday" => Some(Weekday::Thursday),
        "Friday" => Some(Weekday::Friday),
        "Saturday" => Some(Weekday::Saturday),
        "Sunday" => Some(Weekday::Sunday),
        _ => None,
    }
}

fn parse_month(s: &str) -> Option<Month> {
    match s {
        "Jan" => Some(Month::January),
        "Feb" => Some(Month::February),
        "Mar" => Some(Month::March),
        "Apr" => Some(Month::April),
        "May" => Some(Month::May),
        "Jun" => Some(Month::June),
        "Jul" => Some(Month::July),
        "Aug" => Some(Month::August),
        "Sep" => Some(Month::September),
        "Oct" => Some(Month::October),
        "Nov" => Some(Month::November),
        "Dec" => Some(Month::December),
        _ => None,
    }
}

fn parse_two_digits(bytes: &[u8]) -> Option<u8> {
    if bytes.len() != 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return None;
    }
    Some((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
}

fn parse_four_digits(bytes: &[u8]) -> Option<i32> {
    if bytes.len() != 4 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        i32::from(bytes[0] - b'0') * 1000
            + i32::from(bytes[1] - b'0') * 100
            + i32::from(bytes[2] - b'0') * 10
            + i32::from(bytes[3] - b'0'),
    )
}

fn parse_hms(bytes: &[u8]) -> Option<Time> {
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    let hour = parse_two_digits(&bytes[0..2])?;
    let minute = parse_two_digits(&bytes[3..5])?;
    let second = parse_two_digits(&bytes[6..8])?;
    Time::from_hms(hour, minute, second).ok()
}

/// Evaluates `Accept-Encoding` headers according to RFC 9110 quality rules (`;q=0` rejections).
#[must_use]
pub fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut explicit_gzip: Option<u16> = None;
    let mut wildcard: Option<u16> = None;

    for header_val in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let item = item.trim_ascii();
            if item.is_empty() {
                continue;
            }
            let mut parts = item.split(';');
            let Some(coding_raw) = parts.next() else {
                continue;
            };
            let coding = coding_raw.trim_ascii().to_ascii_lowercase();
            let mut quality: Option<u16> = Some(1000);
            for param in parts {
                let Some((k, v)) = param.split_once('=') else {
                    quality = None;
                    break;
                };
                if k.trim_ascii().eq_ignore_ascii_case("q") {
                    quality = parse_qvalue(v.trim_ascii());
                }
            }
            let Some(q) = quality else {
                continue;
            };
            if coding == "gzip" || coding == "x-gzip" {
                explicit_gzip = Some(q);
            } else if coding == "*" {
                wildcard = Some(q);
            }
        }
    }

    explicit_gzip.or(wildcard).unwrap_or(0) > 0
}

fn parse_qvalue(raw: &str) -> Option<u16> {
    if raw == "0" {
        return Some(0);
    }
    if raw == "1" {
        return Some(1000);
    }
    if let Some(frac) = raw.strip_prefix("1.") {
        if frac.len() <= 3 && frac.bytes().all(|b| b == b'0') {
            return Some(1000);
        }
        return None;
    }
    let frac = raw.strip_prefix("0.")?;
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut millis = 0u16;
    let mut scale = 100u16;
    for byte in frac.bytes() {
        millis += u16::from(byte - b'0') * scale;
        scale /= 10;
    }
    Some(millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_imf_fixdate_rfc850_and_asctime_http_dates() {
        let expected = time::macros::datetime!(1994-11-06 08:49:37 UTC);
        assert_eq!(format_http_date(expected), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(expected)
        );
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(expected)
        );
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Some(expected));
        // Wrong weekday or non-GMT must be rejected.
        assert_eq!(parse_http_date("Mon, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 +0100"), None);
    }

    #[test]
    fn evaluates_accept_encoding_gzip_and_q_zero_rejections()
    -> Result<(), Box<dyn std::error::Error>> {
        let check = |value: Option<&str>| -> Result<bool, Box<dyn std::error::Error>> {
            let mut map = HeaderMap::new();
            if let Some(v) = value {
                map.insert(header::ACCEPT_ENCODING, v.parse()?);
            }
            Ok(accepts_gzip(&map))
        };
        assert!(!check(None)?);
        assert!(check(Some("gzip"))?);
        assert!(check(Some("deflate, gzip;q=0.5"))?);
        assert!(check(Some("*;q=0.8"))?);
        assert!(!check(Some("gzip;q=0"))?);
        assert!(!check(Some("gzip;q=0.000"))?);
        assert!(!check(Some("*;q=0.8, gzip;q=0"))?);
        assert!(check(Some("*;q=0, gzip;q=0.5"))?);
        assert!(!check(Some("br, zstd"))?);
        Ok(())
    }

    #[test]
    fn parse_category_filter_enforces_bounds_and_whitelist() {
        assert_eq!(
            parse_category_filter("UT1.Cat-Ads, game, ut1.cat-ads").ok(),
            Some(vec!["game".to_owned(), "ut1.cat-ads".to_owned()])
        );
        // Too many categories (> 64), including duplicates.
        let too_many = vec!["ads"; MAX_CATEGORY_FILTERS + 1].join(",");
        assert!(matches!(
            parse_category_filter(&too_many),
            Err(AppError::InvalidInput(_))
        ));
        // Segment too long (> 92 bytes).
        let too_long = "a".repeat(MAX_CATEGORY_LEN + 1);
        assert!(matches!(
            parse_category_filter(&too_long),
            Err(AppError::InvalidInput(_))
        ));
        // Exactly at max length is allowed.
        let max_len = "a".repeat(MAX_CATEGORY_LEN);
        assert!(parse_category_filter(&max_len).is_ok());
        // Invalid characters, empty segments, path traversal.
        for bad in [
            "",
            "ads,",
            "ads..game",
            "ads/game",
            "ads_game",
            "ads@game",
            "ads game",
            "café",
        ] {
            assert!(
                matches!(parse_category_filter(bad), Err(AppError::InvalidInput(_))),
                "expected InvalidInput for {bad:?}"
            );
        }
    }
}
