//! Exponential backoff with jitter for transient upstream HTTP failures (`429`, `502`, `503`, `504`).

use std::time::Duration;

use rand::RngExt;

/// Returns `true` when HTTP `status` represents a transient upstream rate-limit or gateway error.
#[must_use]
pub const fn is_transient_status(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

/// Computes exponential backoff with up to 50% random jitter for 1-based retry `attempt`.
#[must_use]
pub fn backoff_with_jitter(base: Duration, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(8);
    let mult = 2u32.checked_pow(shift).unwrap_or(256);
    let capped = base.saturating_mul(mult).min(Duration::from_secs(15));
    let jitter_max_ms = (u64::try_from(capped.as_millis()).unwrap_or(500) / 2).max(1);
    let jitter_ms = rand::rng().random_range(0..=jitter_max_ms);
    capped + Duration::from_millis(jitter_ms)
}

/// Parses a Retry-After delay in delta-seconds or HTTP-date form.
#[must_use]
pub fn parse_retry_after(value: &str, now: time::OffsetDateTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    let target =
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc2822).ok()?;
    Some(Duration::try_from(target - now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transient_statuses_and_bounds_backoff() {
        assert!(is_transient_status(429));
        assert!(is_transient_status(503));
        assert!(!is_transient_status(404));
        assert!(!is_transient_status(500));

        let d1 = backoff_with_jitter(Duration::from_millis(100), 1);
        let d20 = backoff_with_jitter(Duration::from_millis(100), 20);
        assert!(d1 >= Duration::from_millis(100));
        assert!(d20 <= Duration::from_secs(23));
    }
    #[test]
    fn parses_retry_after_delta_http_date_and_invalid_values() {
        let now = time::macros::datetime!(2026-11-26 12:00:00 UTC);
        assert_eq!(parse_retry_after("3", now), Some(Duration::from_secs(3)));
        assert_eq!(
            parse_retry_after("Thu, 26 Nov 2026 12:00:04 GMT", now),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            parse_retry_after("Thu, 26 Nov 2026 11:59:59 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("-1", now), None);
        assert_eq!(
            parse_retry_after("18446744073709551616", now),
            Some(Duration::from_secs(u64::MAX))
        );
    }
}
