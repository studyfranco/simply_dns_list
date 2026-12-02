//! UTC clock and explicit RFC 3339 / ISO-8601 `serde` serialization for wire timestamps.

use serde::{Deserialize, Deserializer, Serializer, de, ser};
use time::format_description::{BorrowedFormatItem, well_known::Rfc3339};
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

const SECONDS: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");
const FRACTIONAL: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond]");

/// Returns the current UTC timestamp as a [`PrimitiveDateTime`].
#[must_use]
pub fn now_utc() -> PrimitiveDateTime {
    let now = OffsetDateTime::now_utc();
    PrimitiveDateTime::new(now.date(), now.time())
}

/// Parses an RFC 3339 or ISO-8601 UTC timestamp string into a UTC [`PrimitiveDateTime`].
#[must_use]
pub fn parse_rfc3339(value: &str) -> Option<PrimitiveDateTime> {
    if let Ok(parsed) = OffsetDateTime::parse(value, &Rfc3339) {
        let utc = parsed.checked_to_offset(UtcOffset::UTC)?;
        return Some(PrimitiveDateTime::new(utc.date(), utc.time()));
    }
    PrimitiveDateTime::parse(value, SECONDS)
        .or_else(|_| PrimitiveDateTime::parse(value, FRACTIONAL))
        .ok()
}

/// Formats a [`PrimitiveDateTime`] as an RFC 3339 UTC string (`...Z`).
///
/// # Errors
/// Returns [`time::error::Format`] if formatting fails.
pub fn format_rfc3339(value: PrimitiveDateTime) -> Result<String, time::error::Format> {
    let mut output = value.format(SECONDS)?;
    let nanos = value.nanosecond();
    if nanos != 0 {
        use std::fmt::Write as _;
        let (digits, fraction) = if nanos.is_multiple_of(1_000_000) {
            (3, nanos / 1_000_000)
        } else if nanos.is_multiple_of(1_000) {
            (6, nanos / 1_000)
        } else {
            (9, nanos)
        };
        write!(output, ".{fraction:0digits$}").map_err(std::io::Error::other)?;
    }
    output.push('Z');
    Ok(output)
}

/// Serializes a [`PrimitiveDateTime`] as an RFC 3339 UTC string.
///
/// # Errors
/// Returns a serializer error if formatting fails.
pub fn serialize<S>(value: &PrimitiveDateTime, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&format_rfc3339(*value).map_err(ser::Error::custom)?)
}

/// Deserializes a [`PrimitiveDateTime`] from an RFC 3339 or ISO-8601 string.
///
/// # Errors
/// Returns a deserializer error if the string is not a valid timestamp.
pub fn deserialize<'de, D>(deserializer: D) -> Result<PrimitiveDateTime, D::Error>
where
    D: Deserializer<'de>,
{
    parse_rfc3339(&String::deserialize(deserializer)?)
        .ok_or_else(|| de::Error::custom("invalid RFC 3339 / ISO-8601 timestamp"))
}

/// Optional [`PrimitiveDateTime`] `serde` helpers.
pub mod option {
    use super::{
        Deserialize, Deserializer, PrimitiveDateTime, Serializer, de, format_rfc3339,
        parse_rfc3339, ser,
    };

    /// Serializes an optional [`PrimitiveDateTime`] as RFC 3339 UTC or `null`.
    ///
    /// # Errors
    /// Returns a serializer error if formatting fails.
    pub fn serialize<'a, S>(
        value: impl Into<Option<&'a PrimitiveDateTime>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value.into() {
            Some(value) => {
                serializer.serialize_some(&format_rfc3339(*value).map_err(ser::Error::custom)?)
            }
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes an optional [`PrimitiveDateTime`] from RFC 3339 / ISO-8601 or `null`.
    ///
    /// # Errors
    /// Returns a deserializer error if present and malformed.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<PrimitiveDateTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer)?
            .as_deref()
            .map(|value| {
                parse_rfc3339(value)
                    .ok_or_else(|| de::Error::custom("invalid RFC 3339 / ISO-8601 timestamp"))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_rfc3339_utc_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        for (input, expected) in [
            ("2026-11-24T10:26:46Z", "2026-11-24T10:26:46Z"),
            ("2026-11-24T10:26:46", "2026-11-24T10:26:46Z"),
            ("2026-11-24T10:26:46.1Z", "2026-11-24T10:26:46.100Z"),
            (
                "2026-11-24T11:26:46.123456+01:00",
                "2026-11-24T10:26:46.123456Z",
            ),
        ] {
            let dt = parse_rfc3339(input).ok_or("parses")?;
            assert_eq!(format_rfc3339(dt)?, expected);
        }
        Ok(())
    }
}
