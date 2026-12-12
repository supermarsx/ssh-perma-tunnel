//! UTC instants for persisted and externally visible SPT timestamps.
//!
//! Retains the existing RFC 3339 wire format: `Z` and 0, 3, 6, or 9
//! fractional digits, up to the precision of the instant.

use std::{
    fmt,
    ops::{Add, Sub},
    str::FromStr,
};

use jiff::{civil, tz::TimeZone, Timestamp};

/// Signed elapsed time for wall-clock timestamp arithmetic.
pub use jiff::SignedDuration;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A UTC instant; offset timestamps are normalized to UTC on input.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UtcTimestamp(Timestamp);

impl UtcTimestamp {
    /// Capture the current wall-clock time in UTC.
    #[must_use]
    pub fn now() -> Self {
        Self(Timestamp::now())
    }

    /// Construct from an instant.
    #[must_use]
    pub const fn from_instant(instant: Timestamp) -> Self {
        Self(instant)
    }

    /// Return the underlying instant for calendar operations.
    #[must_use]
    pub const fn into_instant(self) -> Timestamp {
        self.0
    }

    /// Construct from a UTC calendar date and time.
    /// # Errors
    /// The civil date or timestamp must be valid and in range.
    pub fn from_utc(
        year: i16,
        month: i8,
        day: i8,
        hour: i8,
        minute: i8,
        second: i8,
    ) -> Result<Self, jiff::Error> {
        civil::DateTime::new(year, month, day, hour, minute, second, 0)
            .and_then(|civil| civil.to_zoned_datetime(TimeZone::UTC))
            .map(|zoned| Self(zoned.timestamp()))
    }

    /// Construct from whole Unix seconds and a positive nanosecond fraction.
    /// # Errors
    /// The components must be in range.
    pub fn from_unix(seconds: i64, nanos: i32) -> Result<Self, jiff::Error> {
        Timestamp::new(seconds, nanos).map(Self)
    }

    /// Convert to civil date and time in UTC.
    #[must_use]
    pub fn civil(self) -> civil::DateTime {
        self.0.to_zoned_datetime(TimeZone::UTC).datetime()
    }

    /// Return the elapsed signed duration since an earlier instant.
    #[must_use]
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }

    /// Render RFC 3339 with the numeric UTC offset, for existing logs.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        self.to_string().replace('Z', "+00:00")
    }
}

impl Add<SignedDuration> for UtcTimestamp {
    type Output = Self;

    fn add(self, delta: SignedDuration) -> Self {
        Self(self.0 + delta)
    }
}

impl Sub<SignedDuration> for UtcTimestamp {
    type Output = Self;

    fn sub(self, delta: SignedDuration) -> Self {
        Self(self.0 - delta)
    }
}

impl Sub for UtcTimestamp {
    type Output = SignedDuration;

    fn sub(self, earlier: Self) -> SignedDuration {
        self.duration_since(earlier)
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Jiff uses the fewest fraction digits by default. SPT historically
        // emitted whole millisecond, microsecond, or nanosecond groups.
        let nanos = self.0.subsec_nanosecond();
        let precision = if nanos == 0 {
            0
        } else if nanos % 1_000_000 == 0 {
            3
        } else if nanos % 1_000 == 0 {
            6
        } else {
            9
        };
        write!(f, "{:.precision$}", self.0)
    }
}

impl FromStr for UtcTimestamp {
    type Err = jiff::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        input.parse().map(Self)
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_fraction_group_widths() {
        for (input, expected) in [
            ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
            ("1970-01-01T00:00:00.1Z", "1970-01-01T00:00:00.100Z"),
            ("1970-01-01T00:00:00.1234Z", "1970-01-01T00:00:00.123400Z"),
            (
                "1969-12-31T23:59:59.899999999Z",
                "1969-12-31T23:59:59.899999999Z",
            ),
        ] {
            let at: UtcTimestamp = input.parse().unwrap();
            assert_eq!(at.to_string(), expected);
            let json = serde_json::to_string(&at).unwrap();
            assert_eq!(json, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<UtcTimestamp>(&json).unwrap(), at);
        }
    }

    #[test]
    fn parses_existing_offset_strings_and_reprints_in_utc() {
        let at: UtcTimestamp = "2026-12-12T10:00:00.01+01:00".parse().unwrap();
        assert_eq!(at.to_string(), "2026-12-12T09:00:00.010Z");
        assert_eq!(at.to_rfc3339(), "2026-12-12T09:00:00.010+00:00");
    }
}
