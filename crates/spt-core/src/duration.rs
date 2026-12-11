//! Spec-style duration parsing and serde glue.
//!
//! Accepts nonnegative strings such as `"5m"`, `"1h30m"`, `"500ms"`
//! and `"2s 200ms"`. Calendar labels use fixed durations, not dates.

use std::{fmt::Write as _, time::Duration};

use crate::error::{Error, Result};

const NANOS_PER_SEC: u128 = 1_000_000_000;
const MONTH_SECS: u64 = 2_630_016;
const YEAR_SECS: u64 = 31_557_600;

fn unit_nanos(name: &str) -> Option<u128> {
    Some(match name {
        "ns" | "nsec" | "nanos" => 1,
        "us" | "µs" | "usec" => 1_000,
        "ms" | "msec" | "millis" => 1_000_000,
        "s" | "sec" | "secs" | "second" | "seconds" => NANOS_PER_SEC,
        "m" | "min" | "mins" | "minute" | "minutes" => 60 * NANOS_PER_SEC,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600 * NANOS_PER_SEC,
        "d" | "day" | "days" => 86_400 * NANOS_PER_SEC,
        "w" | "wk" | "wks" | "week" | "weeks" => 604_800 * NANOS_PER_SEC,
        "M" | "month" | "months" => u128::from(MONTH_SECS) * NANOS_PER_SEC,
        "y" | "yr" | "yrs" | "year" | "years" => u128::from(YEAR_SECS) * NANOS_PER_SEC,
        _ => return None,
    })
}

fn quantity_nanos(quantity: &str, scale: u128) -> Option<u128> {
    let (whole, fraction) = quantity
        .split_once('.')
        .map_or((quantity, None), |(w, f)| (w, Some(f)));
    let whole = u128::from(whole.parse::<u64>().ok()?).checked_mul(scale)?;
    let Some(fraction) = fraction else {
        return Some(whole);
    };
    if fraction.is_empty()
        || fraction.len() > 19
        || scale == 1
        || !fraction.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let denominator = 10u128.pow(u32::try_from(fraction.len()).ok()?);
    let numerator = fraction.parse::<u128>().ok()?.checked_mul(scale)?;
    // Reject rather than round imprecise durations. The established grammar
    // also requires fractional hours and larger units to land on whole seconds.
    if numerator % denominator != 0 {
        return None;
    }
    let fraction_nanos = numerator / denominator;
    if scale >= 3600 * NANOS_PER_SEC && fraction_nanos % NANOS_PER_SEC != 0 {
        return None;
    }
    whole.checked_add(fraction_nanos)
}

/// Parse a spec-style duration string, rejecting invalid units and overflow.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgs("duration must not be empty".into()));
    }
    let invalid =
        |reason: &str| Error::InvalidArgs(format!("invalid duration `{trimmed}`: {reason}"));
    let mut remaining = trimmed;
    let mut nanos = 0u128;
    while !remaining.is_empty() {
        if !remaining.as_bytes()[0].is_ascii_digit() {
            return Err(invalid("expected a nonnegative number before the unit"));
        }
        let number_end = remaining
            .find(|c: char| !c.is_ascii_digit() && c != '.' && !c.is_whitespace())
            .ok_or_else(|| invalid("missing time unit"))?;
        let (number, units) = remaining.split_at(number_end);
        let unit_end = units
            .find(|c: char| !c.is_ascii_alphabetic() && c != 'µ')
            .unwrap_or(units.len());
        let (unit, tail) = units.split_at(unit_end);
        let scale = unit_nanos(unit).ok_or_else(|| invalid("unknown time unit"))?;
        let number: String = number.chars().filter(|c| !c.is_whitespace()).collect();
        let value = quantity_nanos(&number, scale).ok_or_else(|| {
            invalid("number is invalid, too large, or cannot be represented exactly")
        })?;
        nanos = nanos
            .checked_add(value)
            .ok_or_else(|| invalid("number is too large"))?;
        remaining = tail.trim_start();
    }
    let secs = u64::try_from(nanos / NANOS_PER_SEC).map_err(|_| invalid("number is too large"))?;
    let subsec =
        u32::try_from(nanos % NANOS_PER_SEC).map_err(|_| invalid("number is too large"))?;
    Ok(Duration::new(secs, subsec))
}

/// Render a duration in the same compact format accepted by the config and CLI.
#[must_use]
pub fn format_duration(d: Duration) -> String {
    if d.is_zero() {
        return "0s".into();
    }
    let mut out = String::new();
    let mut seconds = d.as_secs();
    let mut nanos = u64::from(d.subsec_nanos());
    for (scale, unit, plural) in [
        (YEAR_SECS, "year", true),
        (MONTH_SECS, "month", true),
        (86_400, "day", true),
        (3600, "h", false),
        (60, "m", false),
        (1, "s", false),
    ] {
        append_unit(&mut out, seconds / scale, unit, plural);
        seconds %= scale;
    }
    for (scale, unit) in [(1_000_000, "ms"), (1_000, "us"), (1, "ns")] {
        append_unit(&mut out, nanos / scale, unit, false);
        nanos %= scale;
    }
    out
}

fn append_unit(out: &mut String, amount: u64, unit: &str, plural: bool) {
    if amount != 0 {
        if !out.is_empty() {
            out.push(' ');
        }
        let suffix = if plural && amount > 1 { "s" } else { "" };
        let _ = write!(out, "{amount}{unit}{suffix}");
    }
}

/// `serde` helper for `#[serde(with = "spt_core::duration::serde_duration")]`.
///
/// Serializes a [`Duration`] as a human-readable string, deserializes from a
/// string using [`parse_duration`].
pub mod serde_duration {
    use std::time::Duration;

    use serde::{de::Error as DeError, Deserialize, Deserializer, Serializer};

    /// Serialize a [`Duration`] as a duration string.
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde requires &T
    pub fn serialize<S: Serializer>(value: &Duration, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&super::format_duration(*value))
    }

    /// Deserialize a [`Duration`] from a duration string.
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Duration, D::Error> {
        let s = String::deserialize(de)?;
        super::parse_duration(&s).map_err(D::Error::custom)
    }
}

/// `serde` helper for `Option<Duration>` fields.
pub mod serde_duration_opt {
    use std::time::Duration;

    use serde::{de::Error as DeError, Deserialize, Deserializer, Serializer};

    /// Serialize `Option<Duration>`; `None` becomes `null`.
    #[allow(clippy::ref_option)] // serde requires &T
    pub fn serialize<S: Serializer>(value: &Option<Duration>, ser: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(d) => ser.serialize_str(&super::format_duration(*d)),
            None => ser.serialize_none(),
        }
    }

    /// Deserialize `Option<Duration>` from an optional duration string.
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Duration>, D::Error> {
        let s: Option<String> = Option::deserialize(de)?;
        match s {
            Some(s) => super::parse_duration(&s)
                .map(Some)
                .map_err(D::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{format_duration, parse_duration, serde_duration, serde_duration_opt};
    use std::time::Duration;

    #[test]
    fn parses_minutes() {
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
    }

    #[test]
    fn parses_compound() {
        assert_eq!(
            parse_duration("1h30m").unwrap(),
            Duration::from_secs(60 * 60 + 30 * 60)
        );
    }

    #[test]
    fn parses_milliseconds() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
    }

    #[test]
    fn legacy_aliases_and_fractions_keep_their_values() {
        assert_eq!(parse_duration("1M 2w 3 days").unwrap().as_secs(), 4_098_816);
        assert_eq!(
            parse_duration("1.5h2.5ms 250µs").unwrap(),
            Duration::new(5400, 2_750_000)
        );
        assert_eq!(
            format_duration(Duration::new(31_557_600 + 2_630_016 + 86400 + 3661, 2001)),
            "1year 1month 1day 1h 1m 1s 2us 1ns"
        );
    }

    #[test]
    fn rejects_negative_inexact_and_out_of_range_durations() {
        for s in [
            "-1s",
            "1.1ns",
            "0.0000000001s",
            "0.0001h",
            "18446744073709551615s 1s",
            "1",
            "1.x",
        ] {
            assert!(parse_duration(s).is_err(), "{s}");
        }
        let max = Duration::MAX;
        assert_eq!(parse_duration(&format_duration(max)).unwrap(), max);
    }

    #[test]
    fn rejects_empty() {
        assert!(parse_duration("").is_err());
        assert!(parse_duration("   ").is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_duration("not-a-duration").is_err());
    }

    #[test]
    fn format_round_trip() {
        let d = Duration::from_secs(3 * 3600 + 25 * 60 + 7);
        let s = format_duration(d);
        assert_eq!(parse_duration(&s).unwrap(), d);
    }

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq, Debug)]
    struct Wrap {
        #[serde(with = "serde_duration")]
        d: Duration,
    }

    #[test]
    fn serde_helper_round_trips() {
        let w = Wrap {
            d: Duration::from_secs(90),
        };
        let json = serde_json::to_string(&w).unwrap();
        assert!(json.contains("1m"));
        let back: Wrap = serde_json::from_str(&json).unwrap();
        assert_eq!(w, back);
    }

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq, Debug)]
    struct WrapOpt {
        #[serde(with = "serde_duration_opt", default)]
        d: Option<Duration>,
    }

    #[test]
    fn serde_helper_opt_some() {
        let w = WrapOpt {
            d: Some(Duration::from_secs(2)),
        };
        let json = serde_json::to_string(&w).unwrap();
        let back: WrapOpt = serde_json::from_str(&json).unwrap();
        assert_eq!(w, back);
    }

    #[test]
    fn serde_helper_opt_none() {
        let w = WrapOpt { d: None };
        let json = serde_json::to_string(&w).unwrap();
        assert_eq!(json, "{\"d\":null}");
        let back: WrapOpt = serde_json::from_str(&json).unwrap();
        assert_eq!(w, back);
    }
}
