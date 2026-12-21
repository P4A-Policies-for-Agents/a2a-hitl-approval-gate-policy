// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Time helpers. The wall clock is `std::time::SystemTime` (served by the gateway's WASI host) and
//! the ISO-8601 rendering is done by hand, so the policy needs no date/time crate.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current UTC time as Unix seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Unix seconds to an ISO-8601 string (e.g. `2026-07-06T11:39:00Z`).
pub fn unix_secs_to_iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_rendering_matches_known_instants() {
        assert_eq!(unix_secs_to_iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_secs_to_iso(951_782_400), "2000-02-29T00:00:00Z"); // leap day
        assert_eq!(unix_secs_to_iso(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(unix_secs_to_iso(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn clock_is_after_2025() {
        assert!(now_unix_secs() > 1_735_689_600);
    }
}
