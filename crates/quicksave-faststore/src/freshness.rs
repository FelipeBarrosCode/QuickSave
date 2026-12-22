// SPDX-License-Identifier: GPL-3.0-only
// Adapted from managed quicksave-client/src/grant/time.rs.
#[cfg(any(test, all(feature = "staging", debug_assertions)))]
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant, SystemTime};

use crate::GrantFailure as Error;

#[cfg(any(test, all(feature = "staging", debug_assertions)))]
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(30);
const SAFETY_MARGIN: Duration = Duration::from_secs(60);

pub(super) struct Freshness {
    received: Instant,
    wall_deadline: SystemTime,
    usable_for: Duration,
    expired: std::sync::atomic::AtomicBool,
}

impl Freshness {
    #[cfg(any(test, all(feature = "staging", debug_assertions)))]
    pub(super) fn new(
        server_time: &str,
        expires_at: &str,
        max_ttl: Duration,
        wall: SystemTime,
        started: Instant,
        received: Instant,
    ) -> Result<Self, Error> {
        let server = timestamp(server_time).ok_or(Error::TemporaryAccess)?;
        let expires_at = timestamp(expires_at).ok_or(Error::TemporaryAccess)?;
        // R2 also needs a reasonably synchronized wall clock for SigV4. Never extend a
        // grant by compensating for clock skew, response latency, or a later wall rollback.
        let skew = wall
            .duration_since(server)
            .or_else(|_| server.duration_since(wall))
            .map_err(|_| Error::TemporaryAccess)?;
        if skew > MAX_CLOCK_SKEW {
            return Err(Error::TemporaryAccess);
        }
        let ttl = expires_at
            .duration_since(server)
            .map_err(|_| Error::TemporaryAccess)?;
        if ttl > max_ttl {
            return Err(Error::TemporaryAccess);
        }
        let elapsed = received
            .checked_duration_since(started)
            .ok_or(Error::TemporaryAccess)?;
        let absolute = expires_at
            .duration_since(wall)
            .map_err(|_| Error::TemporaryAccess)?;
        let usable_for = ttl
            .checked_sub(elapsed)
            .ok_or(Error::TemporaryAccess)?
            .min(absolute);
        let wall_deadline = wall.checked_add(usable_for).ok_or(Error::TemporaryAccess)?;
        let freshness = Self {
            received,
            wall_deadline,
            usable_for,
            expired: std::sync::atomic::AtomicBool::new(false),
        };
        freshness.remaining(wall, received)?;
        Ok(freshness)
    }

    pub(super) fn remaining(&self, wall: SystemTime, now: Instant) -> Result<Duration, Error> {
        use std::sync::atomic::Ordering::Acquire;

        let usable = now
            .checked_duration_since(self.received)
            .and_then(|age| self.usable_for.checked_sub(age))
            .zip(self.wall_deadline.duration_since(wall).ok())
            .and_then(|(monotonic, wall)| monotonic.min(wall).checked_sub(SAFETY_MARGIN))
            .filter(|duration| !duration.is_zero());
        if usable.is_none() {
            // Once observed expired, a wall-clock correction cannot make the grant usable again.
            self.expired
                .store(true, std::sync::atomic::Ordering::Release);
        }
        usable
            .filter(|_| !self.expired.load(Acquire))
            .ok_or(Error::TemporaryAccess)
    }
}

// The API emits UTC ISO dates (`Date.toISOString`). Parse the Z-suffixed form, with optional
// fractional seconds at SystemTime precision. Reject normalization, offsets, and leap seconds.
#[cfg(any(test, all(feature = "staging", debug_assertions)))]
pub(crate) fn timestamp(input: &str) -> Option<SystemTime> {
    let (date, time) = input.strip_suffix('Z')?.split_once('T')?;
    let (year, date) = date.split_once('-')?;
    let (month, day) = date.split_once('-')?;
    let (hour, time) = time.split_once(':')?;
    let (minute, second) = time.split_once(':')?;
    let (second, fraction) = second
        .split_once('.')
        .map_or((second, None), |(s, f)| (s, Some(f)));
    let nanos = match fraction {
        None => 0,
        Some(f) if (1..=9).contains(&f.len()) => {
            decimal(f, f.len())? * 10u64.pow(9 - f.len() as u32)
        }
        Some(_) => return None,
    };
    let year = decimal(year, 4)?;
    let month = decimal(month, 2)?;
    let day = decimal(day, 2)?;
    let hour = decimal(hour, 2)?;
    let minute = decimal(minute, 2)?;
    let second = decimal(second, 2)?;
    let days_in_month = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1970 || !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let month = (month - 1) as usize;
    if !(1..=days_in_month[month]).contains(&day) {
        return None;
    }
    let days = days_before_year(year) - days_before_year(1970)
        + days_in_month[..month].iter().sum::<u64>()
        + day
        - 1;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds) + Duration::from_nanos(nanos))
}

#[cfg(any(test, all(feature = "staging", debug_assertions)))]
fn decimal(input: &str, width: usize) -> Option<u64> {
    if input.len() != width || !input.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    input.parse().ok()
}

#[cfg(any(test, all(feature = "staging", debug_assertions)))]
fn leap(year: u64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

#[cfg(any(test, all(feature = "staging", debug_assertions)))]
fn days_before_year(year: u64) -> u64 {
    let previous = year - 1;
    previous * 365 + previous / 4 - previous / 100 + previous / 400
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_canonical_utc_expiration_without_calendar_normalization() {
        assert_eq!(timestamp("1970-01-01T00:00:00Z"), Some(UNIX_EPOCH));
        assert_eq!(
            timestamp("2000-02-29T12:34:56.789Z"),
            UNIX_EPOCH.checked_add(Duration::from_millis(951_827_696_789))
        );
        assert_eq!(
            timestamp("2038-01-19T03:14:08.000Z"),
            UNIX_EPOCH.checked_add(Duration::from_secs(2_147_483_648))
        );
        assert_eq!(
            timestamp("1970-01-01T00:00:00.1Z"),
            UNIX_EPOCH.checked_add(Duration::from_millis(100))
        );
        for invalid in [
            "1969-12-31T23:59:59Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T12:00:60Z",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00.z",
            "2026-01-01T00:00:00.1234567890Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00Z\n",
        ] {
            assert!(timestamp(invalid).is_none());
        }
    }

    #[test]
    fn freshness_consumes_latency_and_never_extends_with_wall_clock_rollback() {
        let before = Instant::now();
        let received = before + Duration::from_secs(3);
        let wall = timestamp("2026-11-27T18:30:00.000Z").unwrap();
        let fresh = Freshness::new(
            "2026-11-27T18:30:00.000Z",
            "2026-11-27T18:31:10.000Z",
            Duration::from_secs(120),
            wall,
            before,
            received,
        )
        .unwrap();
        assert_eq!(fresh.remaining(wall, received), Ok(Duration::from_secs(7)));
        assert_eq!(
            fresh.remaining(
                wall - Duration::from_secs(10),
                received + Duration::from_secs(5)
            ),
            Ok(Duration::from_secs(2))
        );
        assert_eq!(
            fresh.remaining(wall + Duration::from_secs(11), received),
            Err(Error::TemporaryAccess)
        );
        assert_eq!(fresh.remaining(wall, received), Err(Error::TemporaryAccess));
        let fresh = Freshness::new(
            "2026-11-27T18:30:00.000Z",
            "2026-11-27T18:31:10.000Z",
            Duration::from_secs(120),
            wall,
            before,
            received,
        )
        .unwrap();
        assert_eq!(
            fresh.remaining(
                wall - Duration::from_secs(10),
                received + Duration::from_secs(7)
            ),
            Err(Error::TemporaryAccess)
        );
        assert!(matches!(
            Freshness::new(
                "2026-11-27T18:30:31.000Z",
                "2026-11-27T18:30:45.000Z",
                Duration::from_secs(120),
                wall,
                before,
                received
            ),
            Err(Error::TemporaryAccess)
        ));
        assert!(matches!(
            Freshness::new(
                "2026-11-27T18:30:00.000Z",
                "2026-11-27T18:32:01.000Z",
                Duration::from_secs(120),
                wall,
                before,
                received
            ),
            Err(Error::TemporaryAccess)
        ));
    }
}
