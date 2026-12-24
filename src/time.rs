//! Time as the protocol sees it.
//!
//! The protocol core never reads a clock. Every entry point is handed the
//! current [`Time`] (a monotonic count of microseconds) and, where a wall-clock
//! value is needed, `wall_ms` from the same [`Clock`]. That is what lets tests
//! run hours of protocol time in milliseconds and jump the clock on purpose.

use std::ops::{Add, Sub};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A point on a monotonic clock, in microseconds since an arbitrary origin.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(u64);

impl Time {
    /// The origin of the clock.
    pub const ZERO: Time = Time(0);
    /// A time later than any real one; used for "no deadline".
    pub const NEVER: Time = Time(u64::MAX);

    /// Microseconds since the origin.
    pub const fn from_micros(us: u64) -> Self {
        Time(us)
    }

    /// Milliseconds since the origin.
    pub const fn from_millis(ms: u64) -> Self {
        Time(ms.saturating_mul(1_000))
    }

    /// Seconds since the origin.
    pub const fn from_secs(s: u64) -> Self {
        Time(s.saturating_mul(1_000_000))
    }

    /// Microseconds since the origin.
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// Time elapsed from `earlier` to `self`; zero if `earlier` is later.
    pub fn since(self, earlier: Time) -> Duration {
        Duration::from_micros(self.0.saturating_sub(earlier.0))
    }
}

impl Add<Duration> for Time {
    type Output = Time;
    fn add(self, rhs: Duration) -> Time {
        let us = u64::try_from(rhs.as_micros()).unwrap_or(u64::MAX);
        Time(self.0.saturating_add(us))
    }
}

impl Sub<Time> for Time {
    type Output = Duration;
    fn sub(self, rhs: Time) -> Duration {
        self.since(rhs)
    }
}

/// A source of time. Implemented by [`SystemClock`] and by the fake clock in
/// [`crate::sim`].
pub trait Clock {
    /// Monotonic time. Used for every timer and for latency measurement.
    fn now(&self) -> Time;
    /// Milliseconds since the Unix epoch. Used only to stamp handshakes.
    fn wall_ms(&self) -> u64;

    /// Both readings at once.
    fn read(&self) -> Now {
        Now { mono: self.now(), wall_ms: self.wall_ms() }
    }
}

/// One reading of both clocks, handed to every entry point of the protocol core.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Now {
    /// Monotonic time: drives every timer and latency measurement.
    pub mono: Time,
    /// Milliseconds since the Unix epoch: only ever feeds the handshake timestamp.
    pub wall_ms: u64,
}

/// The operating system's clocks.
#[derive(Debug, Clone)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// A clock whose [`Time::ZERO`] is now.
    pub fn new() -> Self {
        SystemClock { origin: Instant::now() }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Time {
        Time(u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX))
    }

    fn wall_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_saturates() {
        let t = Time::from_secs(1);
        assert_eq!((t + Duration::from_millis(5)).as_micros(), 1_005_000);
        assert_eq!(Time::from_secs(1) - Time::from_secs(2), Duration::ZERO);
        assert_eq!(Time::NEVER + Duration::from_secs(9), Time::NEVER);
        assert_eq!(Time::from_millis(u64::MAX), Time::NEVER);
    }

    #[test]
    fn system_clock_moves_forward() {
        let c = SystemClock::new();
        let a = c.now();
        let b = c.now();
        assert!(b >= a);
        assert!(c.wall_ms() > 1_700_000_000_000);
    }
}
