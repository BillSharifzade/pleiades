//! Cost limiting for handshakes: token buckets, the cookie secret, a per-address limiter.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::keys::{ct_eq16, mac16};
use crate::time::Time;

/// A token bucket measured on the protocol clock.
#[derive(Clone, Debug)]
pub(crate) struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Time,
}

impl TokenBucket {
    pub(crate) fn new(rate: f64, burst: f64, now: Time) -> Self {
        TokenBucket { rate, burst, tokens: burst, last: now }
    }

    fn refill(&mut self, now: Time) {
        let dt = now.since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
    }

    /// Takes one token if available.
    pub(crate) fn take(&mut self, now: Time) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether the bucket has refilled completely, so an idle entry can be forgotten.
    pub(crate) fn is_full(&mut self, now: Time) -> bool {
        self.refill(now);
        self.tokens >= self.burst
    }
}

/// The secret behind cookies, rotated on a schedule. The previous secret stays
/// valid for one more period so a cookie issued just before rotation still works.
pub(crate) struct CookieJar {
    current: [u8; 32],
    previous: [u8; 32],
    rotated: Time,
    lifetime: Duration,
}

fn addr_bytes(a: SocketAddr) -> Vec<u8> {
    let mut v = match a.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    v.extend_from_slice(&a.port().to_be_bytes());
    v
}

impl CookieJar {
    pub(crate) fn new(secret: [u8; 32], now: Time, lifetime: Duration) -> Self {
        CookieJar { current: secret, previous: secret, rotated: now, lifetime }
    }

    /// Replaces the secret if it is due. `fresh` is only called when needed.
    pub(crate) fn maybe_rotate(&mut self, now: Time, fresh: impl FnOnce() -> [u8; 32]) {
        if now.since(self.rotated) >= self.lifetime {
            self.previous = self.current;
            self.current = fresh();
            self.rotated = now;
        }
    }

    /// The cookie for a source address under the current secret.
    pub(crate) fn cookie_for(&self, from: SocketAddr) -> [u8; 16] {
        mac16(&self.current, &[&addr_bytes(from)])
    }

    /// Whether `mac2` over `input` was made with a cookie we could have issued to `from`.
    pub(crate) fn accepts(&self, from: SocketAddr, input: &[u8], mac2: &[u8; 16]) -> bool {
        if *mac2 == [0; 16] {
            return false;
        }
        let ab = addr_bytes(from);
        let a = ct_eq16(mac2, &mac16(&mac16(&self.current, &[&ab]), &[input]));
        let b = ct_eq16(mac2, &mac16(&mac16(&self.previous, &[&ab]), &[input]));
        a | b
    }
}

/// A bounded table of per-address buckets.
pub(crate) struct IpLimiter {
    map: HashMap<IpAddr, TokenBucket>,
    rate: f64,
    burst: f64,
    cap: usize,
}

impl IpLimiter {
    pub(crate) fn new(rate: f64, burst: f64, cap: usize) -> Self {
        IpLimiter { map: HashMap::new(), rate, burst, cap }
    }

    /// Whether `ip` may start another handshake now.
    pub(crate) fn allow(&mut self, ip: IpAddr, now: Time) -> bool {
        if !self.map.contains_key(&ip) && self.map.len() >= self.cap {
            self.map.retain(|_, b| !b.is_full(now));
            if self.map.len() >= self.cap {
                return false;
            }
        }
        let (rate, burst) = (self.rate, self.burst);
        self.map.entry(ip).or_insert_with(|| TokenBucket::new(rate, burst, now)).take(now)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_rate() {
        let mut b = TokenBucket::new(10.0, 5.0, Time::ZERO);
        let t0 = Time::from_secs(1);
        assert_eq!((0..10).filter(|_| b.take(t0)).count(), 5);
        assert!(!b.take(t0));
        assert!(b.take(t0 + Duration::from_millis(100)));
        assert!(!b.take(t0 + Duration::from_millis(100)));
        // A long idle time refills only up to the burst.
        let later = t0 + Duration::from_secs(3600);
        assert_eq!((0..10).filter(|_| b.take(later)).count(), 5);
    }

    #[test]
    fn bucket_survives_time_going_backwards() {
        let mut b = TokenBucket::new(10.0, 2.0, Time::from_secs(100));
        assert!(b.take(Time::from_secs(1)));
        assert!(b.take(Time::from_secs(1)));
        assert!(!b.take(Time::from_secs(1)));
    }

    #[test]
    fn cookies_bind_to_address_and_expire_after_two_periods() {
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:1000".parse().unwrap();
        let mut jar = CookieJar::new([1; 32], Time::ZERO, Duration::from_secs(10));
        let input = b"message";
        let tag = |jar: &CookieJar, who| mac16(&jar.cookie_for(who), &[input]);
        let t = tag(&jar, a);
        assert!(jar.accepts(a, input, &t));
        assert!(!jar.accepts(b, input, &t), "bound to the address");
        assert!(!jar.accepts(a, b"other", &t), "bound to the message");
        jar.maybe_rotate(Time::from_secs(11), || [2; 32]);
        assert!(jar.accepts(a, input, &t), "previous secret still honoured");
        jar.maybe_rotate(Time::from_secs(22), || [3; 32]);
        assert!(!jar.accepts(a, input, &t), "two rotations later it is dead");
        assert!(!jar.accepts(a, input, &[0; 16]), "zero never matches");
    }

    #[test]
    fn ip_limiter_is_bounded_and_per_address() {
        let mut l = IpLimiter::new(1.0, 2.0, 3);
        let now = Time::from_secs(5);
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        assert!(l.allow(ip(1), now) && l.allow(ip(1), now) && !l.allow(ip(1), now));
        assert!(l.allow(ip(2), now));
        assert!(l.allow(ip(3), now));
        assert!(!l.allow(ip(4), now), "table full of busy entries");
        assert!(l.len() <= 3);
        assert!(l.allow(ip(4), now + Duration::from_secs(10)), "idle entries are forgotten");
    }
}
