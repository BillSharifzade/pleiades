//! Protocol parameters.

use std::time::Duration;

use crate::error::Error;

/// Timers, limits and sizes. [`Config::default`] holds the values the daemon uses;
/// tests shrink the timers to run long scenarios quickly.
#[derive(Clone, Debug)]
pub struct Config {
    /// MTU of the private interface. One inner packet must fit one UDP datagram.
    pub mtu: usize,
    /// Start a new handshake once the sending session is this old (initiator side).
    pub rekey_after: Duration,
    /// Extra time a responder-side session is trusted before the responder rekeys.
    pub rekey_responder_extra: Duration,
    /// A session is destroyed, and its keys wiped, this long after creation.
    pub reject_after: Duration,
    /// Stop sending on a session this long before `reject_after`.
    pub send_margin: Duration,
    /// Start a new handshake after this many messages on one session.
    pub rekey_after_messages: u64,
    /// Refuse to send or accept more than this many messages on one session.
    pub reject_after_messages: u64,
    /// First delay before a handshake is repeated; doubles up to eight times this.
    pub handshake_retry: Duration,
    /// Give up on a handshake after this long.
    pub handshake_give_up: Duration,
    /// Sessions kept per peer; the oldest is wiped when a new one exceeds this.
    pub max_sessions: usize,
    /// Packets held per peer while a handshake is in flight.
    pub queue_packets: usize,
    /// Interval between latency probes, which also keep sessions warm.
    pub ping_interval: Duration,
    /// A peer silent this long is probed with a new handshake.
    pub dead_after: Duration,
    /// Least time between two full list transfers to the same peer.
    pub list_push_interval: Duration,
    /// Handshake initiations per second answered without a cookie.
    pub handshake_budget: u32,
    /// Handshake initiations per second answered at all, cookie or not.
    pub handshake_hard_cap: u32,
    /// Sustained initiations per second accepted from one source address.
    pub per_ip_rate: f64,
    /// Initiations one source address may send in a burst.
    pub per_ip_burst: f64,
    /// Lifetime of the secret behind cookies.
    pub cookie_lifetime: Duration,
    /// Initiations from one peer closer together than this are ignored.
    pub min_init_interval: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mtu: 1420,
            rekey_after: Duration::from_secs(120),
            rekey_responder_extra: Duration::from_secs(10),
            reject_after: Duration::from_secs(180),
            send_margin: Duration::from_secs(10),
            rekey_after_messages: 1 << 60,
            reject_after_messages: u64::MAX - (1 << 13),
            handshake_retry: Duration::from_secs(2),
            handshake_give_up: Duration::from_secs(60),
            max_sessions: 4,
            queue_packets: 32,
            ping_interval: Duration::from_secs(5),
            dead_after: Duration::from_secs(15),
            list_push_interval: Duration::from_secs(2),
            handshake_budget: 100,
            handshake_hard_cap: 400,
            per_ip_rate: 2.0,
            per_ip_burst: 4.0,
            cookie_lifetime: Duration::from_secs(120),
            min_init_interval: Duration::from_millis(50),
        }
    }
}

impl Config {
    /// Largest inner MTU: one datagram must stay below the 16-bit UDP length.
    pub const MAX_MTU: usize = 9000;
    /// Smallest inner MTU.
    pub const MIN_MTU: usize = 576;

    /// Rejects combinations that would make the protocol misbehave.
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |m: &str| Err(Error::Config(m.to_owned()));
        if !(Self::MIN_MTU..=Self::MAX_MTU).contains(&self.mtu) {
            return bad("mtu must be between 576 and 9000");
        }
        if self.send_margin >= self.reject_after {
            return bad("send_margin must be shorter than reject_after");
        }
        if self.rekey_after + self.rekey_responder_extra >= self.reject_after.saturating_sub(self.send_margin) {
            return bad("rekey_after + rekey_responder_extra must be shorter than reject_after - send_margin");
        }
        if self.rekey_after_messages >= self.reject_after_messages {
            return bad("rekey_after_messages must be below reject_after_messages");
        }
        if self.max_sessions < 2 || self.queue_packets == 0 || self.handshake_budget == 0 {
            return bad("max_sessions >= 2, queue_packets >= 1, handshake_budget >= 1 required");
        }
        if self.handshake_hard_cap < self.handshake_budget {
            return bad("handshake_hard_cap must not be below handshake_budget");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn inconsistent_values_are_refused() {
        let c = Config { mtu: 100, ..Config::default() };
        assert!(c.validate().is_err());
        let c = Config { rekey_after: Duration::from_secs(175), ..Config::default() };
        assert!(c.validate().is_err());
        let c = Config { rekey_after_messages: u64::MAX, ..Config::default() };
        assert!(c.validate().is_err());
    }
}
