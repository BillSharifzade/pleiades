//! Per-peer and per-session state.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use crate::config::Config;
use crate::keys::PublicKey;
use crate::membership::Member;
use crate::noise::{Initiating, Keys};
use crate::replay::ReplayWindow;
use crate::snapshot::LinkInfo;
use crate::time::Time;

const RTT_SAMPLES: usize = 9;

/// One set of transport keys with a peer.
pub(crate) struct Session {
    pub(crate) keys: Keys,
    /// Index the peer puts in packets for us.
    pub(crate) local: u32,
    /// Index we put in packets for the peer.
    pub(crate) remote: u32,
    pub(crate) initiator: bool,
    pub(crate) created: Time,
    /// A responder-side session is confirmed by the first packet that decrypts under it.
    pub(crate) confirmed: bool,
    pub(crate) send_counter: u64,
    pub(crate) recv: ReplayWindow,
}

impl Session {
    pub(crate) fn age(&self, now: Time) -> Duration {
        now.since(self.created)
    }

    pub(crate) fn can_send(&self, now: Time, cfg: &Config) -> bool {
        self.confirmed
            && self.age(now) + cfg.send_margin < cfg.reject_after
            && self.send_counter < cfg.reject_after_messages
    }

    pub(crate) fn rekey_due(&self, now: Time, cfg: &Config) -> bool {
        let extra = if self.initiator { Duration::ZERO } else { cfg.rekey_responder_extra };
        self.age(now) >= cfg.rekey_after + extra || self.send_counter >= cfg.rekey_after_messages
    }

    pub(crate) fn expired(&self, now: Time, cfg: &Config) -> bool {
        self.age(now) >= cfg.reject_after || self.send_counter >= cfg.reject_after_messages
    }
}

/// A handshake we started and have not finished.
pub(crate) struct Flight {
    pub(crate) idx: u32,
    pub(crate) hs: Option<Initiating>,
    /// The initiation datagram, kept so a cookie can be attached and it can be resent unchanged.
    pub(crate) datagram: Vec<u8>,
    pub(crate) mac1: [u8; 16],
    pub(crate) to: SocketAddr,
    /// When the first attempt of this run was sent.
    pub(crate) started: Time,
    /// When the current attempt was sent.
    pub(crate) sent: Time,
    pub(crate) retry_at: Time,
    pub(crate) attempt: u32,
    pub(crate) cookie_used: bool,
    /// Responses that carried a valid mac1 but did not authenticate.
    pub(crate) bad_responses: u8,
}

/// A member list being received in chunks.
pub(crate) struct Assembly {
    pub(crate) version: u64,
    pub(crate) total: usize,
    pub(crate) buf: Vec<u8>,
    pub(crate) got: Vec<bool>,
    pub(crate) started: Time,
}

pub(crate) struct Peer {
    pub(crate) member: Member,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) sessions: Vec<Session>,
    pub(crate) flight: Option<Flight>,
    pub(crate) queue: VecDeque<Vec<u8>>,
    /// We start handshakes towards this peer without waiting for traffic.
    pub(crate) eager: bool,
    pub(crate) up: bool,
    pub(crate) given_up: bool,
    pub(crate) next_attempt: Time,
    pub(crate) last_init_ts: u64,
    pub(crate) last_init_accept: Option<Time>,
    pub(crate) last_sent_ts: u64,
    pub(crate) last_rx: Option<Time>,
    pub(crate) next_ping: Time,
    pub(crate) ping_seq: u32,
    pub(crate) pings: VecDeque<(u32, Time)>,
    pub(crate) pings_sent: u64,
    pub(crate) pongs_received: u64,
    /// Median of the most recent round-trip samples, in microseconds.
    pub(crate) rtt_us: Option<f64>,
    rtt_recent: VecDeque<f64>,
    pub(crate) rtt_last_us: Option<f64>,
    pub(crate) handshake_us: Option<f64>,
    pub(crate) list_version: u64,
    pub(crate) last_push: Option<Time>,
    pub(crate) assembly: Option<Assembly>,
    pub(crate) tx_bytes: u64,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_packets: u64,
    pub(crate) rx_packets: u64,
    pub(crate) report_mark: (Time, u64, u64),
    pub(crate) report_rates: (u64, u64),
    pub(crate) links: Vec<(PublicKeyPrefix, LinkInfoRaw)>,
}

/// First eight bytes of a public key, as carried in reports.
pub(crate) type PublicKeyPrefix = [u8; 8];

/// A link in a received report, before the far end is resolved to a name.
pub(crate) type LinkInfoRaw = (Option<f64>, u64, u64);

impl Peer {
    pub(crate) fn new(member: Member, eager: bool, now: Time) -> Self {
        Peer {
            endpoint: member.endpoint.map(SocketAddr::V4),
            member,
            sessions: Vec::new(),
            flight: None,
            queue: VecDeque::new(),
            eager,
            up: false,
            given_up: false,
            next_attempt: now,
            last_init_ts: 0,
            last_init_accept: None,
            last_sent_ts: 0,
            last_rx: None,
            next_ping: now,
            ping_seq: 0,
            pings: VecDeque::new(),
            pings_sent: 0,
            pongs_received: 0,
            rtt_us: None,
            rtt_recent: VecDeque::new(),
            rtt_last_us: None,
            handshake_us: None,
            list_version: 0,
            last_push: None,
            assembly: None,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            report_mark: (now, 0, 0),
            report_rates: (0, 0),
            links: Vec::new(),
        }
    }

    pub(crate) fn key(&self) -> &PublicKey {
        &self.member.key
    }

    /// The session to send on: the newest one that may still send, and whether it is due for replacement.
    pub(crate) fn pick_sender(&self, now: Time, cfg: &Config) -> Option<(usize, bool)> {
        self.sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| s.can_send(now, cfg))
            .max_by_key(|(_, s)| s.created)
            .map(|(i, s)| (i, s.rekey_due(now, cfg)))
    }

    pub(crate) fn has_usable(&self, now: Time, cfg: &Config) -> bool {
        self.sessions.iter().any(|s| s.can_send(now, cfg))
    }

    pub(crate) fn note_rtt(&mut self, rtt: Duration) {
        let us = rtt.as_secs_f64() * 1e6;
        self.rtt_last_us = Some(us);
        if self.rtt_recent.len() == RTT_SAMPLES {
            self.rtt_recent.pop_front();
        }
        self.rtt_recent.push_back(us);
        let mut sorted: Vec<f64> = self.rtt_recent.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        self.rtt_us = sorted.get(sorted.len() / 2).copied();
    }

    pub(crate) fn link_infos(&self, name_of: impl Fn(&PublicKeyPrefix) -> Option<String>) -> Vec<LinkInfo> {
        self.links
            .iter()
            .filter_map(|(k, (rtt, tx, rx))| {
                Some(LinkInfo { to: name_of(k)?, rtt_ms: rtt.map(|u| u / 1000.0), tx_bps: *tx, rx_bps: *rx })
            })
            .collect()
    }
}
