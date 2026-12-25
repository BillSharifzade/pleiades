//! The protocol core: a state machine with no I/O.
//!
//! A [`Node`] is driven by four calls: [`Node::handle_datagram`] for a UDP
//! datagram that arrived, [`Node::handle_packet`] for an IP packet an
//! application wrote to the private interface, [`Node::handle_timeout`] when
//! [`Node::next_timeout`] has passed, and [`Node::offer_list`] for a member list
//! from an operator. Each call appends what should happen next to an
//! [`Output`]: datagrams to send, packets to hand to the interface, events to
//! log. Nothing here reads a clock, a socket or a random number generator of
//! its own, which is what makes the simulations in [`crate::sim`] exact.

mod frame;
mod limit;
mod peer;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

pub use frame::build_ipv4_udp;

use crate::config::Config;
use crate::error::Error;
use crate::keys::{NetworkKey, PublicKey, SecretKey, hex};
use crate::membership::{ListError, MAX_LIST_BYTES, Member, SignedList, Subnet};
use crate::noise::{self, Identity};
use crate::snapshot::{NodeInfo, PeerInfo, PeerState, Snapshot, Stats};
use crate::time::{Now, Time};
use crate::wire::{self, DATA_HEADER, INIT_LEN, Packet, TAG_LEN};
use frame::{CHUNK, Frame, K_IP, K_PING, K_PONG, K_REPORT};
use limit::{CookieJar, IpLimiter, TokenBucket};
use peer::{Assembly, Flight, Peer, Session};

/// Borrows one peer without borrowing the whole node.
macro_rules! peer_mut {
    ($node:expr, $pid:expr) => {
        $node.peers.get_mut($pid).and_then(Option::as_mut)
    };
}

const MAX_PENDING_PINGS: usize = 8;
const WARMUP_PROBES: u64 = 4;
const WARMUP_GAP: Duration = Duration::from_secs(1);
const MAX_REPORT_LINKS: usize = 40;
const REPORT_INTERVAL: Duration = Duration::from_secs(5);
const ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Responses that fail authentication, per handshake attempt, before further ones are ignored.
const MAX_BAD_RESPONSES: u8 = 8;
const IP_LIMITER_CAP: usize = 4096;

/// Something worth telling the operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A session with this member now works.
    PeerUp(String),
    /// No session with this member works any more.
    PeerDown(String),
    /// A member's endpoint changed after an authenticated packet.
    Roamed(String, SocketAddr),
    /// A newer member list was accepted. Persist [`Node::list`].
    ListAccepted(u64),
    /// A list was refused.
    ListRejected(String),
    /// A list removed this node from the network.
    Evicted,
}

/// What one call to the node asks the caller to do.
#[derive(Default)]
pub struct Output {
    dbuf: Vec<u8>,
    dgrams: Vec<(SocketAddr, Range<usize>)>,
    pbuf: Vec<u8>,
    pkts: Vec<Range<usize>>,
    /// Events for the log.
    pub events: Vec<Event>,
}

impl Output {
    /// An empty output.
    pub fn new() -> Self {
        Self::default()
    }

    /// Forgets everything but keeps the buffers' capacity.
    pub fn clear(&mut self) {
        self.dbuf.clear();
        self.dgrams.clear();
        self.pbuf.clear();
        self.pkts.clear();
        self.events.clear();
    }

    /// Datagrams to send, each with its destination.
    pub fn datagrams(&self) -> impl Iterator<Item = (SocketAddr, &[u8])> + '_ {
        self.dgrams.iter().filter_map(|(to, r)| Some((*to, self.dbuf.get(r.clone())?)))
    }

    /// IP packets to write to the private interface.
    pub fn packets(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.pkts.iter().filter_map(|r| self.pbuf.get(r.clone()))
    }

    /// Whether there is nothing to send, deliver or log.
    pub fn is_empty(&self) -> bool {
        self.dgrams.is_empty() && self.pkts.is_empty() && self.events.is_empty()
    }

    fn push_datagram(&mut self, to: SocketAddr, build: impl FnOnce(&mut Vec<u8>)) {
        let start = self.dbuf.len();
        build(&mut self.dbuf);
        self.dgrams.push((to, start..self.dbuf.len()));
    }

    fn push_packet(&mut self, pkt: &[u8]) {
        let start = self.pbuf.len();
        self.pbuf.extend_from_slice(pkt);
        self.pkts.push(start..self.pbuf.len());
    }
}

/// Why an offered list was not adopted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfferError {
    /// Malformed, mis-signed or breaking a rule.
    #[error(transparent)]
    Invalid(#[from] ListError),
    /// Not newer than the list in force.
    #[error("version {got} is not newer than {have}")]
    Stale {
        /// Version in force.
        have: u64,
        /// Version offered.
        got: u64,
    },
    /// The list would change this node's own address or the subnet; restart with it instead.
    #[error("the list changes this node's address or the subnet; restart the node with it")]
    OwnAddressChanged,
}

/// One endpoint of the mesh.
pub struct Node {
    cfg: Config,
    id: Identity,
    network: NetworkKey,
    me: Member,
    subnet: Subnet,
    list: SignedList,
    rng: StdRng,
    peers: Vec<Option<Peer>>,
    free: Vec<usize>,
    by_key: HashMap<PublicKey, usize>,
    by_addr: HashMap<Ipv4Addr, usize>,
    by_index: HashMap<u32, usize>,
    cookies: CookieJar,
    free_budget: TokenBucket,
    hard_cap: TokenBucket,
    ip_limit: IpLimiter,
    stats: Stats,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    last_now: Time,
    wall_ms: u64,
    started: Time,
    next_report: Time,
    evicted: bool,
}

impl Node {
    /// Starts a node.
    ///
    /// `list` must already be verified against `network` and must contain `secret`'s public key.
    /// `seed` feeds every random choice the node makes; use fresh OS randomness outside tests.
    pub fn new(
        cfg: Config,
        secret: SecretKey,
        network: NetworkKey,
        list: &SignedList,
        now: Now,
        seed: [u8; 32],
    ) -> Result<Self, Error> {
        cfg.validate()?;
        let id = Identity::new(secret, &network)?;
        let me = list
            .list()
            .by_key(id.public())
            .cloned()
            .ok_or_else(|| Error::Config("this node's key is not in the member list".into()))?;
        let mut rng = StdRng::from_seed(seed);
        let cookie_secret: [u8; 32] = rng.random();
        let t = now.mono;
        let mut node = Node {
            subnet: list.list().subnet,
            id,
            network,
            me,
            list: list.clone(),
            peers: Vec::new(),
            free: Vec::new(),
            by_key: HashMap::new(),
            by_addr: HashMap::new(),
            by_index: HashMap::new(),
            cookies: CookieJar::new(cookie_secret, t, cfg.cookie_lifetime),
            free_budget: TokenBucket::new(f64::from(cfg.handshake_budget), f64::from(cfg.handshake_budget) / 4.0, t),
            hard_cap: TokenBucket::new(f64::from(cfg.handshake_hard_cap), f64::from(cfg.handshake_hard_cap) / 4.0, t),
            ip_limit: IpLimiter::new(cfg.per_ip_rate, cfg.per_ip_burst, IP_LIMITER_CAP),
            stats: Stats::default(),
            tx_buf: Vec::with_capacity(2048),
            rx_buf: Vec::with_capacity(2048),
            last_now: t,
            wall_ms: now.wall_ms,
            started: t,
            next_report: t + REPORT_INTERVAL,
            evicted: false,
            rng,
            cfg,
        };
        let members = list.list().members.clone();
        let my_key = *node.id.public();
        for m in members.into_iter().filter(|m| m.key != my_key) {
            node.add_peer(m, t);
        }
        Ok(node)
    }

    /// Our private address.
    pub fn local_addr(&self) -> Ipv4Addr {
        self.me.addr
    }

    /// Our public key.
    pub fn public(&self) -> &PublicKey {
        self.id.public()
    }

    /// The private subnet.
    pub fn subnet(&self) -> Subnet {
        self.subnet
    }

    /// The configuration in force.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The member list in force, exactly as signed.
    pub fn list(&self) -> &SignedList {
        &self.list
    }

    /// Counters.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Whether a list has removed this node.
    pub fn is_evicted(&self) -> bool {
        self.evicted
    }

    /// Number of peers.
    pub fn peer_count(&self) -> usize {
        self.by_key.len()
    }

    /// Total sessions held across all peers, including unconfirmed ones.
    pub fn session_count(&self) -> usize {
        self.peers.iter().flatten().map(|p| p.sessions.len()).sum()
    }

    /// Whether a working session to the member with this key exists.
    pub fn is_connected(&self, key: &PublicKey, now: Now) -> bool {
        self.by_key
            .get(key)
            .and_then(|&pid| self.peer(pid))
            .is_some_and(|p| p.has_usable(now.mono.max(self.last_now), &self.cfg))
    }

    fn peer(&self, pid: usize) -> Option<&Peer> {
        self.peers.get(pid).and_then(Option::as_ref)
    }

    fn enter(&mut self, now: Now) -> Time {
        self.wall_ms = now.wall_ms;
        // A monotonic clock never goes back; if a caller's does, time stands still until it catches up.
        self.last_now = self.last_now.max(now.mono);
        self.last_now
    }

    fn max_datagram(&self) -> usize {
        DATA_HEADER + TAG_LEN + self.cfg.mtu.max(CHUNK + 32) + 32
    }

    fn new_index(&mut self) -> u32 {
        loop {
            let i: u32 = self.rng.random();
            if i != 0 && !self.by_index.contains_key(&i) {
                return i;
            }
        }
    }

    fn add_peer(&mut self, member: Member, now: Time) -> usize {
        let eager = member.endpoint.is_some() && (self.me.endpoint.is_none() || self.id.public() < &member.key);
        let (key, addr) = (member.key, member.addr);
        let peer = Peer::new(member, eager, now);
        let pid = if let Some(i) = self.free.pop() {
            if let Some(slot) = self.peers.get_mut(i) {
                *slot = Some(peer);
            }
            i
        } else {
            self.peers.push(Some(peer));
            self.peers.len() - 1
        };
        self.by_key.insert(key, pid);
        self.by_addr.insert(addr, pid);
        pid
    }

    fn remove_peer(&mut self, pid: usize, out: &mut Output) {
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::take) else { return };
        for s in &peer.sessions {
            self.by_index.remove(&s.local);
        }
        if let Some(f) = &peer.flight {
            self.by_index.remove(&f.idx);
        }
        self.stats.sessions_wiped += peer.sessions.len() as u64;
        self.by_key.remove(peer.key());
        self.by_addr.remove(&peer.member.addr);
        self.free.push(pid);
        if peer.up {
            out.events.push(Event::PeerDown(peer.member.name.clone()));
        }
    }

    // ---------------------------------------------------------------- datagrams in

    /// Handles a UDP datagram received from `from`.
    pub fn handle_datagram(&mut self, now: Now, from: SocketAddr, data: &[u8], out: &mut Output) {
        let now = self.enter(now);
        if self.evicted {
            return;
        }
        if data.len() > self.max_datagram() {
            self.stats.drop_malformed += 1;
            return;
        }
        match wire::parse(data) {
            Some(Packet::Data(d)) => self.on_data(now, from, &d, out),
            Some(Packet::Init(i)) => self.on_init(now, from, &i, out),
            Some(Packet::Resp(r)) => self.on_resp(now, from, &r, out),
            Some(Packet::Retry(r)) => self.on_retry(now, &r, out),
            None => self.stats.drop_malformed += 1,
        }
    }

    fn on_init(&mut self, now: Time, from: SocketAddr, init: &wire::Init<'_>, out: &mut Output) {
        if !wire::mac1_is_valid(self.id.public(), init.mac1_input, &init.mac1) {
            self.stats.drop_bad_mac1 += 1;
            return;
        }
        self.cookies.maybe_rotate(now, || self.rng.random());
        if !self.free_budget.take(now) {
            // Over budget: do no public-key work for this sender until it proves it can receive at its address.
            if !self.cookies.accepts(from, init.mac2_input, &init.mac2) {
                let cookie = self.cookies.cookie_for(from);
                out.push_datagram(from, |b| {
                    wire::encode_retry(b, init.sender, &cookie, &init.mac1, self.id.public());
                });
                self.stats.retries_sent += 1;
                return;
            }
            if !self.ip_limit.allow(from.ip(), now) {
                self.stats.drop_rate_limited += 1;
                return;
            }
        }
        if !self.hard_cap.take(now) {
            self.stats.drop_rate_limited += 1;
            return;
        }
        self.stats.handshakes_processed += 1;
        let seed: [u8; 32] = self.rng.random();
        let Ok(accepted) = noise::accept(&self.id, seed, init.noise) else {
            self.stats.drop_handshake_failed += 1;
            return;
        };
        let Some(&pid) = self.by_key.get(&accepted.remote) else {
            self.stats.drop_unknown_member += 1;
            return;
        };
        let min_gap = self.cfg.min_init_interval;
        let Some(peer) = peer_mut!(self, pid) else { return };
        if accepted.timestamp_ms <= peer.last_init_ts || peer.last_init_accept.is_some_and(|t| now.since(t) < min_gap) {
            self.stats.drop_replayed_handshake += 1;
            return;
        }
        let ts = accepted.timestamp_ms;
        let Ok((msg2, keys)) = accepted.respond() else {
            self.stats.drop_handshake_failed += 1;
            return;
        };
        let local = self.new_index();
        let Some(peer) = peer_mut!(self, pid) else { return };
        peer.last_init_ts = ts;
        peer.last_init_accept = Some(now);
        let key = *peer.key();
        let session = Session {
            keys,
            local,
            remote: init.sender,
            initiator: false,
            created: now,
            confirmed: false,
            send_counter: 0,
            recv: crate::replay::ReplayWindow::new(),
        };
        out.push_datagram(from, |b| wire::encode_resp(b, local, init.sender, &msg2, &key));
        self.stats.handshakes_accepted += 1;
        self.set_endpoint(pid, from, out);
        self.add_session(now, pid, session, out);
    }

    fn on_resp(&mut self, now: Time, from: SocketAddr, r: &wire::Resp<'_>, out: &mut Output) {
        if !wire::mac1_is_valid(self.id.public(), r.mac1_input, &r.mac1) {
            self.stats.drop_bad_mac1 += 1;
            return;
        }
        let Some(&pid) = self.by_index.get(&r.receiver) else {
            self.stats.drop_unknown_session += 1;
            return;
        };
        let Some(peer) = peer_mut!(self, pid) else { return };
        let Some(flight) = peer.flight.as_mut().filter(|f| f.idx == r.receiver) else {
            self.stats.drop_unknown_session += 1;
            return;
        };
        let Some(hs) = flight.hs.as_mut() else { return };
        // A response needs only the initiator's public key and a visible index to look plausible, so a forged
        // one is dropped and the attempt stands. Each costs two Diffie-Hellman operations, hence the cap.
        if flight.bad_responses >= MAX_BAD_RESPONSES {
            self.stats.drop_handshake_failed += 1;
            return;
        }
        let Ok(keys) = hs.finish(r.noise) else {
            flight.bad_responses += 1;
            self.stats.drop_handshake_failed += 1;
            return;
        };
        let (idx, sent) = (flight.idx, flight.sent);
        peer.flight = None;
        peer.given_up = false;
        peer.handshake_us = Some(now.since(sent).as_secs_f64() * 1e6);
        peer.next_ping = now;
        self.stats.handshakes_completed += 1;
        let session = Session {
            keys,
            local: idx,
            remote: r.sender,
            initiator: true,
            created: now,
            confirmed: true,
            send_counter: 0,
            recv: crate::replay::ReplayWindow::new(),
        };
        self.set_endpoint(pid, from, out);
        self.add_session(now, pid, session, out);
        self.send_ping(now, pid, out);
        self.flush_queue(now, pid, out);
    }

    fn on_retry(&mut self, now: Time, r: &wire::Retry, out: &mut Output) {
        let Some(&pid) = self.by_index.get(&r.receiver) else {
            self.stats.drop_bad_retry += 1;
            return;
        };
        let retry = self.cfg.handshake_retry;
        let Some(peer) = peer_mut!(self, pid) else { return };
        let key = *peer.key();
        let Some(f) = peer.flight.as_mut().filter(|f| f.idx == r.receiver && !f.cookie_used) else {
            self.stats.drop_bad_retry += 1;
            return;
        };
        if !wire::retry_is_authentic(r, &key, &f.mac1) {
            self.stats.drop_bad_retry += 1;
            return;
        }
        wire::attach_cookie(&mut f.datagram, &r.cookie);
        f.cookie_used = true;
        f.retry_at = now + retry;
        let (to, dg) = (f.to, f.datagram.clone());
        out.push_datagram(to, |b| b.extend_from_slice(&dg));
    }

    fn on_data(&mut self, now: Time, from: SocketAddr, d: &wire::Data<'_>, out: &mut Output) {
        let Some(&pid) = self.by_index.get(&d.receiver) else {
            self.stats.drop_unknown_session += 1;
            return;
        };
        let cfg = &self.cfg;
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        let Some(s) = peer.sessions.iter_mut().find(|s| s.local == d.receiver) else {
            self.stats.drop_unknown_session += 1;
            return;
        };
        if s.expired(now, cfg) || d.counter >= cfg.reject_after_messages {
            self.stats.drop_expired_session += 1;
            return;
        }
        if !s.recv.check(d.counter) {
            self.stats.drop_replay += 1;
            return;
        }
        self.rx_buf.clear();
        self.rx_buf.resize(d.ciphertext.len(), 0);
        let Some(n) = s.keys.open(d.counter, d.ciphertext, &mut self.rx_buf) else {
            self.stats.drop_decrypt += 1;
            return;
        };
        let newest = s.recv.highest().is_none_or(|h| d.counter > h);
        let _ = s.recv.commit(d.counter);
        let newly_confirmed = !s.confirmed;
        s.confirmed = true;
        peer.last_rx = Some(now);
        self.rx_buf.truncate(n);
        if newest {
            self.set_endpoint(pid, from, out);
        }
        if newly_confirmed {
            self.mark_up(pid, out);
            self.flush_queue(now, pid, out);
        }
        let plain = std::mem::take(&mut self.rx_buf);
        self.on_frame(now, pid, &plain, out);
        self.rx_buf = plain;
    }

    fn set_endpoint(&mut self, pid: usize, from: SocketAddr, out: &mut Output) {
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        if peer.endpoint != Some(from) {
            peer.endpoint = Some(from);
            self.stats.roams += 1;
            out.events.push(Event::Roamed(peer.member.name.clone(), from));
        }
    }

    fn mark_up(&mut self, pid: usize, out: &mut Output) {
        if let Some(p) = peer_mut!(self, pid)
            && !p.up
        {
            p.up = true;
            out.events.push(Event::PeerUp(p.member.name.clone()));
        }
    }

    fn on_frame(&mut self, now: Time, pid: usize, plain: &[u8], out: &mut Output) {
        let Some(frame) = frame::parse(plain) else {
            self.stats.drop_bad_frame += 1;
            return;
        };
        match frame {
            Frame::Keepalive => {}
            Frame::Ip(pkt) => self.on_ip(pid, pkt, out),
            Frame::Ping { id, version } => {
                let mine = self.list.version();
                let mut body = Vec::with_capacity(13);
                frame::encode_ping(&mut body, K_PONG, id, mine);
                self.send_plain(now, pid, &body, out);
                self.note_peer_version(now, pid, version, out);
            }
            Frame::Pong { id, version } => {
                if let Some(p) = peer_mut!(self, pid)
                    && let Some(at) = p.pings.iter().position(|(i, _)| *i == id)
                    && let Some((_, sent)) = p.pings.remove(at)
                {
                    p.pongs_received += 1;
                    p.note_rtt(now.since(sent));
                }
                self.note_peer_version(now, pid, version, out);
            }
            Frame::List { version, total, index, data } => {
                self.on_list_chunk(now, pid, version, total, index, data, out);
            }
            Frame::Report(body) => self.on_report(pid, body),
        }
    }

    fn on_ip(&mut self, pid: usize, pkt: &[u8], out: &mut Output) {
        let Some(h) = frame::ipv4(pkt) else {
            self.stats.drop_bad_frame += 1;
            return;
        };
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        // Address ownership: this key may only source packets from its own address.
        if h.src != peer.member.addr {
            self.stats.drop_spoofed_source += 1;
            return;
        }
        if h.dst != self.me.addr {
            self.stats.drop_wrong_destination += 1;
            return;
        }
        if h.len > self.cfg.mtu {
            self.stats.drop_oversize += 1;
            return;
        }
        peer.rx_bytes += h.len as u64;
        peer.rx_packets += 1;
        self.stats.rx_packets += 1;
        out.push_packet(pkt.get(..h.len).unwrap_or(pkt));
    }

    fn note_peer_version(&mut self, now: Time, pid: usize, version: u64, out: &mut Output) {
        if let Some(p) = peer_mut!(self, pid) {
            p.list_version = p.list_version.max(version);
        }
        if version < self.list.version() {
            self.push_list(now, pid, false, out);
        }
    }

    // ---------------------------------------------------------------- packets out

    /// Handles an IP packet an application wrote to the private interface.
    pub fn handle_packet(&mut self, now: Now, pkt: &[u8], out: &mut Output) {
        let now = self.enter(now);
        if self.evicted {
            return;
        }
        let Some(h) = frame::ipv4(pkt) else {
            if pkt.first().is_some_and(|b| b >> 4 != 4) {
                self.stats.drop_not_ipv4 += 1;
            } else {
                self.stats.drop_bad_frame += 1;
            }
            return;
        };
        if h.src != self.me.addr {
            self.stats.drop_bad_local_source += 1;
            return;
        }
        let Some(&pid) = self.by_addr.get(&h.dst) else {
            self.stats.drop_no_route += 1;
            return;
        };
        if h.len > self.cfg.mtu {
            self.stats.drop_oversize += 1;
            return;
        }
        let pkt = pkt.get(..h.len).unwrap_or(pkt);
        if self.send_ip(now, pid, pkt, out) {
            return;
        }
        let cap = self.cfg.queue_packets;
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        if peer.queue.len() >= cap {
            peer.queue.pop_front();
            self.stats.drop_queue += 1;
        }
        peer.queue.push_back(pkt.to_vec());
        self.start_handshake(now, pid, out);
    }

    fn send_ip(&mut self, now: Time, pid: usize, pkt: &[u8], out: &mut Output) -> bool {
        self.tx_buf.clear();
        self.tx_buf.push(K_IP);
        self.tx_buf.extend_from_slice(pkt);
        pad16(&mut self.tx_buf);
        if !self.seal_to_peer(now, pid, out) {
            return false;
        }
        if let Some(p) = peer_mut!(self, pid) {
            p.tx_bytes += pkt.len() as u64;
            p.tx_packets += 1;
        }
        self.stats.tx_packets += 1;
        true
    }

    fn send_plain(&mut self, now: Time, pid: usize, frame: &[u8], out: &mut Output) -> bool {
        self.tx_buf.clear();
        self.tx_buf.extend_from_slice(frame);
        pad16(&mut self.tx_buf);
        self.seal_to_peer(now, pid, out)
    }

    /// Encrypts `tx_buf` for the peer on its newest usable session and queues the datagram.
    fn seal_to_peer(&mut self, now: Time, pid: usize, out: &mut Output) -> bool {
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return false };
        let Some(to) = peer.endpoint else { return false };
        let Some((si, rekey)) = peer.pick_sender(now, &self.cfg) else { return false };
        let Some(s) = peer.sessions.get_mut(si) else { return false };
        let counter = s.send_counter;
        let Some(next) = counter.checked_add(1) else { return false };
        let remote = s.remote;
        let ct_len = self.tx_buf.len() + TAG_LEN;
        let start = out.dbuf.len();
        wire::encode_data_header(&mut out.dbuf, remote, counter);
        out.dbuf.resize(start + DATA_HEADER + ct_len, 0);
        let sealed = out.dbuf.get_mut(start + DATA_HEADER..).and_then(|dst| s.keys.seal(counter, &self.tx_buf, dst));
        if sealed != Some(ct_len) {
            out.dbuf.truncate(start);
            return false;
        }
        s.send_counter = next;
        out.dgrams.push((to, start..out.dbuf.len()));
        if rekey {
            self.start_handshake(now, pid, out);
        }
        true
    }

    fn flush_queue(&mut self, now: Time, pid: usize, out: &mut Output) {
        loop {
            let Some(pkt) = peer_mut!(self, pid).and_then(|p| p.queue.pop_front()) else { return };
            if !self.send_ip(now, pid, &pkt, out) {
                if let Some(p) = peer_mut!(self, pid) {
                    p.queue.push_front(pkt);
                }
                return;
            }
        }
    }

    fn send_ping(&mut self, now: Time, pid: usize, out: &mut Output) {
        let version = self.list.version();
        let Some(p) = peer_mut!(self, pid) else { return };
        let id = p.ping_seq;
        p.ping_seq = p.ping_seq.wrapping_add(1);
        let mut body = Vec::with_capacity(13);
        frame::encode_ping(&mut body, K_PING, id, version);
        if self.send_plain(now, pid, &body, out)
            && let Some(p) = peer_mut!(self, pid)
        {
            p.pings_sent += 1;
            if p.pings.len() >= MAX_PENDING_PINGS {
                p.pings.pop_front();
            }
            p.pings.push_back((id, now));
        }
    }

    // ---------------------------------------------------------------- handshakes out

    fn start_handshake(&mut self, now: Time, pid: usize, out: &mut Output) -> bool {
        let Some(p) = self.peer(pid) else { return false };
        if p.flight.is_some() || p.endpoint.is_none() || now < p.next_attempt {
            return false;
        }
        self.launch_handshake(now, pid, now, 0, out)
    }

    fn launch_handshake(&mut self, now: Time, pid: usize, started: Time, attempt: u32, out: &mut Output) -> bool {
        let seed: [u8; 32] = self.rng.random();
        let idx = self.new_index();
        let wall = self.wall_ms;
        let retry = self.cfg.handshake_retry;
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return false };
        let Some(to) = peer.endpoint else { return false };
        // The wall clock only seeds a counter that never goes down, so a clock that steps back cannot make us replay.
        let ts = wall.max(peer.last_sent_ts.saturating_add(1));
        let key = *peer.key();
        let Ok((hs, msg)) = noise::initiate(&self.id, &key, seed, ts) else {
            self.stats.drop_handshake_failed += 1;
            return false;
        };
        peer.last_sent_ts = ts;
        let mut dg = Vec::with_capacity(INIT_LEN);
        let mac1 = wire::encode_init(&mut dg, idx, &msg, &key);
        out.push_datagram(to, |b| b.extend_from_slice(&dg));
        let backoff = retry * (1u32 << attempt.min(3));
        let old = peer.flight.replace(Flight {
            idx,
            hs: Some(hs),
            datagram: dg,
            mac1,
            to,
            started,
            sent: now,
            retry_at: now + backoff,
            attempt,
            cookie_used: false,
            bad_responses: 0,
        });
        if let Some(old) = old {
            self.by_index.remove(&old.idx);
        }
        self.by_index.insert(idx, pid);
        self.stats.handshakes_started += 1;
        true
    }

    fn add_session(&mut self, now: Time, pid: usize, session: Session, out: &mut Output) {
        let max = self.cfg.max_sessions;
        let local = session.local;
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        let usable = session.confirmed;
        peer.sessions.push(session);
        while peer.sessions.len() > max {
            let Some(oldest) = peer.sessions.iter().enumerate().min_by_key(|(_, s)| s.created).map(|(i, _)| i) else {
                break;
            };
            let gone = peer.sessions.remove(oldest);
            self.by_index.remove(&gone.local);
            self.stats.sessions_wiped += 1;
        }
        self.by_index.insert(local, pid);
        peer.last_rx = Some(now);
        if usable {
            self.mark_up(pid, out);
        }
    }

    // ---------------------------------------------------------------- timers

    /// Runs whatever is due: retransmissions, probes, expiry, rekeying.
    pub fn handle_timeout(&mut self, now: Now, out: &mut Output) {
        let now = self.enter(now);
        if self.evicted {
            return;
        }
        let pids: Vec<usize> = self.by_key.values().copied().collect();
        for pid in pids {
            self.tick_peer(now, pid, out);
        }
        if now >= self.next_report {
            self.next_report = now + REPORT_INTERVAL;
            self.send_reports(now, out);
        }
    }

    fn tick_peer(&mut self, now: Time, pid: usize, out: &mut Output) {
        let cfg = self.cfg.clone();
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        // Expiry: wipe keys of sessions past their lifetime.
        let mut gone = Vec::new();
        peer.sessions.retain(|s| {
            let dead = s.expired(now, &cfg);
            if dead {
                gone.push(s.local);
            }
            !dead
        });
        for idx in &gone {
            self.by_index.remove(idx);
        }
        self.stats.sessions_wiped += gone.len() as u64;
        let usable = peer.has_usable(now, &cfg);
        if peer.up && !usable {
            peer.up = false;
            out.events.push(Event::PeerDown(peer.member.name.clone()));
        }
        if let Some(f) = &peer.flight
            && now >= f.retry_at
        {
            let (started, attempt, idx) = (f.started, f.attempt, f.idx);
            if now.since(started) >= cfg.handshake_give_up {
                peer.flight = None;
                peer.given_up = true;
                peer.next_attempt = now + cfg.handshake_give_up / 2;
                peer.queue.clear();
                self.by_index.remove(&idx);
            } else {
                self.launch_handshake(now, pid, started, attempt + 1, out);
            }
        }
        let Some(peer) = self.peers.get(pid).and_then(Option::as_ref) else { return };
        if peer.flight.is_some() && !usable {
            return;
        }
        let (eager, has_endpoint, queued, next_attempt) =
            (peer.eager, peer.endpoint.is_some(), !peer.queue.is_empty(), peer.next_attempt);
        if !usable {
            if (eager || queued) && has_endpoint && now >= next_attempt {
                self.launch_handshake(now, pid, now, 0, out);
            }
            return;
        }
        if now < peer.next_ping {
            return;
        }
        let silent = peer.last_rx.is_none_or(|t| now.since(t) >= cfg.dead_after);
        let jitter = cfg.ping_interval.mul_f64(self.rng.random_range(0.0..0.25));
        if let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) {
            // The first few probes come quickly so the latency estimate settles within seconds of connecting.
            let gap = if peer.pongs_received < WARMUP_PROBES {
                cfg.ping_interval.min(WARMUP_GAP)
            } else {
                cfg.ping_interval + jitter
            };
            peer.next_ping = now + gap;
        }
        if silent && has_endpoint {
            self.start_handshake(now, pid, out);
        }
        self.send_ping(now, pid, out);
    }

    /// The earliest time [`Node::handle_timeout`] has work to do, or [`Time::NEVER`].
    pub fn next_timeout(&self) -> Time {
        let mut t = if self.evicted { Time::NEVER } else { self.next_report };
        for p in self.peers.iter().flatten() {
            if let Some(f) = &p.flight {
                t = t.min(f.retry_at);
            }
            for s in &p.sessions {
                t = t.min(s.created + self.cfg.reject_after);
            }
            if p.has_usable(self.last_now, &self.cfg) {
                t = t.min(p.next_ping);
            } else if p.flight.is_none() && p.endpoint.is_some() && (p.eager || !p.queue.is_empty()) {
                t = t.min(p.next_attempt);
            }
        }
        t
    }

    // ---------------------------------------------------------------- member lists

    /// Offers a signed list from an operator or a peer. Adopts it if it verifies and is newer.
    pub fn offer_list(&mut self, now: Now, bytes: &[u8], out: &mut Output) -> Result<u64, OfferError> {
        let now = self.enter(now);
        self.offer(now, bytes, None, out)
    }

    fn offer(&mut self, now: Time, bytes: &[u8], from: Option<usize>, out: &mut Output) -> Result<u64, OfferError> {
        let result = self.offer_inner(now, bytes, from, out);
        if let Err(e) = &result {
            self.stats.lists_rejected += 1;
            out.events.push(Event::ListRejected(e.to_string()));
        }
        result
    }

    fn offer_inner(
        &mut self,
        now: Time,
        bytes: &[u8],
        from: Option<usize>,
        out: &mut Output,
    ) -> Result<u64, OfferError> {
        let new = SignedList::parse(bytes, &self.network)?;
        let have = self.list.version();
        if new.version() <= have {
            return Err(OfferError::Stale { have, got: new.version() });
        }
        if let Some(me) = new.list().by_key(self.id.public())
            && (me.addr != self.me.addr || new.list().subnet != self.subnet)
        {
            return Err(OfferError::OwnAddressChanged);
        }
        let version = new.version();
        self.adopt(now, new, from, out);
        Ok(version)
    }

    fn adopt(&mut self, now: Time, new: SignedList, from: Option<usize>, out: &mut Output) {
        let version = new.version();
        self.list = new;
        self.stats.lists_accepted += 1;
        out.events.push(Event::ListAccepted(version));
        let members = self.list.list().members.clone();
        let Some(me) = members.iter().find(|m| m.key == *self.id.public()).cloned() else {
            self.evicted = true;
            let all: Vec<usize> = self.by_key.values().copied().collect();
            for pid in all {
                self.remove_peer(pid, out);
            }
            out.events.push(Event::Evicted);
            return;
        };
        self.evicted = false;
        self.me = me;
        // Members that are gone get the new list once more, over their live session, then lose everything.
        let removed: Vec<usize> =
            self.by_key.iter().filter(|(k, _)| !members.iter().any(|m| &m.key == *k)).map(|(_, &p)| p).collect();
        for pid in removed {
            if from != Some(pid) {
                self.push_list(now, pid, true, out);
            }
            self.remove_peer(pid, out);
        }
        let my_key = *self.id.public();
        for m in members.into_iter().filter(|m| m.key != my_key) {
            match self.by_key.get(&m.key).copied() {
                Some(pid) => self.update_peer(pid, m),
                None => {
                    self.add_peer(m, now);
                }
            }
        }
        // Addresses can move between members inside one list, so the table is rebuilt once every update is in.
        self.by_addr =
            self.peers.iter().enumerate().filter_map(|(i, p)| p.as_ref().map(|p| (p.member.addr, i))).collect();
        let behind: Vec<usize> = self
            .peers
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                p.as_ref().filter(|p| p.list_version < version && p.has_usable(now, &self.cfg)).map(|_| i)
            })
            .collect();
        for pid in behind {
            self.push_list(now, pid, false, out);
        }
    }

    fn update_peer(&mut self, pid: usize, m: Member) {
        let Some(p) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        if p.member.endpoint != m.endpoint {
            p.endpoint = m.endpoint.map(SocketAddr::V4);
        }
        p.member = m;
    }

    fn push_list(&mut self, now: Time, pid: usize, force: bool, out: &mut Output) {
        let interval = self.cfg.list_push_interval;
        let Some(p) = peer_mut!(self, pid) else { return };
        if !force && p.last_push.is_some_and(|t| now.since(t) < interval) {
            return;
        }
        p.last_push = Some(now);
        let list = self.list.clone();
        let (bytes, version) = (list.as_bytes(), list.version());
        let Ok(total) = u32::try_from(bytes.len()) else { return };
        for (i, chunk) in bytes.chunks(CHUNK).enumerate() {
            let Ok(index) = u16::try_from(i) else { return };
            let mut body = Vec::with_capacity(CHUNK + 16);
            frame::encode_list_chunk(&mut body, version, total, index, chunk);
            if !self.send_plain(now, pid, &body, out) {
                return;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_list_chunk(
        &mut self,
        now: Time,
        pid: usize,
        version: u64,
        total: u32,
        index: u16,
        data: &[u8],
        out: &mut Output,
    ) {
        if version <= self.list.version() {
            return;
        }
        let Ok(total) = usize::try_from(total) else { return };
        if total == 0 || total > MAX_LIST_BYTES {
            self.stats.drop_bad_frame += 1;
            return;
        }
        let chunks = total.div_ceil(CHUNK);
        let Some(peer) = self.peers.get_mut(pid).and_then(Option::as_mut) else { return };
        let fresh = match &peer.assembly {
            Some(a) => a.version != version || a.total != total || now.since(a.started) > ASSEMBLY_TIMEOUT,
            None => true,
        };
        if fresh {
            peer.assembly =
                Some(Assembly { version, total, buf: vec![0; total], got: vec![false; chunks], started: now });
        }
        let Some(a) = peer.assembly.as_mut() else { return };
        let at = usize::from(index) * CHUNK;
        let Some(slot) = a.buf.get_mut(at..at + data.len()) else { return };
        slot.copy_from_slice(data);
        if let Some(g) = a.got.get_mut(usize::from(index)) {
            *g = true;
        }
        if !a.got.iter().all(|g| *g) {
            return;
        }
        let Some(done) = peer.assembly.take() else { return };
        // The offer is verified before it is adopted, whoever sent it.
        let _ = self.offer(now, &done.buf, Some(pid), out);
    }

    // ---------------------------------------------------------------- reports

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "rates and round-trip times are non-negative and far below 2^32 when they reach the wire"
    )]
    fn send_reports(&mut self, now: Time, out: &mut Output) {
        for p in self.peers.iter_mut().flatten() {
            let (t0, tx0, rx0) = p.report_mark;
            let secs = now.since(t0).as_secs_f64().max(0.001);
            p.report_rates = (
                ((p.tx_bytes - tx0.min(p.tx_bytes)) as f64 / secs) as u64,
                ((p.rx_bytes - rx0.min(p.rx_bytes)) as f64 / secs) as u64,
            );
            p.report_mark = (now, p.tx_bytes, p.rx_bytes);
        }
        let mut entries: Vec<(PublicKey, Option<f64>, (u64, u64))> =
            self.peers.iter().flatten().filter(|p| p.up).map(|p| (*p.key(), p.rtt_us, p.report_rates)).collect();
        entries.sort_by_key(|(_, _, (tx, rx))| std::cmp::Reverse(tx + rx));
        entries.truncate(MAX_REPORT_LINKS);
        let mut body = vec![K_REPORT, u8::try_from(entries.len()).unwrap_or(0)];
        for (k, rtt, (tx, rx)) in &entries {
            body.extend_from_slice(k.0.get(..8).unwrap_or(&[0; 8]));
            let rtt = rtt.map_or(u32::MAX, |u| u as u32);
            body.extend_from_slice(&rtt.to_be_bytes());
            body.extend_from_slice(&u32::try_from(*tx).unwrap_or(u32::MAX).to_be_bytes());
            body.extend_from_slice(&u32::try_from(*rx).unwrap_or(u32::MAX).to_be_bytes());
        }
        let targets: Vec<usize> =
            self.peers.iter().enumerate().filter_map(|(i, p)| p.as_ref().filter(|p| p.up).map(|_| i)).collect();
        for pid in targets {
            self.send_plain(now, pid, &body, out);
        }
    }

    fn on_report(&mut self, pid: usize, body: &[u8]) {
        let Some((&n, mut rest)) = body.split_first() else { return };
        let mut links = Vec::new();
        for _ in 0..usize::from(n).min(MAX_REPORT_LINKS) {
            let Some((entry, tail)) = rest.split_at_checked(20) else { break };
            rest = tail;
            let (Some(k), Some(rtt), Some(tx), Some(rx)) = (
                entry.first_chunk::<8>(),
                entry.get(8..).and_then(|b| b.first_chunk::<4>()),
                entry.get(12..).and_then(|b| b.first_chunk::<4>()),
                entry.get(16..).and_then(|b| b.first_chunk::<4>()),
            ) else {
                break;
            };
            let rtt = u32::from_be_bytes(*rtt);
            let rtt = (rtt != u32::MAX).then_some(f64::from(rtt));
            links.push((*k, (rtt, u64::from(u32::from_be_bytes(*tx)), u64::from(u32::from_be_bytes(*rx)))));
        }
        if let Some(p) = peer_mut!(self, pid) {
            p.links = links;
        }
    }

    // ---------------------------------------------------------------- snapshot

    /// A copy of the node's state for display.
    pub fn snapshot(&self, now: Now) -> Snapshot {
        let now = now.mono.max(self.last_now);
        let name_of = |k: &[u8; 8]| -> Option<String> {
            self.list.list().members.iter().find(|m| m.key.0.get(..8) == Some(&k[..])).map(|m| m.name.clone())
        };
        let mut peers: Vec<PeerInfo> = self
            .peers
            .iter()
            .flatten()
            .map(|p| {
                let usable = p.has_usable(now, &self.cfg);
                let fresh = p.last_rx.is_some_and(|t| now.since(t) < self.cfg.dead_after);
                let state = if usable && fresh {
                    PeerState::Connected
                } else if p.flight.is_some() {
                    PeerState::Handshaking
                } else if p.given_up {
                    PeerState::Unreachable
                } else {
                    PeerState::Idle
                };
                PeerInfo {
                    name: p.member.name.clone(),
                    key: p.key().to_string(),
                    addr: p.member.addr.to_string(),
                    endpoint: p.endpoint.map(|e| e.to_string()),
                    state,
                    rtt_ms: p.rtt_us.map(|u| u / 1000.0),
                    rtt_last_ms: p.rtt_last_us.map(|u| u / 1000.0),
                    pings_sent: p.pings_sent,
                    pongs_received: p.pongs_received,
                    tx_bytes: p.tx_bytes,
                    rx_bytes: p.rx_bytes,
                    tx_bps: p.report_rates.0,
                    rx_bps: p.report_rates.1,
                    tx_packets: p.tx_packets,
                    rx_packets: p.rx_packets,
                    last_rx_ms: p.last_rx.map(|t| now.since(t).as_millis() as u64),
                    session_age_ms: p
                        .sessions
                        .iter()
                        .filter(|s| s.can_send(now, &self.cfg))
                        .map(|s| s.age(now).as_millis() as u64)
                        .min(),
                    sessions: p.sessions.len(),
                    handshake_ms: p.handshake_us.map(|u| u / 1000.0),
                    list_version: p.list_version,
                    links: p.link_infos(name_of),
                }
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        Snapshot {
            node: NodeInfo {
                name: self.me.name.clone(),
                key: hex(&self.id.public().0),
                addr: self.me.addr.to_string(),
                network: self.list.list().network.clone(),
                subnet: format!("{}/{}", self.subnet.base, self.subnet.prefix),
                list_version: self.list.version(),
                evicted: self.evicted,
                uptime_ms: now.since(self.started).as_millis() as u64,
            },
            peers,
            stats: self.stats.clone(),
        }
    }
}

/// Pads with zeros to a multiple of 16 bytes.
fn pad16(buf: &mut Vec<u8>) {
    let padded = buf.len().div_ceil(16) * 16;
    buf.resize(padded, 0);
}
