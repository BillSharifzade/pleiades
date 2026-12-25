//! A deterministic in-memory world: a fake clock, a hostile network and queue-backed devices.
//!
//! [`SimNet`] implements [`Transport`] and [`MemDevice`] implements [`Device`], so
//! the same [`Runtime`] that drives a TUN interface and a UDP socket in the daemon runs
//! here against a network that loses, duplicates, reorders, corrupts and replays
//! datagrams, with a clock the test controls. [`Sim`] builds a whole mesh of such
//! nodes and advances time from event to event, so hours of protocol time cost
//! milliseconds. Everything is seeded: a failing run can be replayed exactly.

#![allow(clippy::panic, reason = "test harness: a broken simulation setup should stop the test")]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::rc::Rc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::config::Config;
use crate::io::{Device, Runtime, Transport};
use crate::keys::{NetworkKey, NetworkSigner, PublicKey, SecretKey, hash32};
use crate::membership::{Member, MemberList, SignedList, Subnet};
use crate::node::{Node, build_ipv4_udp};
use crate::time::{Clock, Time};

/// A clock that only moves when told to. Clones share one reading.
#[derive(Clone, Debug, Default)]
pub struct FakeClock {
    mono_us: Rc<Cell<u64>>,
    wall_ms: Rc<Cell<u64>>,
}

impl FakeClock {
    /// A clock at monotonic zero and wall time `wall_ms` since the Unix epoch.
    pub fn new(wall_ms: u64) -> Self {
        FakeClock { mono_us: Rc::new(Cell::new(0)), wall_ms: Rc::new(Cell::new(wall_ms)) }
    }

    /// Moves both clocks forward.
    pub fn advance(&self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.mono_us.set(self.mono_us.get().saturating_add(us));
        self.wall_ms.set(self.wall_ms.get().saturating_add(us / 1000));
    }

    /// Moves both clocks forward to monotonic time `t`. Does nothing if `t` is not later than now.
    pub fn move_to(&self, t: Time) {
        let now = self.mono_us.get();
        if t.as_micros() > now {
            self.advance(Duration::from_micros(t.as_micros() - now));
        }
    }

    /// Jumps the wall clock, forwards or backwards, without touching the monotonic clock.
    pub fn jump_wall(&self, delta_ms: i64) {
        self.wall_ms.set(self.wall_ms.get().saturating_add_signed(delta_ms));
    }

    /// Forces the monotonic clock, even backwards. A real clock never does this; tests use it to prove the core copes.
    pub fn force_mono(&self, t: Time) {
        self.mono_us.set(t.as_micros());
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Time {
        Time::from_micros(self.mono_us.get())
    }

    fn wall_ms(&self) -> u64 {
        self.wall_ms.get()
    }
}

/// What the simulated network does to datagrams.
#[derive(Clone, Debug)]
pub struct Faults {
    /// Probability a datagram is dropped.
    pub loss: f64,
    /// Probability a datagram is delivered twice.
    pub duplicate: f64,
    /// Probability a datagram has bytes flipped or is truncated.
    pub corrupt: f64,
    /// Probability a datagram is held back by up to `reorder_window`, so it overtakes or is overtaken.
    pub reorder: f64,
    /// Longest extra delay for a reordered datagram.
    pub reorder_window: Duration,
    /// Probability that a copy of a datagram is replayed up to a minute later.
    pub replay: f64,
    /// Fixed one-way delay.
    pub delay: Duration,
    /// Up to this much extra random delay.
    pub jitter: Duration,
}

impl Default for Faults {
    fn default() -> Self {
        Faults::clean()
    }
}

impl Faults {
    /// A perfect network with a 1 ms one-way delay.
    pub fn clean() -> Self {
        Faults {
            loss: 0.0,
            duplicate: 0.0,
            corrupt: 0.0,
            reorder: 0.0,
            reorder_window: Duration::from_millis(200),
            replay: 0.0,
            delay: Duration::from_millis(1),
            jitter: Duration::ZERO,
        }
    }

    /// Every fault at once, at the given intensity from 0 to 1.
    pub fn hostile(intensity: f64) -> Self {
        Faults {
            loss: 0.3 * intensity,
            duplicate: 0.3 * intensity,
            corrupt: 0.2 * intensity,
            reorder: 0.4 * intensity,
            replay: 0.2 * intensity,
            jitter: Duration::from_millis(20),
            ..Faults::clean()
        }
    }
}

struct Pending {
    from: SocketAddr,
    data: Vec<u8>,
}

struct NetInner {
    clock: FakeClock,
    rng: StdRng,
    faults: Faults,
    queues: HashMap<SocketAddr, BTreeMap<(Time, u64), Pending>>,
    seq: u64,
    blocked: HashSet<(SocketAddr, SocketAddr)>,
    tap: Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    tap_on: bool,
    sent: u64,
}

/// The simulated network. Clones are handles to the same network.
#[derive(Clone)]
pub struct SimNet {
    inner: Rc<RefCell<NetInner>>,
}

impl SimNet {
    /// A network on `clock`, driven by `seed`.
    pub fn new(clock: FakeClock, seed: u64) -> Self {
        SimNet {
            inner: Rc::new(RefCell::new(NetInner {
                clock,
                rng: StdRng::seed_from_u64(seed),
                faults: Faults::clean(),
                queues: HashMap::new(),
                seq: 0,
                blocked: HashSet::new(),
                tap: Vec::new(),
                tap_on: false,
                sent: 0,
            })),
        }
    }

    /// Replaces the fault model.
    pub fn set_faults(&self, f: Faults) {
        self.inner.borrow_mut().faults = f;
    }

    /// Drops everything sent from `a` to `b` (one direction).
    pub fn block(&self, a: SocketAddr, b: SocketAddr) {
        self.inner.borrow_mut().blocked.insert((a, b));
    }

    /// Lifts every block.
    pub fn unblock_all(&self) {
        self.inner.borrow_mut().blocked.clear();
    }

    /// Starts recording every datagram that is sent, for replay by an attacker.
    pub fn record(&self) {
        self.inner.borrow_mut().tap_on = true;
    }

    /// Everything recorded so far as `(from, to, bytes)`.
    pub fn recorded(&self) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        self.inner.borrow().tap.clone()
    }

    /// Datagrams sent into the network so far.
    pub fn sent(&self) -> u64 {
        self.inner.borrow().sent
    }

    /// A transport attached to `addr`.
    pub fn attach(&self, addr: SocketAddr) -> MemTransport {
        self.inner.borrow_mut().queues.entry(addr).or_default();
        MemTransport { addr, net: self.clone() }
    }

    /// Delivers `data` to `to` as if sent from `from`, subject to no faults and no delay. For attackers.
    pub fn inject(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let mut n = self.inner.borrow_mut();
        let at = n.clock.now();
        n.enqueue(at, from, to, data.to_vec());
    }

    /// The earliest time after `after` at which a queued datagram becomes deliverable.
    ///
    /// Datagrams already due are not counted: a node drains its own inbox before time moves, so what
    /// remains is waiting for an endpoint that a test holds and reads whenever it likes.
    pub fn next_delivery_after(&self, after: Time) -> Time {
        let n = self.inner.borrow();
        n.queues.values().flat_map(|q| q.keys().map(|(t, _)| *t)).filter(|t| *t > after).min().unwrap_or(Time::NEVER)
    }

    fn send(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let mut n = self.inner.borrow_mut();
        n.sent += 1;
        if n.tap_on {
            n.tap.push((from, to, data.to_vec()));
        }
        if n.blocked.contains(&(from, to)) || !n.queues.contains_key(&to) {
            return;
        }
        let f = n.faults.clone();
        if n.rng.random_bool(f.loss.clamp(0.0, 1.0)) {
            return;
        }
        let copies = if n.rng.random_bool(f.duplicate.clamp(0.0, 1.0)) { 2 } else { 1 };
        for _ in 0..copies {
            let mut bytes = data.to_vec();
            if n.rng.random_bool(f.corrupt.clamp(0.0, 1.0)) && !bytes.is_empty() {
                if n.rng.random_bool(0.2) {
                    let keep = n.rng.random_range(0..bytes.len());
                    bytes.truncate(keep);
                } else {
                    for _ in 0..n.rng.random_range(1..=3) {
                        let i = n.rng.random_range(0..bytes.len());
                        if let Some(b) = bytes.get_mut(i) {
                            *b ^= n.rng.random_range(1..=255u8);
                        }
                    }
                }
            }
            let mut delay = f.delay;
            if !f.jitter.is_zero() {
                delay += f.jitter.mul_f64(n.rng.random_range(0.0..1.0));
            }
            if n.rng.random_bool(f.reorder.clamp(0.0, 1.0)) {
                delay += f.reorder_window.mul_f64(n.rng.random_range(0.0..1.0));
            }
            let at = n.clock.now() + delay;
            if n.rng.random_bool(f.replay.clamp(0.0, 1.0)) {
                let later = at + Duration::from_secs_f64(n.rng.random_range(0.0..60.0));
                n.enqueue(later, from, to, bytes.clone());
            }
            n.enqueue(at, from, to, bytes);
        }
    }
}

impl NetInner {
    fn enqueue(&mut self, at: Time, from: SocketAddr, to: SocketAddr, data: Vec<u8>) {
        self.seq += 1;
        let seq = self.seq;
        self.queues.entry(to).or_default().insert((at, seq), Pending { from, data });
    }
}

/// One node's attachment to a [`SimNet`].
pub struct MemTransport {
    addr: SocketAddr,
    net: SimNet,
}

impl Transport for MemTransport {
    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut n = self.net.inner.borrow_mut();
        let now = n.clock.now();
        let Some(q) = n.queues.get_mut(&self.addr) else { return Err(io::ErrorKind::WouldBlock.into()) };
        let Some(&key) = q.keys().next() else { return Err(io::ErrorKind::WouldBlock.into()) };
        if key.0 > now {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let Some(p) = q.remove(&key) else { return Err(io::ErrorKind::WouldBlock.into()) };
        let len = p.data.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..len), p.data.get(..len)) {
            dst.copy_from_slice(src);
        }
        Ok((len, p.from))
    }

    fn send_to(&mut self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        self.net.send(self.addr, to, data);
        Ok(())
    }
}

#[derive(Default)]
struct DeviceQueues {
    outgoing: VecDeque<Vec<u8>>,
    delivered: Vec<Vec<u8>>,
}

/// A device backed by two queues. Clones are handles to the same queues.
#[derive(Clone, Default)]
pub struct MemDevice {
    q: Rc<RefCell<DeviceQueues>>,
}

impl MemDevice {
    /// An empty device.
    pub fn new() -> Self {
        Self::default()
    }

    /// Plays the part of an application writing `packet` to the interface.
    pub fn write(&self, packet: Vec<u8>) {
        self.q.borrow_mut().outgoing.push_back(packet);
    }

    /// Takes the packets the mesh has delivered to the interface.
    pub fn take_delivered(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.q.borrow_mut().delivered)
    }
}

impl Device for MemDevice {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(p) = self.q.borrow_mut().outgoing.pop_front() else { return Err(io::ErrorKind::WouldBlock.into()) };
        let len = p.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..len), p.get(..len)) {
            dst.copy_from_slice(src);
        }
        Ok(len)
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.q.borrow_mut().delivered.push(packet.to_vec());
        Ok(())
    }
}

/// A node inside a [`Sim`].
pub struct SimNode {
    /// The runtime: node, device, transport, clock.
    pub rt: Runtime<MemDevice, MemTransport, FakeClock>,
    /// Handle to the node's device queues.
    pub dev: MemDevice,
    /// Member name.
    pub name: String,
    /// Private address.
    pub addr: Ipv4Addr,
    /// Endpoint on the simulated network.
    pub endpoint: SocketAddr,
    /// Public key.
    pub key: PublicKey,
    secret: SecretKey,
}

/// A whole simulated mesh.
pub struct Sim {
    /// The shared clock.
    pub clock: FakeClock,
    /// The shared network.
    pub net: SimNet,
    /// The nodes, in member order.
    pub nodes: Vec<SimNode>,
    /// The network's signing key.
    pub signer: NetworkSigner,
    /// The network's public key.
    pub network: NetworkKey,
    /// The configuration every node was built with.
    pub cfg: Config,
    seed: u64,
}

/// Wall-clock time at the start of every simulation (2026-01-01).
pub const SIM_EPOCH_MS: u64 = 1_767_225_600_000;

/// The signing key of every simulated network.
pub fn sim_signer(seed: u64) -> NetworkSigner {
    NetworkSigner::from_seed(hash32(&[b"sim network", &seed.to_be_bytes()]))
}

impl Sim {
    /// `n` nodes named `n0`, `n1`, … on `10.77.0.0/24`, with endpoints `192.0.2.(i+1):51820`.
    pub fn new(n: usize, cfg: Config, seed: u64) -> Sim {
        let clock = FakeClock::new(SIM_EPOCH_MS);
        let net = SimNet::new(clock.clone(), seed ^ 0x5eed);
        let signer = sim_signer(seed);
        let network = signer.verifying_key();
        let mut sim = Sim { clock, net, nodes: Vec::new(), signer, network, cfg, seed };
        let list = sim.list(1, n, &[]);
        for i in 0..n {
            sim.spawn(i, &list);
        }
        sim
    }

    /// A simulation with no nodes yet; add them with [`Sim::spawn`].
    pub fn empty(cfg: Config, seed: u64) -> Sim {
        let clock = FakeClock::new(SIM_EPOCH_MS);
        let net = SimNet::new(clock.clone(), seed ^ 0x5eed);
        let signer = sim_signer(seed);
        let network = signer.verifying_key();
        Sim { clock, net, nodes: Vec::new(), signer, network, cfg, seed }
    }

    /// The deterministic key of member `i`.
    pub fn secret(&self, i: usize) -> SecretKey {
        SecretKey::from_bytes(hash32(&[b"sim node", &self.seed.to_be_bytes(), &(i as u64).to_be_bytes()]))
    }

    /// The endpoint of member `i`.
    pub fn endpoint_of(i: usize) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, (i + 1) as u8), 51820))
    }

    /// The private address of member `i`.
    pub fn addr_of(i: usize) -> Ipv4Addr {
        Ipv4Addr::new(10, 77, 0, (i + 1) as u8)
    }

    /// A signed list of members `0..n` except those in `without`, at `version`.
    pub fn list(&self, version: u64, n: usize, without: &[usize]) -> SignedList {
        let members: Vec<(usize, Ipv4Addr)> =
            (0..n).filter(|i| !without.contains(i)).map(|i| (i, Self::addr_of(i))).collect();
        self.list_with(version, &members)
    }

    /// A signed list of the given members, each as (index, private address), at `version`.
    /// Members are listed in index order, which is the name order the format requires.
    pub fn list_with(&self, version: u64, members: &[(usize, Ipv4Addr)]) -> SignedList {
        let mut members = members.to_vec();
        members.sort_by_key(|(i, _)| *i);
        let members = members
            .into_iter()
            .map(|(i, addr)| Member {
                name: format!("n{i:02}"),
                key: self.secret(i).public().unwrap_or(PublicKey([0; 32])),
                addr,
                endpoint: match Self::endpoint_of(i) {
                    SocketAddr::V4(v4) => Some(v4),
                    SocketAddr::V6(_) => None,
                },
            })
            .collect();
        let list = MemberList {
            network: "sim".into(),
            version,
            subnet: Subnet { base: Ipv4Addr::new(10, 77, 0, 0), prefix: 24 },
            members,
        };
        match list.sign(&self.signer) {
            Ok(l) => l,
            Err(e) => panic!("simulation built an invalid list: {e}"),
        }
    }

    /// Adds member `i` holding `list`. Members must be added in order.
    pub fn spawn(&mut self, i: usize, list: &SignedList) {
        let dev = MemDevice::new();
        let endpoint = Self::endpoint_of(i);
        let transport = self.net.attach(endpoint);
        let seed = hash32(&[b"sim rng", &self.seed.to_be_bytes(), &(i as u64).to_be_bytes()]);
        let node = match Node::new(self.cfg.clone(), self.secret(i), self.network, list, self.clock.read(), seed) {
            Ok(n) => n,
            Err(e) => panic!("simulation built an invalid node: {e}"),
        };
        let key = *node.public();
        self.nodes.push(SimNode {
            rt: Runtime::new(node, dev.clone(), transport, self.clock.clone()),
            dev,
            name: format!("n{i:02}"),
            addr: Self::addr_of(i),
            endpoint,
            key,
            secret: self.secret(i),
        });
    }

    /// Replaces node `i` with a fresh one holding `list`, as after a restart that lost all session state.
    pub fn restart(&mut self, i: usize, list: &SignedList) {
        let dev = MemDevice::new();
        let transport = self.net.attach(Self::endpoint_of(i));
        let seed = hash32(&[
            b"sim rng restart",
            &self.seed.to_be_bytes(),
            &(i as u64).to_be_bytes(),
            &self.clock.now().as_micros().to_be_bytes(),
        ]);
        let node = match Node::new(self.cfg.clone(), self.secret(i), self.network, list, self.clock.read(), seed) {
            Ok(n) => n,
            Err(e) => panic!("simulation built an invalid node: {e}"),
        };
        if let Some(slot) = self.nodes.get_mut(i) {
            slot.rt = Runtime::new(node, dev.clone(), transport, self.clock.clone());
            slot.dev = dev;
        }
    }

    /// The private key of node `i`, for tests that play the attacker.
    pub fn node_secret(&self, i: usize) -> &SecretKey {
        self.nodes.get(i).map_or_else(|| panic!("no node {i}"), |n| &n.secret)
    }

    /// Runs every runtime until none has work at the current instant.
    pub fn settle(&mut self) {
        for _ in 0..100_000 {
            let mut any = false;
            for n in &mut self.nodes {
                match n.rt.poll() {
                    Ok(w) => any |= w,
                    Err(e) => panic!("simulated I/O cannot fail: {e}"),
                }
            }
            if !any {
                return;
            }
        }
        panic!("simulation did not settle: a node keeps finding work at one instant");
    }

    /// Advances time by `d`, running everything that falls due, event to event.
    pub fn run_for(&mut self, d: Duration) {
        let end = self.clock.now() + d;
        loop {
            self.settle();
            let next = self
                .nodes
                .iter()
                .map(|n| n.rt.node.next_timeout())
                .min()
                .unwrap_or(Time::NEVER)
                .min(self.net.next_delivery_after(self.clock.now()));
            if next > end {
                self.clock.move_to(end);
                return;
            }
            self.clock.move_to(next);
        }
    }

    /// Has node `from` send a UDP packet carrying `payload` to node `to` through its device.
    pub fn send(&mut self, from: usize, to: usize, payload: &[u8]) {
        let (src, dst) = (Self::addr_of(from), Self::addr_of(to));
        if let Some(n) = self.nodes.get(from) {
            n.dev.write(build_ipv4_udp(src, dst, 4000, 4001, payload));
        }
    }

    /// Payloads of UDP packets delivered to node `i`'s device since the last call.
    pub fn received(&mut self, i: usize) -> Vec<(Ipv4Addr, Vec<u8>)> {
        let Some(n) = self.nodes.get(i) else { return Vec::new() };
        n.dev
            .take_delivered()
            .into_iter()
            .filter_map(|p| {
                let src = Ipv4Addr::from(*p.get(12..)?.first_chunk::<4>()?);
                Some((src, p.get(28..)?.to_vec()))
            })
            .collect()
    }

    /// Whether nodes `a` and `b` each hold a working session with the other.
    pub fn connected(&self, a: usize, b: usize) -> bool {
        let now = self.clock.read();
        match (self.nodes.get(a), self.nodes.get(b)) {
            (Some(x), Some(y)) => x.rt.node.is_connected(&y.key, now) && y.rt.node.is_connected(&x.key, now),
            _ => false,
        }
    }
}
