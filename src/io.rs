//! The two traits where the protocol meets the world, and the loop that joins them to a [`Node`].
//!
//! * [`Device`] is where private IP packets come from and go to: a TUN
//!   interface in the daemon, a queue in a test.
//! * [`Transport`] is where datagrams travel: a UDP socket in the daemon, a
//!   simulated lossy network in a test.
//!
//! Both are non-blocking: when nothing is ready they return
//! [`io::ErrorKind::WouldBlock`]. [`Runtime`] polls them and feeds a [`Node`];
//! it never blocks, so the caller decides how to wait.

use std::io;
use std::net::SocketAddr;

use crate::node::{Event, Node, OfferError, Output};
use crate::time::Clock;

/// A source and sink of IP packets.
pub trait Device {
    /// Reads one outgoing IP packet into `buf`. `WouldBlock` when none is waiting.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Delivers one incoming IP packet.
    fn send(&mut self, packet: &[u8]) -> io::Result<()>;
}

/// A source and sink of UDP-style datagrams.
pub trait Transport {
    /// Reads one datagram into `buf`. `WouldBlock` when none is waiting.
    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    /// Sends one datagram. Losing it is allowed.
    fn send_to(&mut self, data: &[u8], to: SocketAddr) -> io::Result<()>;
}

/// Counters for I/O problems that the protocol itself cannot see.
#[derive(Clone, Debug, Default)]
pub struct IoStats {
    /// Datagrams the transport refused to send.
    pub send_errors: u64,
    /// Packets the device refused to take.
    pub device_errors: u64,
}

/// Joins a [`Node`] to a [`Device`], a [`Transport`] and a [`Clock`].
pub struct Runtime<D, T, C> {
    /// The protocol state machine.
    pub node: Node,
    /// The private interface.
    pub device: D,
    /// The datagram carrier.
    pub transport: T,
    /// The time source.
    pub clock: C,
    /// I/O error counters.
    pub io: IoStats,
    /// Most items taken from each source per [`Runtime::poll`], so no source starves the others.
    pub batch: usize,
    out: Output,
    buf: Vec<u8>,
    events: Vec<Event>,
}

impl<D: Device, T: Transport, C: Clock> Runtime<D, T, C> {
    /// Wraps a node.
    pub fn new(node: Node, device: D, transport: T, clock: C) -> Self {
        let size = node.config().mtu.max(2048) + 256;
        Runtime {
            node,
            device,
            transport,
            clock,
            io: IoStats::default(),
            batch: 64,
            out: Output::new(),
            buf: vec![0; size],
            events: Vec::new(),
        }
    }

    /// Does all the work that is ready: timers, then up to `batch` datagrams, then up to `batch` packets.
    /// Returns whether anything happened.
    pub fn poll(&mut self) -> io::Result<bool> {
        let mut worked = false;
        let now = self.clock.read();
        if now.mono >= self.node.next_timeout() {
            self.node.handle_timeout(now, &mut self.out);
            worked = true;
        }
        for _ in 0..self.batch {
            match self.transport.recv_from(&mut self.buf) {
                Ok((n, from)) => {
                    let data = self.buf.get(..n).unwrap_or(&[]);
                    self.node.handle_datagram(self.clock.read(), from, data, &mut self.out);
                    worked = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if is_transient(&e) => {}
                Err(e) => return Err(e),
            }
        }
        self.flush();
        for _ in 0..self.batch {
            match self.device.recv(&mut self.buf) {
                Ok(n) => {
                    let data = self.buf.get(..n).unwrap_or(&[]);
                    self.node.handle_packet(self.clock.read(), data, &mut self.out);
                    worked = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if is_transient(&e) => {}
                Err(e) => return Err(e),
            }
        }
        self.flush();
        Ok(worked)
    }

    /// Offers a signed member list, as an operator would.
    pub fn offer_list(&mut self, bytes: &[u8]) -> Result<u64, OfferError> {
        let r = self.node.offer_list(self.clock.read(), bytes, &mut self.out);
        self.flush();
        r
    }

    /// Events since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    fn flush(&mut self) {
        for (to, data) in self.out.datagrams() {
            match self.transport.send_to(data, to) {
                Ok(()) => {}
                Err(_) => self.io.send_errors += 1,
            }
        }
        for pkt in self.out.packets() {
            if self.device.send(pkt).is_err() {
                self.io.device_errors += 1;
            }
        }
        self.events.append(&mut self.out.events);
        self.out.clear();
    }
}

fn is_transient(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset)
}
