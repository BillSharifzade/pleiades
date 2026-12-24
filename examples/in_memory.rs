//! Plugging your own `Device` and `Transport` into the protocol core.
//!
//! The daemon uses a TUN interface and a UDP socket. Here both are plain queues, so the
//! whole protocol (handshake, encryption, replay window, member list) runs inside one
//! process with a clock we move by hand. The same two traits are what you would implement
//! to carry the mesh over something else: a different tunnel, a pcap file, a test rig.
//!
//! Run it with `cargo run --example in_memory`.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "example and test code: a failure should stop with a clear panic"
)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::rc::Rc;
use std::time::Duration;

use pleiades::config::Config;
use pleiades::io::{Device, Runtime, Transport};
use pleiades::keys::{NetworkSigner, SecretKey};
use pleiades::membership::{Member, MemberList, Subnet};
use pleiades::node::{Node, build_ipv4_udp};
use pleiades::sim::FakeClock;
use pleiades::time::Clock;

type Queue<T> = Rc<RefCell<VecDeque<T>>>;

/// A `Device` backed by two queues: packets "written by applications" and packets delivered to them.
#[derive(Clone, Default)]
struct QueueDevice {
    from_apps: Queue<Vec<u8>>,
    to_apps: Queue<Vec<u8>>,
}

impl Device for QueueDevice {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pkt = self.from_apps.borrow_mut().pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.to_apps.borrow_mut().push_back(packet.to_vec());
        Ok(())
    }
}

/// One end of a lossless wire. What one end sends, the other receives.
struct WireEnd {
    me: SocketAddr,
    inbox: Queue<(SocketAddr, Vec<u8>)>,
    peer_inbox: Queue<(SocketAddr, Vec<u8>)>,
}

impl Transport for WireEnd {
    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (from, data) = self.inbox.borrow_mut().pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }

    fn send_to(&mut self, data: &[u8], _to: SocketAddr) -> io::Result<()> {
        self.peer_inbox.borrow_mut().push_back((self.me, data.to_vec()));
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two members, one signed list. In real use `pleiades keygen`, `draft` and `sign` do this.
    let signer = NetworkSigner::generate()?;
    let keys = [SecretKey::generate()?, SecretKey::generate()?];
    let endpoints =
        [SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51820), SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 51820)];
    let members = ["alice", "bob"]
        .iter()
        .enumerate()
        .map(|(i, name)| {
            Ok(Member {
                name: (*name).into(),
                key: keys[i].public()?,
                addr: Ipv4Addr::new(10, 77, 0, i as u8 + 1),
                endpoint: Some(endpoints[i]),
            })
        })
        .collect::<Result<Vec<_>, pleiades::error::Error>>()?;
    let list = MemberList {
        network: "example".into(),
        version: 1,
        subnet: Subnet { base: Ipv4Addr::new(10, 77, 0, 0), prefix: 24 },
        members,
    }
    .sign(&signer)?;

    // Wire them up.
    let clock = FakeClock::new(1_767_225_600_000);
    let (inbox_a, inbox_b): (Queue<_>, Queue<_>) = Default::default();
    let devices = [QueueDevice::default(), QueueDevice::default()];
    let wires = [
        WireEnd { me: endpoints[0].into(), inbox: inbox_a.clone(), peer_inbox: inbox_b.clone() },
        WireEnd { me: endpoints[1].into(), inbox: inbox_b, peer_inbox: inbox_a },
    ];
    let mut runtimes: Vec<_> = devices
        .iter()
        .cloned()
        .zip(wires)
        .zip(keys)
        .map(|((dev, wire), key)| {
            let node = Node::new(Config::default(), key, signer.verifying_key(), &list, clock.read(), rand_seed()?)?;
            Ok(Runtime::new(node, dev, wire, clock.clone()))
        })
        .collect::<Result<_, pleiades::error::Error>>()?;

    // An "application" on alice sends a UDP packet to bob's private address.
    let packet =
        build_ipv4_udp(Ipv4Addr::new(10, 77, 0, 1), Ipv4Addr::new(10, 77, 0, 2), 4000, 4001, b"hello over the mesh");
    devices[0].from_apps.borrow_mut().push_back(packet);

    // Drive both runtimes, moving the clock 1 ms at a time, until bob's device has the packet.
    for tick in 0..5_000 {
        for rt in &mut runtimes {
            while rt.poll()? {}
        }
        if let Some(got) = devices[1].to_apps.borrow_mut().pop_front() {
            println!(
                "bob's interface received {:?} after {tick} ms of protocol time",
                String::from_utf8_lossy(&got[28..])
            );
            let snap = runtimes[0].node.snapshot(clock.read());
            for p in snap.peers {
                println!(
                    "alice sees {} as {:?}; the handshake took {:.0} ms of simulated time",
                    p.name,
                    p.state,
                    p.handshake_ms.unwrap_or(0.0)
                );
            }
            return Ok(());
        }
        clock.advance(Duration::from_millis(1));
    }
    Err("the packet never arrived".into())
}

fn rand_seed() -> Result<[u8; 32], pleiades::error::Error> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| pleiades::error::Error::Entropy)?;
    Ok(seed)
}
