//! Measures the protocol core with no system calls: handshakes per second and
//! packets per second through encryption, framing and replay checks.
//!
//! Prints `key=value` lines. `scripts/bench.sh` runs it in release mode.
//!
//! Times are the CPU time the thread was given, from the scheduler's accounting in `/proc`, so a busy machine
//! does not inflate them; where that file is missing the wall clock is used and `timer=wall` says so.

#![allow(
    clippy::cast_precision_loss,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "example and test code: a failure should stop with a clear panic"
)]

use std::hint::black_box;
use std::time::{Duration, Instant};

/// Packets per timer reading.
const BATCH: usize = 500;

/// Measures elapsed CPU time of this thread, or elapsed wall time where the scheduler does not report it.
struct Stopwatch {
    cpu: Option<u64>,
    wall: Instant,
}

fn thread_cpu_ns() -> Option<u64> {
    std::fs::read_to_string("/proc/thread-self/schedstat").ok()?.split_whitespace().next()?.parse().ok()
}

impl Stopwatch {
    fn start() -> Self {
        Stopwatch { cpu: thread_cpu_ns(), wall: Instant::now() }
    }

    fn elapsed(&self) -> Duration {
        match (self.cpu, thread_cpu_ns()) {
            (Some(a), Some(b)) => Duration::from_nanos(b.saturating_sub(a)),
            _ => self.wall.elapsed(),
        }
    }
}

use pleiades::config::Config;
use pleiades::keys::SecretKey;
use pleiades::node::{Output, build_ipv4_udp};
use pleiades::noise::{self, Identity};
use pleiades::sim::Sim;
use pleiades::time::Clock;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("timer={}", if thread_cpu_ns().is_some() { "thread-cpu" } else { "wall" });
    let sim = Sim::new(2, Config::default(), 1);
    let network = sim.network;
    let a = Identity::new(SecretKey::from_bytes([1; 32]), &network)?;
    let b = Identity::new(SecretKey::from_bytes([2; 32]), &network)?;

    // One full Noise IK handshake: both sides, all four Diffie-Hellman operations each way included.
    let rounds = 300u64;
    let t = Stopwatch::start();
    for i in 0..rounds {
        let (mut init, m1) = noise::initiate(&a, b.public(), [i as u8; 32], i)?;
        let (m2, keys_b) = noise::accept(&b, [7; 32], &m1)?.respond()?;
        let keys_a = init.finish(&m2)?;
        black_box((keys_a, keys_b));
    }
    let per = t.elapsed().as_secs_f64() / rounds as f64;
    println!("handshake_cpu_us={:.1}", per * 1e6);

    // The cipher alone, for reference: ChaCha20-Poly1305 over 1424 bytes (a 1400-byte packet plus framing).
    let (mut init, m1) = noise::initiate(&a, b.public(), [5; 32], 1)?;
    let (m2, keys_b) = noise::accept(&b, [6; 32], &m1)?.respond()?;
    let keys_a = init.finish(&m2)?;
    let plain = [0x5a_u8; 1408];
    let mut sealed = [0u8; 1408 + 16];
    let mut opened = [0u8; 1408 + 16];
    let rounds = 50_000u64;
    let t = Stopwatch::start();
    for n in 0..rounds {
        black_box(keys_a.seal(n, black_box(&plain), &mut sealed));
    }
    let seal = t.elapsed();
    keys_a.seal(0, &plain, &mut sealed).ok_or("seal")?;
    let t = Stopwatch::start();
    for _ in 0..rounds {
        black_box(keys_b.open(0, black_box(&sealed), &mut opened));
    }
    let open = t.elapsed();
    println!("cipher_seal_gbit_s={:.2}", (1408 * rounds * 8) as f64 / seal.as_secs_f64() / 1e9);
    println!("cipher_open_gbit_s={:.2}", (1408 * rounds * 8) as f64 / open.as_secs_f64() / 1e9);
    println!("handshakes_per_s_per_core={:.0}", 1.0 / per);

    // Packets: encrypt on one node, decrypt and deliver on the other, 1400-byte inner packets.
    let mut sim = Sim::new(2, Config::default(), 1);
    sim.send(0, 1, b"warm up");
    sim.run_for(Duration::from_secs(3));
    let now = sim.clock.read();
    let (addr0, addr1) = (Sim::addr_of(0), Sim::addr_of(1));
    let ep0 = sim.nodes[0].endpoint;
    let (left, right) = sim.nodes.split_at_mut(1);
    let (n0, n1) = (&mut left[0].rt.node, &mut right[0].rt.node);
    let pkt = build_ipv4_udp(addr0, addr1, 1, 2, &[0x5a; 1372]);
    // Batches, so the timer is read twice per batch rather than around every packet.
    let mut sent: Vec<Output> = (0..BATCH).map(|_| Output::new()).collect();
    let mut out1 = Output::new();
    let count = 60_000u64;
    let mut delivered = 0u64;
    let (mut enc, mut dec) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..count / BATCH as u64 {
        let t = Stopwatch::start();
        for out in &mut sent {
            out.clear();
            n0.handle_packet(now, black_box(&pkt), out);
        }
        enc += t.elapsed();
        let t = Stopwatch::start();
        for out in &sent {
            for (_, d) in out.datagrams() {
                out1.clear();
                n1.handle_datagram(now, ep0, d, &mut out1);
                delivered += out1.packets().count() as u64;
            }
        }
        dec += t.elapsed();
    }
    assert_eq!(delivered, count, "every packet must be delivered");
    let bits = (pkt.len() as u64 * count * 8) as f64;
    println!("packet_bytes={}", pkt.len());
    println!("encrypt_ns_per_packet={:.0}", enc.as_nanos() as f64 / count as f64);
    println!("decrypt_ns_per_packet={:.0}", dec.as_nanos() as f64 / count as f64);
    println!("encrypt_gbit_s={:.2}", bits / enc.as_secs_f64() / 1e9);
    println!("decrypt_gbit_s={:.2}", bits / dec.as_secs_f64() / 1e9);
    Ok(())
}
