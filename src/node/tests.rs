//! Protocol tests, run on the simulated network.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use super::Output;
use crate::config::Config;
use crate::io::Transport;
use crate::keys::SecretKey;
use crate::noise::{self, Identity};
use crate::sim::{Faults, Sim};
use crate::snapshot::PeerState;
use crate::time::Clock;
use crate::wire::{self, Packet};

const S: Duration = Duration::from_secs(1);

/// Short timers so minutes of protocol time pass quickly.
fn fast() -> Config {
    Config {
        rekey_after: Duration::from_secs(20),
        rekey_responder_extra: Duration::from_secs(3),
        reject_after: Duration::from_secs(40),
        send_margin: Duration::from_secs(4),
        handshake_retry: Duration::from_millis(500),
        handshake_give_up: Duration::from_secs(20),
        ping_interval: Duration::from_secs(2),
        dead_after: Duration::from_secs(6),
        list_push_interval: Duration::from_millis(500),
        ..Config::default()
    }
}

fn mesh(n: usize, seed: u64) -> Sim {
    let mut sim = Sim::new(n, fast(), seed);
    sim.run_for(5 * S);
    for a in 0..n {
        for b in 0..n {
            if a != b {
                assert!(sim.connected(a, b), "seed {seed}: {a} and {b} not connected after 5 s");
            }
        }
    }
    sim
}

fn run_until(sim: &mut Sim, limit: Duration, done: impl Fn(&Sim) -> bool) -> Option<Duration> {
    let start = sim.clock.now();
    while sim.clock.now().since(start) < limit {
        if done(sim) {
            return Some(sim.clock.now().since(start));
        }
        sim.run_for(Duration::from_millis(100));
    }
    done(sim).then(|| sim.clock.now().since(start))
}

/// Sends `pkt` from node `from` to node `to` on their session, skipping the sender's own source check.
fn raw_send(sim: &mut Sim, from: usize, to: usize, pkt: &[u8]) {
    let now = sim.clock.now();
    let key = sim.nodes[to].key;
    let rt = &mut sim.nodes[from].rt;
    let pid = rt.node.by_key[&key];
    let mut out = Output::new();
    assert!(rt.node.send_ip(now, pid, pkt, &mut out), "no session to send on");
    for (addr, d) in out.datagrams() {
        rt.transport.send_to(d, addr).unwrap();
    }
}

#[test]
fn two_nodes_connect_and_exchange_packets() {
    let mut sim = Sim::new(2, Config::default(), 1);
    sim.send(0, 1, b"hello");
    sim.run_for(2 * S);
    assert_eq!(sim.received(1), vec![(Sim::addr_of(0), b"hello".to_vec())]);
    assert!(sim.connected(0, 1));
}

#[test]
fn full_mesh_forms_and_measures_latency() {
    let mut sim = mesh(5, 7);
    sim.run_for(10 * S);
    for i in 0..5 {
        let snap = sim.nodes[i].rt.node.snapshot(sim.clock.read());
        assert_eq!(snap.peers.len(), 4);
        for p in &snap.peers {
            assert_eq!(p.state, PeerState::Connected, "{} sees {}", snap.node.name, p.name);
            // 1 ms each way in the simulation.
            let rtt = p.rtt_ms.expect("probes answered");
            assert!((1.9..2.1).contains(&rtt), "rtt {rtt}");
            assert!(p.handshake_ms.is_some() || p.sessions > 0);
        }
    }
}

#[test]
fn packets_arrive_once_and_in_order_on_a_clean_network() {
    let mut sim = mesh(3, 3);
    for k in 0u32..500 {
        sim.send(0, 2, &k.to_be_bytes());
        sim.send(2, 0, &k.to_be_bytes());
        sim.run_for(Duration::from_millis(3));
    }
    sim.run_for(S);
    let want: Vec<_> = (0u32..500).map(|k| k.to_be_bytes().to_vec()).collect();
    for (node, from) in [(2usize, 0usize), (0, 2)] {
        let got: Vec<_> = sim
            .received(node)
            .into_iter()
            .inspect(|(src, _)| assert_eq!(*src, Sim::addr_of(from)))
            .map(|(_, p)| p)
            .collect();
        assert_eq!(got, want);
    }
}

#[test]
fn both_sides_starting_a_handshake_at_once_converge() {
    for seed in 0..20 {
        let mut sim = Sim::new(2, fast(), seed);
        // Make the initiations cross: 50 ms each way, traffic from both sides at t = 0.
        sim.net.set_faults(Faults { delay: Duration::from_millis(50), ..Faults::clean() });
        sim.send(0, 1, b"from 0");
        sim.send(1, 0, b"from 1");
        sim.run_for(3 * S);
        assert_eq!(sim.received(1), vec![(Sim::addr_of(0), b"from 0".to_vec())], "seed {seed}");
        assert_eq!(sim.received(0), vec![(Sim::addr_of(1), b"from 1".to_vec())], "seed {seed}");
        assert!(sim.connected(0, 1), "seed {seed}");
        let started: u64 = sim.nodes.iter().map(|n| n.rt.node.stats().handshakes_started).sum();
        assert!(started <= 4, "seed {seed}: {started} handshakes for one pair");
        // Traffic keeps flowing both ways and no handshake storm follows.
        sim.run_for(10 * S);
        let started_later: u64 = sim.nodes.iter().map(|n| n.rt.node.stats().handshakes_started).sum();
        assert_eq!(started, started_later, "seed {seed}: handshakes kept happening");
        sim.send(0, 1, b"again");
        sim.send(1, 0, b"again");
        sim.run_for(S);
        assert_eq!(sim.received(1).len(), 1, "seed {seed}");
        assert_eq!(sim.received(0).len(), 1, "seed {seed}");
        for n in &sim.nodes {
            assert!(n.rt.node.session_count() <= 3);
        }
    }
}

#[test]
fn rekeying_under_load_loses_nothing_and_wipes_old_keys() {
    // Rekey by time: 100 s of steady traffic with a 20 s rekey period.
    let mut sim = mesh(2, 11);
    let mut sent = 0u32;
    for _ in 0..20_000 {
        sim.send(0, 1, &sent.to_be_bytes());
        sim.send(1, 0, &sent.to_be_bytes());
        sent += 1;
        sim.run_for(Duration::from_millis(5));
    }
    sim.run_for(S);
    for node in 0..2 {
        let got: Vec<u32> =
            sim.received(node).iter().map(|(_, p)| u32::from_be_bytes(p[..4].try_into().unwrap())).collect();
        assert_eq!(got, (0..sent).collect::<Vec<_>>(), "node {node}: every packet exactly once, in order");
        let st = sim.nodes[node].rt.node.stats();
        let sessions = st.handshakes_completed + st.handshakes_accepted;
        assert!(sessions >= 4, "rekeys happened: {sessions} sessions in 100 s with a 20 s rekey time");
        assert!(st.sessions_wiped >= 3, "old sessions wiped: {}", st.sessions_wiped);
        assert!(sim.nodes[node].rt.node.session_count() <= 3);
    }
}

#[test]
fn rekeying_by_message_count_under_load() {
    let cfg = Config { rekey_after_messages: 300, reject_after_messages: 1_000, ..fast() };
    let mut sim = Sim::new(2, cfg, 5);
    sim.run_for(3 * S);
    for k in 0u32..5_000 {
        sim.send(0, 1, &k.to_be_bytes());
        sim.run_for(Duration::from_millis(2));
    }
    sim.run_for(S);
    let got: Vec<u32> = sim.received(1).iter().map(|(_, p)| u32::from_be_bytes(p[..4].try_into().unwrap())).collect();
    assert_eq!(got, (0..5_000).collect::<Vec<_>>());
    // 5000 packets plus probes at 300 per session need at least a dozen sessions.
    let st = sim.nodes[0].rt.node.stats();
    assert!(
        st.handshakes_completed + st.handshakes_accepted >= 12,
        "{} sessions",
        st.handshakes_completed + st.handshakes_accepted
    );
    assert!(sim.nodes[0].rt.node.session_count() <= 4);
}

#[test]
fn removed_member_loses_access_within_bound() {
    // The stated bound: with 5% loss, every remaining node has dropped the member within three probe intervals.
    let bound = 3 * fast().ping_interval;
    for seed in 1..=20 {
        let mut sim = mesh(5, seed);
        sim.net.set_faults(Faults { loss: 0.05, ..Faults::clean() });
        let v2 = sim.list(2, 5, &[4]);
        // The removed node must not hear of the change from anyone, as if it ignored lists. Block before the
        // list is offered, or the courtesy push to the removed member would get through.
        for i in 0..4 {
            sim.net.block(Sim::endpoint_of(i), Sim::endpoint_of(4));
        }
        sim.nodes[0].rt.offer_list(v2.as_bytes()).unwrap();
        let t = run_until(&mut sim, bound, |s| {
            (0..4).all(|i| s.nodes[i].rt.node.list().version() == 2 && s.nodes[i].rt.node.peer_count() == 3)
        });
        assert!(t.is_some(), "seed {seed}: not all nodes dropped the member within {bound:?}");
        sim.net.unblock_all();
        for i in 0..4 {
            assert!(!sim.nodes[i].rt.node.is_connected(&sim.nodes[4].key, sim.clock.read()), "seed {seed}");
        }
        // From now on nothing from the removed node is delivered, however hard it tries.
        sim.net.set_faults(Faults::clean());
        for _ in 0..50 {
            for to in 0..4 {
                sim.send(4, to, b"let me in");
            }
            sim.run_for(Duration::from_millis(500));
        }
        for i in 0..4 {
            assert!(sim.received(i).is_empty(), "seed {seed}: node {i} accepted a packet from the removed member");
            let st = sim.nodes[i].rt.node.stats();
            assert!(st.drop_unknown_member > 0, "seed {seed}: node {i} never refused the removed member: {st:?}");
        }
    }
}

#[test]
fn removed_member_learns_it_is_removed_and_goes_quiet() {
    let mut sim = mesh(4, 9);
    let v2 = sim.list(2, 4, &[3]);
    sim.nodes[0].rt.offer_list(v2.as_bytes()).unwrap();
    sim.run_for(5 * S);
    assert!(sim.nodes[3].rt.node.is_evicted(), "courtesy push reached it");
    let sent_before = sim.net.sent();
    sim.send(3, 0, b"hello?");
    sim.run_for(60 * S);
    // The three remaining nodes keep probing each other; the evicted node adds nothing.
    let evicted_traffic = sim.nodes[3].rt.node.stats().handshakes_started;
    sim.run_for(60 * S);
    assert_eq!(evicted_traffic, sim.nodes[3].rt.node.stats().handshakes_started);
    assert!(sim.net.sent() > sent_before);
    assert!(sim.received(0).is_empty());
    for i in 0..3 {
        assert_eq!(sim.nodes[i].rt.node.peer_count(), 2);
    }
}

#[test]
fn spoofed_inner_source_is_refused() {
    let mut sim = mesh(3, 4);
    let (a0, a1, a2) = (Sim::addr_of(0), Sim::addr_of(1), Sim::addr_of(2));
    // Node 0 is malicious and holds valid keys. It claims to be node 2 when talking to node 1.
    let spoof = crate::node::build_ipv4_udp(a2, a1, 1, 2, b"I am node 2");
    raw_send(&mut sim, 0, 1, &spoof);
    // It also tries a packet addressed to node 2 over its session with node 1.
    let misrouted = crate::node::build_ipv4_udp(a0, a2, 1, 2, b"not for you");
    raw_send(&mut sim, 0, 1, &misrouted);
    // And an honest one.
    let honest = crate::node::build_ipv4_udp(a0, a1, 1, 2, b"honest");
    raw_send(&mut sim, 0, 1, &honest);
    sim.run_for(S);
    let got = sim.received(1);
    assert_eq!(got, vec![(a0, b"honest".to_vec())]);
    let st = sim.nodes[1].rt.node.stats();
    assert_eq!((st.drop_spoofed_source, st.drop_wrong_destination), (1, 1));
    assert!(sim.received(2).is_empty());

    // The sender's own side refuses to emit a foreign source address as well.
    sim.nodes[0].dev.write(crate::node::build_ipv4_udp(a2, a1, 1, 2, b"x"));
    sim.run_for(S);
    assert_eq!(sim.nodes[0].rt.node.stats().drop_bad_local_source, 1);
    assert!(sim.received(1).is_empty());
}

#[test]
fn malformed_inner_packets_are_refused() {
    let mut sim = mesh(2, 4);
    let (a0, a1) = (Sim::addr_of(0), Sim::addr_of(1));
    let good = crate::node::build_ipv4_udp(a0, a1, 1, 2, b"ok");
    let mut short = good.clone();
    short.truncate(10);
    let mut lying = good.clone();
    lying[2] = 0xff;
    lying[3] = 0xff;
    let mut v6 = good.clone();
    v6[0] = 0x60;
    for bad in [&short[..], &lying, &v6, &[]] {
        raw_send_unchecked(&mut sim, 0, 1, bad);
    }
    sim.run_for(S);
    assert!(sim.received(1).is_empty());
    assert_eq!(sim.nodes[1].rt.node.stats().drop_bad_frame, 4);
}

#[test]
fn ipv6_from_the_interface_is_counted_not_carried() {
    let mut sim = mesh(2, 6);
    sim.run_for(3 * S);
    // The kernel emits neighbour and multicast discovery on every new interface.
    let mut nd = vec![0u8; 48];
    nd[0] = 0x60;
    sim.nodes[0].dev.write(nd);
    sim.run_for(S);
    let st = sim.nodes[0].rt.node.stats();
    assert_eq!((st.drop_not_ipv4, st.drop_bad_frame), (1, 0));
    assert!(sim.received(1).is_empty());
}

/// Like [`raw_send`] but for payloads that are not even valid IP, so it goes through `seal_to_peer` directly.
fn raw_send_unchecked(sim: &mut Sim, from: usize, to: usize, pkt: &[u8]) {
    let now = sim.clock.now();
    let key = sim.nodes[to].key;
    let rt = &mut sim.nodes[from].rt;
    let pid = rt.node.by_key[&key];
    let mut body = vec![super::frame::K_IP];
    body.extend_from_slice(pkt);
    let mut out = Output::new();
    assert!(rt.node.send_plain(now, pid, &body, &mut out));
    for (addr, d) in out.datagrams() {
        rt.transport.send_to(d, addr).unwrap();
    }
}

fn init_datagram(sim: &Sim, attacker: &SecretKey, target: usize, ts: u64) -> Vec<u8> {
    let id = Identity::new(attacker.clone(), &sim.network).unwrap();
    let (_, msg) = noise::initiate(&id, &sim.nodes[target].key, [9; 32], ts).unwrap();
    let mut dg = Vec::new();
    wire::encode_init(&mut dg, 7, &msg, &sim.nodes[target].key);
    dg
}

#[test]
fn handshake_flood_does_bounded_work() {
    let cfg = fast();
    let mut sim = Sim::new(3, cfg.clone(), 21);
    sim.run_for(5 * S);
    let target = 0;
    let to = sim.nodes[target].endpoint;
    let before = sim.nodes[target].rt.node.stats().clone();
    let attacker = SecretKey::from_bytes([0xEE; 32]);

    // 1. Garbage that fails the cheap check costs one hash each and no public-key work.
    for i in 0..5_000u32 {
        let mut dg = init_datagram(&sim, &attacker, target, 1);
        dg[10 + (i as usize % 90)] ^= 0x55;
        dg[wire::INIT_LEN - 20] ^= 1;
        sim.net.inject(SocketAddr::from(([203, 0, 113, (i % 250) as u8 + 1], 40_000)), to, &dg);
    }
    sim.settle();
    let st = sim.nodes[target].rt.node.stats().clone();
    assert_eq!(st.handshakes_processed, before.handshakes_processed);
    assert_eq!(st.drop_bad_mac1 - before.drop_bad_mac1, 5_000);

    // 2. Well-formed initiations (the attacker knows the target's public key) from thousands of spoofed
    //    addresses. Only the free budget is processed; everything else gets a small retry and no work.
    let dg = init_datagram(&sim, &attacker, target, 2);
    for i in 0..5_000u32 {
        let src = SocketAddr::from(([198, 51, (i / 250) as u8, (i % 250) as u8 + 1], 40_000));
        sim.net.inject(src, to, &dg);
    }
    sim.settle();
    let st = sim.nodes[target].rt.node.stats().clone();
    let processed = st.handshakes_processed - before.handshakes_processed;
    let budget_burst = u64::from(cfg.handshake_budget / 4);
    assert!(
        processed <= budget_burst,
        "processed {processed} initiations in one instant, budget burst is {budget_burst}"
    );
    assert!(st.retries_sent - before.retries_sent >= 4_900, "the rest were answered with cookie retries only");
    assert_eq!(st.handshakes_accepted, before.handshakes_accepted, "nothing was accepted from a non-member");

    // 3. An attacker that can receive replies obtains a cookie. With the free budget empty it is then held to
    //    its per-address burst, however many initiations it sends in one instant.
    let atk_addr: SocketAddr = "198.51.100.9:5000".parse().unwrap();
    let mut atk = sim.net.attach(atk_addr);
    let mut buf = [0u8; 2048];
    atk.send_to(&dg, to).unwrap();
    sim.run_for(Duration::from_millis(5));
    let mut cookie = None;
    while let Ok((n, _)) = atk.recv_from(&mut buf) {
        if let Some(Packet::Retry(r)) = wire::parse(&buf[..n]) {
            cookie = Some(r.cookie);
        }
    }
    let mut with = dg.clone();
    wire::attach_cookie(&mut with, &cookie.expect("an over-budget sender is sent a cookie"));
    let before3 = sim.nodes[target].rt.node.stats().handshakes_processed;
    for _ in 0..100 {
        sim.net.inject(atk_addr, to, &with);
    }
    sim.settle();
    let processed3 = sim.nodes[target].rt.node.stats().handshakes_processed - before3;
    assert!(processed3 <= cfg.per_ip_burst as u64, "one address got {processed3} handshakes processed in an instant");

    // 4. A sustained flood: 20 spoofed initiations every 10 ms (20 times the free budget) for 6 s, plus one
    //    address that answers cookies. A legitimate peer starts joining halfway through. Work stays within the
    //    budget plus the per-address allowance, and the legitimate peer still gets through.
    let t0 = sim.nodes[target].rt.node.stats().handshakes_processed;
    let list = sim.list(1, 3, &[]);
    let mut k = 0u32;
    for step in 0..600u32 {
        if step == 300 {
            sim.restart(1, &list);
            sim.send(1, 0, b"let me in");
        }
        for _ in 0..20 {
            let src = SocketAddr::from(([198, 51, (k / 250 % 200) as u8, (k % 250) as u8 + 1], 40_000));
            sim.net.inject(src, to, &dg);
            k += 1;
        }
        if step % 10 == 0 {
            atk.send_to(&dg, to).unwrap();
        }
        sim.run_for(Duration::from_millis(10));
        while let Ok((n, _)) = atk.recv_from(&mut buf) {
            if let Some(Packet::Retry(r)) = wire::parse(&buf[..n]) {
                let mut again = dg.clone();
                wire::attach_cookie(&mut again, &r.cookie);
                atk.send_to(&again, to).unwrap();
            }
        }
    }
    let over_6s = sim.nodes[target].rt.node.stats().handshakes_processed - t0;
    let allowed = u64::from(cfg.handshake_budget) * 6 + u64::from(cfg.handshake_budget / 4) + 2 * 6 + 4;
    assert!(over_6s <= allowed, "{over_6s} initiations processed in 6 s, the allowance is {allowed}");
    assert!(over_6s > 0, "the legitimate peer was processed too");
    assert!(sim.received(0).iter().any(|(_, p)| p == b"let me in"), "a legitimate peer's packet got through the flood");

    // 5. While all this happened, a legitimate member that lost its state could still join.
    let list = sim.list(1, 3, &[]);
    sim.restart(1, &list);
    let t = run_until(&mut sim, 10 * S, |s| s.connected(0, 1));
    assert!(t.is_some(), "a legitimate peer must get through a flood");
}

#[test]
fn replayed_handshake_is_refused() {
    let mut sim = Sim::new(2, fast(), 31);
    sim.net.record();
    sim.run_for(3 * S);
    let init = sim
        .net
        .recorded()
        .into_iter()
        .find(|(_, _, d)| d.first() == Some(&wire::T_INIT))
        .expect("a handshake was sent");
    let (from, to, dg) = init;
    sim.run_for(Duration::from_secs(1));
    let before = sim.nodes.iter().find(|n| n.endpoint == to).unwrap().rt.node.stats().clone();
    sim.net.inject(from, to, &dg);
    sim.run_for(S);
    let after = sim.nodes.iter().find(|n| n.endpoint == to).unwrap().rt.node.stats().clone();
    assert_eq!(after.handshakes_accepted, before.handshakes_accepted);
    assert_eq!(after.drop_replayed_handshake, before.drop_replayed_handshake + 1);
}

#[test]
fn clock_jumps_do_not_break_sessions() {
    // Forward by an hour (a laptop waking up): every session has expired, the mesh must re-form.
    let mut sim = mesh(3, 17);
    sim.clock.advance(Duration::from_secs(3600));
    sim.run_for(30 * S);
    assert!((0..3).all(|a| (0..3).all(|b| a == b || sim.connected(a, b))), "re-formed after a one-hour jump");
    sim.send(0, 2, b"after the jump");
    sim.run_for(S);
    assert_eq!(sim.received(2), vec![(Sim::addr_of(0), b"after the jump".to_vec())]);

    // The wall clock steps back ten minutes while the monotonic clock runs on: rekeying must still work,
    // because handshake timestamps never decrease.
    let started: Vec<u64> = sim
        .nodes
        .iter()
        .map(|n| n.rt.node.stats().handshakes_completed + n.rt.node.stats().handshakes_accepted)
        .collect();
    sim.clock.jump_wall(-600_000);
    sim.run_for(100 * S);
    for (i, n) in sim.nodes.iter().enumerate() {
        let s = n.rt.node.stats();
        assert!(
            s.handshakes_completed + s.handshakes_accepted > started[i],
            "node {i} rekeyed after the wall clock stepped back"
        );
    }
    assert!((0..3).all(|a| (0..3).all(|b| a == b || sim.connected(a, b))));

    // And forward a year, then back to normal.
    sim.clock.jump_wall(365 * 24 * 3600 * 1000);
    sim.run_for(60 * S);
    sim.clock.jump_wall(-365 * 24 * 3600 * 1000);
    sim.run_for(100 * S);
    assert!((0..3).all(|a| (0..3).all(|b| a == b || sim.connected(a, b))));
    sim.send(1, 0, b"still here");
    sim.run_for(S);
    assert_eq!(sim.received(0), vec![(Sim::addr_of(1), b"still here".to_vec())]);
}

#[test]
fn a_monotonic_clock_going_backwards_is_survived() {
    let mut sim = mesh(2, 19);
    let now = sim.clock.now();
    sim.clock.force_mono(crate::time::Time::from_micros(now.as_micros() / 2));
    sim.send(0, 1, b"during");
    sim.run_for(Duration::from_millis(50));
    sim.clock.force_mono(now);
    sim.run_for(30 * S);
    assert!(sim.connected(0, 1));
    sim.send(0, 1, b"after");
    sim.run_for(S);
    let got = sim.received(1);
    assert!(got.iter().any(|(_, p)| p == b"after"));
}

#[test]
fn restarted_node_is_noticed_and_reconnected() {
    let mut sim = mesh(3, 23);
    let list = sim.list(1, 3, &[]);
    sim.restart(1, &list);
    let t = run_until(&mut sim, 30 * S, |s| s.connected(0, 1) && s.connected(1, 2));
    assert!(t.is_some(), "recovered after a restart that lost all session state");
    sim.send(0, 1, b"hi");
    sim.send(2, 1, b"hi");
    sim.run_for(S);
    assert_eq!(sim.received(1).len(), 2);
}

#[test]
fn peer_roams_only_after_an_authenticated_packet() {
    let mut sim = mesh(2, 29);
    sim.net.record();
    sim.run_for(5 * S);
    let a0 = sim.nodes[0].endpoint;
    let peer_endpoint = |sim: &Sim| {
        let snap = sim.nodes[0].rt.node.snapshot(sim.clock.read());
        snap.peers[0].endpoint.clone().unwrap()
    };
    assert_eq!(peer_endpoint(&sim), sim.nodes[1].endpoint.to_string());

    // A captured, valid datagram replayed from somewhere else does not move the peer.
    let (_, _, captured) =
        sim.net.recorded().into_iter().find(|(f, _, d)| *f == sim.nodes[1].endpoint && d[0] == wire::T_DATA).unwrap();
    let elsewhere: SocketAddr = "203.0.113.66:6666".parse().unwrap();
    sim.net.inject(elsewhere, a0, &captured);
    // So does garbage.
    sim.net.inject(elsewhere, a0, &[wire::T_DATA; 64]);
    sim.run_for(Duration::from_millis(100));
    assert_eq!(peer_endpoint(&sim), sim.nodes[1].endpoint.to_string());
    assert!(sim.nodes[0].rt.node.stats().drop_replay >= 1);

    // Node 1 moves to a new address. Its next authenticated packet from there moves the peer entry.
    let new_addr: SocketAddr = "192.0.2.77:40000".parse().unwrap();
    sim.nodes[1].rt.transport = sim.net.attach(new_addr);
    sim.nodes[1].endpoint = new_addr;
    sim.run_for(12 * S);
    assert_eq!(peer_endpoint(&sim), new_addr.to_string());
    assert!(sim.nodes[0].rt.node.stats().roams >= 1);
    sim.send(0, 1, b"found you");
    sim.run_for(S);
    assert_eq!(sim.received(1), vec![(Sim::addr_of(0), b"found you".to_vec())]);
}

#[test]
fn new_member_added_by_giving_one_node_a_file() {
    let mut sim = Sim::empty(fast(), 41);
    let v1 = sim.list(1, 4, &[4]);
    let v2 = sim.list(2, 5, &[]);
    for i in 0..4 {
        sim.spawn(i, &v1);
    }
    sim.spawn(4, &v2);
    sim.run_for(5 * S);
    assert!(!sim.connected(0, 4), "not yet a member as far as the others know");
    sim.nodes[2].rt.offer_list(v2.as_bytes()).unwrap();
    let t = run_until(&mut sim, 20 * S, |s| (0..5).all(|a| (0..5).all(|b| a == b || s.connected(a, b))));
    assert!(t.is_some(), "everyone connected to the new member");
    assert!((0..5).all(|i| sim.nodes[i].rt.node.list().version() == 2));
}

#[test]
fn stale_forged_and_conflicting_lists_are_refused() {
    let mut sim = mesh(3, 43);
    let v1 = sim.list(1, 3, &[]);
    let v2 = sim.list(2, 3, &[]);
    let forged =
        crate::membership::MemberList { version: 9, ..v2.list().clone() }.sign(&crate::sim::sim_signer(999)).unwrap();
    let mut tampered = sim.list(5, 3, &[]).as_bytes().to_vec();
    tampered[40] ^= 1;
    let node = &mut sim.nodes[0].rt;
    node.offer_list(v2.as_bytes()).unwrap();
    // Older and equal versions.
    assert!(matches!(node.offer_list(v1.as_bytes()), Err(super::OfferError::Stale { have: 2, got: 1 })));
    assert!(matches!(node.offer_list(v2.as_bytes()), Err(super::OfferError::Stale { .. })));
    // Signed by someone else, or altered after signing.
    assert!(matches!(node.offer_list(forged.as_bytes()), Err(super::OfferError::Invalid(_))));
    assert!(node.offer_list(&tampered).is_err());
    assert_eq!(node.node.list().version(), 2);
    assert_eq!(node.node.stats().lists_rejected, 4);
}

#[test]
fn a_list_changing_our_own_address_is_refused() {
    let mut sim = mesh(3, 47);
    let mut l = sim.list(2, 3, &[]).list().clone();
    l.members[1].addr = std::net::Ipv4Addr::new(10, 77, 0, 99);
    let signed = l.sign(&sim.signer).unwrap();
    assert!(matches!(sim.nodes[1].rt.offer_list(signed.as_bytes()), Err(super::OfferError::OwnAddressChanged)));
    assert!(sim.nodes[0].rt.offer_list(signed.as_bytes()).is_ok(), "other nodes follow the change");
    sim.run_for(5 * S);
    assert_eq!(
        sim.nodes[1].rt.node.list().version(),
        1,
        "the node whose address changed keeps its list until restarted"
    );
}

#[test]
fn malicious_member_cannot_push_a_bad_list() {
    let mut sim = mesh(3, 53);
    let now = sim.clock.now();
    let key = sim.nodes[1].key;
    let pid = sim.nodes[0].rt.node.by_key[&key];
    let forged = crate::membership::MemberList { version: 50, ..sim.list(2, 3, &[]).list().clone() }
        .sign(&crate::sim::sim_signer(1234))
        .unwrap();
    let rt = &mut sim.nodes[0].rt;
    let mut out = Output::new();
    for (i, chunk) in forged.as_bytes().chunks(super::CHUNK).enumerate() {
        let mut body = Vec::new();
        super::frame::encode_list_chunk(&mut body, 50, forged.as_bytes().len() as u32, i as u16, chunk);
        assert!(rt.node.send_plain(now, pid, &body, &mut out));
    }
    for (addr, d) in out.datagrams() {
        rt.transport.send_to(d, addr).unwrap();
    }
    sim.run_for(2 * S);
    assert_eq!(sim.nodes[1].rt.node.list().version(), 1);
    assert_eq!(sim.nodes[1].rt.node.stats().lists_rejected, 1);
    assert_eq!(sim.nodes[1].rt.node.peer_count(), 2);
}

#[test]
fn unreachable_peers_are_bounded_in_effort_and_memory() {
    let cfg = fast();
    let mut sim = Sim::new(2, cfg.clone(), 59);
    sim.net.block(sim.nodes[0].endpoint, sim.nodes[1].endpoint);
    sim.net.block(sim.nodes[1].endpoint, sim.nodes[0].endpoint);
    for _ in 0..1_000 {
        sim.send(0, 1, &[1; 100]);
        sim.send(1, 0, &[1; 100]);
    }
    sim.run_for(Duration::from_millis(1));
    let st = sim.nodes[0].rt.node.stats().clone();
    assert_eq!(st.drop_queue, 1_000 - cfg.queue_packets as u64, "queue is bounded at {}", cfg.queue_packets);
    sim.run_for(120 * S);
    for n in &sim.nodes {
        let started = n.rt.node.stats().handshakes_started;
        // Backoff 0.5, 1, 2, 4, 4, ... until the 20 s give-up, then one more run after 10 s, and so on.
        assert!(started <= 40, "{started} handshakes in 120 s");
        let snap = n.rt.node.snapshot(sim.clock.read());
        assert!(matches!(snap.peers[0].state, PeerState::Unreachable | PeerState::Handshaking));
    }
    // The path heals: both ends find each other again without operator action.
    sim.net.unblock_all();
    let t = run_until(&mut sim, 60 * S, |s| s.connected(0, 1));
    assert!(t.is_some(), "recovered once the path came back");
}

#[test]
fn counters_never_hide_a_drop() {
    // Garbage straight at a live node: nothing is delivered, nothing panics, every datagram is counted.
    let mut sim = mesh(2, 61);
    let mut rng = StdRng::seed_from_u64(1);
    let before = sim.nodes[0].rt.node.stats().clone();
    for i in 0..2_000 {
        let len = [0usize, 1, 5, 13, 29, 37, 89, 141, 142, 1500, 4000][i % 11];
        let mut d = vec![0u8; len];
        rng.fill(&mut d[..]);
        if let Some(t) = d.first_mut() {
            *t = (i % 6) as u8;
        }
        sim.net.inject("203.0.113.1:1".parse().unwrap(), sim.nodes[0].endpoint, &d);
    }
    sim.run_for(S);
    assert!(sim.received(0).is_empty());
    assert!(sim.connected(0, 1));
    let after = sim.nodes[0].rt.node.stats().clone();
    let counted = (after.drop_malformed - before.drop_malformed)
        + (after.drop_bad_mac1 - before.drop_bad_mac1)
        + (after.drop_unknown_session - before.drop_unknown_session)
        + (after.drop_bad_retry - before.drop_bad_retry)
        + (after.drop_decrypt - before.drop_decrypt);
    assert_eq!(counted, 2_000, "every hostile datagram is accounted for");
}

mod props {
    use super::*;

    /// Every delivered packet is one that was sent, unaltered, from the right sender, and at most once.
    fn integrity(seed: u64, intensity: f64, packets: usize) -> Result<(), TestCaseError> {
        let mut sim = Sim::new(3, fast(), seed);
        sim.net.set_faults(Faults::hostile(intensity));
        let mut rng = StdRng::seed_from_u64(seed ^ 0xabc);
        let mut sent: Vec<(usize, usize, Vec<u8>)> = Vec::new();
        for k in 0..packets {
            let from = rng.random_range(0..3usize);
            let to = (from + rng.random_range(1..3usize)) % 3;
            let mut payload = (k as u32).to_be_bytes().to_vec();
            let extra = rng.random_range(0..200usize);
            payload.extend((0..extra).map(|_| rng.random::<u8>()));
            sim.send(from, to, &payload);
            sent.push((from, to, payload));
            sim.run_for(Duration::from_millis(rng.random_range(0..400)));
        }
        sim.run_for(30 * S);
        let mut seen = HashSet::new();
        for node in 0..3 {
            for (src, payload) in sim.received(node) {
                let id = u32::from_be_bytes(payload[..4].try_into().unwrap()) as usize;
                let (from, to, want) = &sent[id];
                prop_assert_eq!(*to, node, "delivered to the wrong node");
                prop_assert_eq!(src, Sim::addr_of(*from), "wrong source");
                prop_assert_eq!(&payload, want, "payload altered");
                prop_assert!(seen.insert(id), "packet {} delivered twice", id);
            }
        }
        Ok(())
    }

    /// After heavy faults and a long blackout, the mesh recovers and delivers new traffic exactly once.
    fn recovery(seed: u64, intensity: f64, blackout: u64) -> Result<(), TestCaseError> {
        let mut sim = Sim::new(3, fast(), seed);
        sim.net.set_faults(Faults::hostile(intensity));
        for k in 0..40u32 {
            sim.send((k % 3) as usize, ((k + 1) % 3) as usize, &k.to_be_bytes());
            sim.run_for(Duration::from_millis(700));
        }
        for a in 0..3 {
            for b in 0..3 {
                sim.net.block(Sim::endpoint_of(a), Sim::endpoint_of(b));
            }
        }
        sim.run_for(Duration::from_secs(blackout));
        sim.net.unblock_all();
        sim.net.set_faults(Faults::clean());
        for n in 0..3 {
            let _ = sim.received(n);
        }
        sim.run_for(60 * S);
        for a in 0..3 {
            for b in 0..3 {
                prop_assert!(a == b || sim.connected(a, b), "{} and {} did not reconnect", a, b);
            }
        }
        sim.send(0, 2, b"after");
        sim.send(2, 1, b"after");
        sim.run_for(3 * S);
        prop_assert_eq!(sim.received(2).iter().filter(|(_, p)| p == b"after").count(), 1);
        prop_assert_eq!(sim.received(1).iter().filter(|(_, p)| p == b"after").count(), 1);
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn nothing_is_delivered_twice_or_altered(seed in any::<u64>(), intensity in 0.0f64..1.0, packets in 20usize..120) {
            integrity(seed, intensity, packets)?;
        }

        #[test]
        fn sessions_recover_after_faults_and_blackouts(seed in any::<u64>(), intensity in 0.0f64..1.0, blackout in 0u64..300) {
            recovery(seed, intensity, blackout)?;
        }
    }

    #[test]
    fn replayed_and_duplicated_datagrams_are_never_delivered_twice() {
        // Every datagram duplicated, every datagram replayed up to a minute later.
        let mut sim = mesh(2, 71);
        sim.net.set_faults(Faults { duplicate: 1.0, replay: 1.0, ..Faults::clean() });
        let mut want = HashMap::new();
        for k in 0u32..300 {
            sim.send(0, 1, &k.to_be_bytes());
            want.insert(k, 0);
            sim.run_for(Duration::from_millis(50));
        }
        sim.run_for(120 * S);
        for (_, p) in sim.received(1) {
            *want.get_mut(&u32::from_be_bytes(p[..4].try_into().unwrap())).unwrap() += 1;
        }
        assert!(want.values().all(|&n| n == 1), "each packet exactly once");
        assert!(sim.nodes[1].rt.node.stats().drop_replay >= 300, "the duplicates were seen and refused");
    }
}

/// Which endpoint a packet for `dst` is headed to, seen from a node that has only read the lists it is given.
mod addresses {
    use super::*;
    use crate::node::{Node, build_ipv4_udp};
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 77, 0, last)
    }

    /// Adopts `v1`, then `v2`, as node 0, and checks that every member of `v2` is routed by its own address.
    fn check(sim: &Sim, v1: &[(usize, Ipv4Addr)], v2: &[(usize, Ipv4Addr)]) {
        let mut node =
            Node::new(fast(), sim.secret(0), sim.network, &sim.list_with(1, v1), sim.clock.read(), [3; 32]).unwrap();
        let mut out = Output::new();
        node.offer_list(sim.clock.read(), sim.list_with(2, v2).as_bytes(), &mut out).unwrap();
        let mine = v2.iter().find(|(i, _)| *i == 0).unwrap().1;
        for &(i, addr) in v2.iter().filter(|(i, _)| *i != 0) {
            let mut out = Output::new();
            node.handle_packet(sim.clock.read(), &build_ipv4_udp(mine, addr, 1, 2, b"x"), &mut out);
            let to: Vec<_> = out.datagrams().map(|(to, _)| to).collect();
            assert_eq!(to, vec![Sim::endpoint_of(i)], "a packet for {addr} must start a handshake with member {i}");
        }
        assert_eq!(node.stats().drop_no_route, 0, "no member's address is missing from the routing table");
        assert_eq!(node.by_addr.len(), v2.len() - 1);
    }

    #[test]
    fn a_new_member_takes_an_address_freed_by_a_member_listed_after_it() {
        // n01 is new and sorts before n02, which moves away from .3 in the same list.
        let sim = Sim::new(4, fast(), 1);
        check(&sim, &[(0, ip(1)), (2, ip(3))], &[(0, ip(1)), (1, ip(3)), (2, ip(13))]);
    }

    #[test]
    fn a_new_member_takes_an_address_freed_by_a_member_listed_before_it() {
        let sim = Sim::new(4, fast(), 1);
        check(&sim, &[(0, ip(1)), (2, ip(3))], &[(0, ip(1)), (2, ip(13)), (3, ip(3))]);
    }

    #[test]
    fn two_members_can_swap_addresses() {
        let sim = Sim::new(4, fast(), 1);
        check(&sim, &[(0, ip(1)), (1, ip(2)), (2, ip(3))], &[(0, ip(1)), (1, ip(3)), (2, ip(2))]);
    }

    #[test]
    fn a_removed_member_frees_its_address_for_a_new_one() {
        let sim = Sim::new(4, fast(), 1);
        check(&sim, &[(0, ip(1)), (1, ip(2)), (2, ip(3))], &[(0, ip(1)), (2, ip(3)), (3, ip(2))]);
    }
}

#[test]
fn a_forged_response_does_not_spoil_the_handshake() {
    let sim = Sim::new(2, fast(), 7);
    let list = sim.list(1, 2, &[]);
    let now = sim.clock.read();
    let mk =
        |i: usize| crate::node::Node::new(fast(), sim.secret(i), sim.network, &list, now, [i as u8 + 1; 32]).unwrap();
    let (mut a, mut b) = (mk(0), mk(1));
    let (ea, eb) = (Sim::endpoint_of(0), Sim::endpoint_of(1));

    // a starts a handshake towards b by having a packet to send.
    let mut out = Output::new();
    a.handle_packet(now, &crate::node::build_ipv4_udp(Sim::addr_of(0), Sim::addr_of(1), 1, 2, b"hi"), &mut out);
    let init: Vec<u8> = out.datagrams().map(|(_, d)| d.to_vec()).next().expect("an initiation");
    let a_index = u32::from_be_bytes(init[1..5].try_into().unwrap());

    // b answers it.
    let mut out = Output::new();
    b.handle_datagram(now, ea, &init, &mut out);
    let genuine: Vec<u8> = out.datagrams().map(|(_, d)| d.to_vec()).next().expect("a response");

    // A forger who saw the initiation can build a response a accepts as plausible: the receiver index is on the
    // path and mac1 needs only a's public key. It arrives first.
    let mut forged = Vec::new();
    crate::wire::encode_resp(&mut forged, 99, a_index, &[0x5a; 48], a.public());
    for _ in 0..3 {
        let mut out = Output::new();
        a.handle_datagram(now, eb, &forged, &mut out);
        assert_eq!(out.datagrams().count(), 0, "a forged response gets no answer");
    }
    assert_eq!(a.stats().drop_handshake_failed, 3);
    assert_eq!(a.stats().handshakes_completed, 0);

    let mut out = Output::new();
    a.handle_datagram(now, eb, &genuine, &mut out);
    assert_eq!(a.stats().handshakes_completed, 1, "the genuine response still completes the handshake");
    assert_eq!(a.stats().handshakes_started, 1, "and no second handshake was needed");
}
