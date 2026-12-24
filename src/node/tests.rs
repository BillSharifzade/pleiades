//! Protocol tests, run on the simulated network.

use std::time::Duration;

use crate::config::Config;
use crate::sim::Sim;

#[test]
fn two_nodes_connect_and_exchange_packets() {
    let mut sim = Sim::new(2, Config::default(), 1);
    sim.send(0, 1, b"hello");
    sim.run_for(Duration::from_secs(2));
    assert_eq!(sim.received(1), vec![(Sim::addr_of(0), b"hello".to_vec())]);
    assert!(sim.connected(0, 1));
}
