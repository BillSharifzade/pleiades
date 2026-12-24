//! Pleiades: a small encrypted mesh network.
//!
//! Machines that share a signed member list get private addresses and talk to
//! each other directly over UDP. Sessions are Noise IK (X25519,
//! ChaCha20-Poly1305, BLAKE2s) through the `snow` crate.
//!
//! The crate is built around a protocol core, [`node::Node`], that performs no
//! I/O. [`io::Runtime`] joins it to a [`io::Device`] and a [`io::Transport`];
//! the daemon plugs in a TUN interface and a UDP socket, and [`sim`] plugs in an
//! in-memory network with a fake clock.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        clippy::assert_is_empty,
        clippy::needless_range_loop
    )
)]

pub mod cli;
pub mod config;
pub mod daemon;
pub mod error;
pub mod io;
pub mod keys;
pub mod log;
pub mod membership;
pub mod node;
pub mod noise;
pub mod render;
pub mod replay;
pub mod sim;
pub mod snapshot;
pub mod time;
pub mod web;
pub mod wire;
