//! Counters and the read-only view of a node that the status commands and the web page use.

use serde::{Deserialize, Serialize};

/// Everything a node counts. Dropped packets are counted by reason; none is silent.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Stats {
    /// Inner packets sent to peers.
    pub tx_packets: u64,
    /// Inner packets delivered to the device.
    pub rx_packets: u64,
    /// Handshake initiations sent.
    pub handshakes_started: u64,
    /// Handshakes finished as initiator.
    pub handshakes_completed: u64,
    /// Initiations that reached the Diffie-Hellman step. This is the expensive work the limits bound.
    pub handshakes_processed: u64,
    /// Initiations answered with a response.
    pub handshakes_accepted: u64,
    /// Cookie retries we sent instead of working.
    pub retries_sent: u64,
    /// Datagrams that were not valid protocol messages.
    pub drop_malformed: u64,
    /// Handshake messages with a wrong `mac1`.
    pub drop_bad_mac1: u64,
    /// Initiations over the limits (per-address or global).
    pub drop_rate_limited: u64,
    /// Handshakes whose Noise processing failed.
    pub drop_handshake_failed: u64,
    /// Handshakes from keys that are not members.
    pub drop_unknown_member: u64,
    /// Initiations with an old timestamp, or too soon after the last.
    pub drop_replayed_handshake: u64,
    /// Cookie replies that do not answer one of our handshakes or fail their tag.
    pub drop_bad_retry: u64,
    /// Data for a session we do not have.
    pub drop_unknown_session: u64,
    /// Data for a session past its lifetime.
    pub drop_expired_session: u64,
    /// Data whose counter was already seen or is too old.
    pub drop_replay: u64,
    /// Data that failed authentication.
    pub drop_decrypt: u64,
    /// Authenticated packets whose source address does not belong to the sending key.
    pub drop_spoofed_source: u64,
    /// Authenticated packets not addressed to us.
    pub drop_wrong_destination: u64,
    /// Authenticated frames that were malformed.
    pub drop_bad_frame: u64,
    /// Packets from the private interface that are not IPv4 (IPv6 is not carried).
    pub drop_not_ipv4: u64,
    /// Outgoing packets with a source other than our address.
    pub drop_bad_local_source: u64,
    /// Outgoing packets for an address that is not a member.
    pub drop_no_route: u64,
    /// Packets larger than the MTU.
    pub drop_oversize: u64,
    /// Packets dropped because the handshake queue was full or the peer is unreachable.
    pub drop_queue: u64,
    /// Times a peer's endpoint changed after an authenticated packet.
    pub roams: u64,
    /// Member lists accepted.
    pub lists_accepted: u64,
    /// Member lists refused (bad signature, stale, malformed).
    pub lists_rejected: u64,
    /// Sessions destroyed and their keys wiped.
    pub sessions_wiped: u64,
}

/// Where a peer stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerState {
    /// A session works and the peer answered recently.
    Connected,
    /// A handshake is in flight.
    Handshaking,
    /// No session, nothing in flight.
    Idle,
    /// A handshake was tried and given up.
    Unreachable,
}

/// One member as this node sees it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Member name.
    pub name: String,
    /// Public key, hex.
    pub key: String,
    /// Private address.
    pub addr: String,
    /// Where datagrams go now (learned or configured).
    pub endpoint: Option<String>,
    /// Connection state.
    pub state: PeerState,
    /// Smoothed round-trip time in milliseconds.
    pub rtt_ms: Option<f64>,
    /// Round-trip time of the latest probe in milliseconds.
    pub rtt_last_ms: Option<f64>,
    /// Probes sent.
    pub pings_sent: u64,
    /// Probe answers received.
    pub pongs_received: u64,
    /// Inner bytes sent to this peer.
    pub tx_bytes: u64,
    /// Inner bytes received from this peer.
    pub rx_bytes: u64,
    /// Bytes per second sent to this peer, averaged over the last report window (about 5 s).
    pub tx_bps: u64,
    /// Bytes per second received from this peer, averaged over the last report window.
    pub rx_bps: u64,
    /// Inner packets sent.
    pub tx_packets: u64,
    /// Inner packets received.
    pub rx_packets: u64,
    /// Milliseconds since the last authenticated packet.
    pub last_rx_ms: Option<u64>,
    /// Age of the session in use, in milliseconds.
    pub session_age_ms: Option<u64>,
    /// Sessions currently held.
    pub sessions: usize,
    /// Handshake time as initiator, in milliseconds, for the latest handshake.
    pub handshake_ms: Option<f64>,
    /// The member list version this peer last announced.
    pub list_version: u64,
    /// What this peer says about its own links, if it has sent a report.
    pub links: Vec<LinkInfo>,
}

/// A link another member reported.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkInfo {
    /// The far end of the link, by member name.
    pub to: String,
    /// Round-trip time in milliseconds as the reporter measured it.
    pub rtt_ms: Option<f64>,
    /// Inner bytes per second the reporter sent over the link in its last report interval.
    pub tx_bps: u64,
    /// Inner bytes per second the reporter received over the link in its last report interval.
    pub rx_bps: u64,
}

/// The node itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Our member name.
    pub name: String,
    /// Our public key, hex.
    pub key: String,
    /// Our private address.
    pub addr: String,
    /// Network label.
    pub network: String,
    /// The private subnet.
    pub subnet: String,
    /// Version of the list in force.
    pub list_version: u64,
    /// True once a list removed us.
    pub evicted: bool,
    /// Milliseconds since the node started.
    pub uptime_ms: u64,
}

/// A consistent copy of a node's state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    /// This node.
    pub node: NodeInfo,
    /// Every other member.
    pub peers: Vec<PeerInfo>,
    /// Counters.
    pub stats: Stats,
}
