//! The terminal view of a [`Snapshot`]: a quiet table with thin rules and one accent colour.

use std::fmt::Write as _;

use crate::snapshot::{PeerInfo, PeerState, Snapshot};

const ACCENT: &str = "\x1b[38;2;159;211;255m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

/// Formats a byte count with a binary-ish unit, one decimal.
#[allow(clippy::cast_precision_loss, reason = "display only")]
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS.get(u).copied().unwrap_or("B")) }
}

/// Formats milliseconds as `1h02m`, `3m07s` or `12s`.
pub fn duration(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

fn state_word(s: PeerState) -> &'static str {
    match s {
        PeerState::Connected => "connected",
        PeerState::Handshaking => "handshaking",
        PeerState::Idle => "idle",
        PeerState::Unreachable => "unreachable",
    }
}

fn rtt(p: &PeerInfo) -> String {
    p.rtt_ms.map_or_else(|| "-".into(), |r| if r < 10.0 { format!("{r:.2} ms") } else { format!("{r:.1} ms") })
}

/// Renders the snapshot. With `color`, uses ANSI escapes.
pub fn table(s: &Snapshot, color: bool) -> String {
    let (acc, dim, rst) = if color { (ACCENT, DIM, RESET) } else { ("", "", "") };
    let mut o = String::new();
    let n = &s.node;
    let _ = writeln!(
        o,
        "{acc}pleiades{rst}  {}  {dim}·{rst}  {} on {}  {dim}·{rst}  list v{}  {dim}·{rst}  up {}",
        n.network,
        n.addr,
        n.subnet,
        n.list_version,
        duration(n.uptime_ms)
    );
    let _ = writeln!(o, "{dim}{} {}{rst}", n.name, n.key.get(..16).unwrap_or(&n.key));
    if n.evicted {
        let _ = writeln!(o, "\nthis node has been removed from the network");
    }
    let _ = writeln!(o);
    let w = s.peers.iter().map(|p| p.name.len()).max().unwrap_or(4).max(4);
    let _ = writeln!(
        o,
        "  {dim}{:<w$}  {:<14} {:<12} {:>10} {:>10} {:>10}  endpoint{rst}",
        "name", "address", "state", "rtt", "sent", "received"
    );
    let rule = "─".repeat(w + 14 + 12 + 10 * 3 + 9 + 14);
    let _ = writeln!(o, "  {dim}{rule}{rst}");
    for p in &s.peers {
        let mark = if p.state == PeerState::Connected { acc } else { dim };
        let _ = writeln!(
            o,
            "  {:<w$}  {:<14} {mark}{:<12}{rst} {:>10} {:>10} {:>10}  {}",
            p.name,
            p.addr,
            state_word(p.state),
            rtt(p),
            bytes(p.tx_bytes),
            bytes(p.rx_bytes),
            p.endpoint.as_deref().unwrap_or("-"),
        );
    }
    if s.peers.is_empty() {
        let _ = writeln!(o, "  {dim}no other members{rst}");
    }
    let st = &s.stats;
    let drops = st.drop_malformed
        + st.drop_bad_mac1
        + st.drop_rate_limited
        + st.drop_handshake_failed
        + st.drop_unknown_member
        + st.drop_replayed_handshake
        + st.drop_bad_retry
        + st.drop_unknown_session
        + st.drop_expired_session
        + st.drop_replay
        + st.drop_decrypt
        + st.drop_spoofed_source
        + st.drop_wrong_destination
        + st.drop_bad_frame;
    let _ = writeln!(
        o,
        "\n{dim}{} packets out · {} in · {} handshakes · {} refused datagrams · {} sessions wiped{rst}",
        st.tx_packets,
        st.rx_packets,
        st.handshakes_started + st.handshakes_accepted,
        drops,
        st.sessions_wiped
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{NodeInfo, Stats};

    fn peer(name: &str, state: PeerState, rtt: Option<f64>) -> PeerInfo {
        PeerInfo {
            name: name.into(),
            key: "ab".repeat(32),
            addr: "10.77.0.2".into(),
            endpoint: Some("203.0.113.5:51820".into()),
            state,
            rtt_ms: rtt,
            rtt_last_ms: rtt,
            pings_sent: 1,
            pongs_received: 1,
            tx_bytes: 1_234_567,
            rx_bytes: 12,
            tx_bps: 0,
            rx_bps: 0,
            tx_packets: 1,
            rx_packets: 1,
            last_rx_ms: Some(1),
            session_age_ms: Some(1),
            sessions: 1,
            handshake_ms: None,
            list_version: 1,
            links: vec![],
        }
    }

    fn snap() -> Snapshot {
        Snapshot {
            node: NodeInfo {
                name: "alice".into(),
                key: "cd".repeat(32),
                addr: "10.77.0.1".into(),
                network: "lab".into(),
                subnet: "10.77.0.0/24".into(),
                list_version: 3,
                evicted: false,
                uptime_ms: 125_000,
            },
            peers: vec![peer("bob", PeerState::Connected, Some(0.412)), peer("carol", PeerState::Unreachable, None)],
            stats: Stats::default(),
        }
    }

    #[test]
    fn units() {
        assert_eq!(bytes(12), "12 B");
        assert_eq!(bytes(1_234_567), "1.2 MB");
        assert_eq!(duration(5_000), "5s");
        assert_eq!(duration(125_000), "2m05s");
        assert_eq!(duration(7_380_000), "2h03m");
    }

    #[test]
    fn plain_table_has_no_escapes_and_lists_every_peer() {
        let t = table(&snap(), false);
        assert!(!t.contains('\x1b'));
        for needle in ["bob", "carol", "connected", "unreachable", "0.41 ms", "1.2 MB", "list v3", "up 2m05s"] {
            assert!(t.contains(needle), "missing {needle} in\n{t}");
        }
    }

    #[test]
    fn coloured_table_uses_the_accent_only_for_connected_peers() {
        let t = table(&snap(), true);
        assert!(t.contains("\x1b[38;2;159;211;255m"));
        assert!(t.contains(&format!("{ACCENT}connected   {RESET}")));
        assert!(!t.contains(&format!("{ACCENT}unreachable")));
    }
}
