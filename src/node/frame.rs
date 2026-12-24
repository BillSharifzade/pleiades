//! What travels inside an encrypted data packet, and the IPv4 header checks.
//!
//! A decrypted payload is empty (a keepalive) or starts with a kind byte. The
//! payload is padded with zeros to a multiple of 16 bytes, so every frame
//! either carries its own length (IPv4 total length) or has a fixed layout.

use std::net::Ipv4Addr;

/// An IPv4 packet for the device.
pub(crate) const K_IP: u8 = 1;
/// A latency probe.
pub(crate) const K_PING: u8 = 2;
/// The answer to a probe.
pub(crate) const K_PONG: u8 = 3;
/// One chunk of a member list.
pub(crate) const K_LIST: u8 = 4;
/// A peer's view of its own links.
pub(crate) const K_REPORT: u8 = 5;

/// Bytes of list data per chunk.
pub(crate) const CHUNK: usize = 1000;

/// A parsed frame.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame<'a> {
    Keepalive,
    Ip(&'a [u8]),
    Ping { id: u32, version: u64 },
    Pong { id: u32, version: u64 },
    List { version: u64, total: u32, index: u16, data: &'a [u8] },
    Report(&'a [u8]),
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk::<4>()?))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(*b.get(at..)?.first_chunk::<8>()?))
}

/// Parses a decrypted payload. `None` means malformed.
pub(crate) fn parse(plain: &[u8]) -> Option<Frame<'_>> {
    let (&kind, body) = match plain.split_first() {
        None => return Some(Frame::Keepalive),
        Some(x) => x,
    };
    match kind {
        K_IP => {
            let h = ipv4(body)?;
            Some(Frame::Ip(body.get(..h.len)?))
        }
        K_PING | K_PONG => {
            let (id, version) = (be32(body, 0)?, be64(body, 4)?);
            Some(if kind == K_PING { Frame::Ping { id, version } } else { Frame::Pong { id, version } })
        }
        K_LIST => {
            let version = be64(body, 0)?;
            let total = be32(body, 8)?;
            let index = u16::from_be_bytes(*body.get(12..)?.first_chunk::<2>()?);
            let rest = body.get(14..)?;
            // Zero padding follows the data; the expected length is fixed by `total` and `index`.
            let start = usize::from(index) * CHUNK;
            let want = usize::try_from(total).ok()?.checked_sub(start)?.min(CHUNK);
            Some(Frame::List { version, total, index, data: rest.get(..want)? })
        }
        K_REPORT => Some(Frame::Report(body)),
        _ => None,
    }
}

/// Appends a ping or pong body.
pub(crate) fn encode_ping(out: &mut Vec<u8>, kind: u8, id: u32, version: u64) {
    out.push(kind);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&version.to_be_bytes());
}

/// Appends a list chunk body.
pub(crate) fn encode_list_chunk(out: &mut Vec<u8>, version: u64, total: u32, index: u16, data: &[u8]) {
    out.push(K_LIST);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(data);
}

/// The fields of an IPv4 header the protocol cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv4 {
    pub(crate) src: Ipv4Addr,
    pub(crate) dst: Ipv4Addr,
    /// The header's total length, already checked against the buffer.
    pub(crate) len: usize,
}

/// Validates the start of an IPv4 packet and extracts addresses and length.
pub(crate) fn ipv4(pkt: &[u8]) -> Option<Ipv4> {
    let first = *pkt.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 15) * 4;
    let len = usize::from(u16::from_be_bytes(*pkt.get(2..)?.first_chunk::<2>()?));
    if ihl < 20 || len < ihl || len > pkt.len() {
        return None;
    }
    let src = Ipv4Addr::from(*pkt.get(12..)?.first_chunk::<4>()?);
    let dst = Ipv4Addr::from(*pkt.get(16..)?.first_chunk::<4>()?);
    Some(Ipv4 { src, dst, len })
}

/// Builds a minimal IPv4/UDP packet. Used by tests and examples.
pub fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let mut sum: u32 = 0;
    for pair in p.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([pair.first().copied().unwrap_or(0), pair.get(1).copied().unwrap_or(0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if let Some(slot) = p.get_mut(10..12) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap_or(u16::MAX).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn ipv4_header_checks() {
        let a = Ipv4Addr::new(10, 0, 0, 1);
        let b = Ipv4Addr::new(10, 0, 0, 2);
        let p = build_ipv4_udp(a, b, 1, 2, b"hi");
        assert_eq!(ipv4(&p), Some(Ipv4 { src: a, dst: b, len: 30 }));
        assert!(ipv4(&p[..29]).is_none(), "total length beyond buffer");
        let mut padded = p.clone();
        padded.extend_from_slice(&[0; 9]);
        assert_eq!(ipv4(&padded).map(|h| h.len), Some(30));
        let mut v6 = p.clone();
        v6[0] = 0x65;
        assert!(ipv4(&v6).is_none());
        let mut short_ihl = p.clone();
        short_ihl[0] = 0x44;
        assert!(ipv4(&short_ihl).is_none());
        let mut tiny_len = p;
        tiny_len[3] = 10;
        assert!(ipv4(&tiny_len).is_none());
        assert!(ipv4(&[]).is_none());
    }

    #[test]
    fn frames_round_trip() {
        let mut b = Vec::new();
        encode_ping(&mut b, K_PING, 7, 99);
        assert_eq!(parse(&b), Some(Frame::Ping { id: 7, version: 99 }));
        b[0] = K_PONG;
        assert_eq!(parse(&b), Some(Frame::Pong { id: 7, version: 99 }));
        assert_eq!(parse(&[]), Some(Frame::Keepalive));
        assert_eq!(parse(&[200, 1, 2]), None);

        let mut c = Vec::new();
        encode_list_chunk(&mut c, 5, 1500, 1, &[9; 500]);
        c.extend_from_slice(&[0; 11]);
        assert_eq!(parse(&c), Some(Frame::List { version: 5, total: 1500, index: 1, data: &[9; 500] }));
        let mut c = Vec::new();
        encode_list_chunk(&mut c, 5, 1500, 1, &[9; 499]);
        assert_eq!(parse(&c), None, "short chunk");
        let mut c = Vec::new();
        encode_list_chunk(&mut c, 5, 1500, 2, &[]);
        assert_eq!(parse(&c), None, "index beyond total");
    }

    proptest! {
        #[test]
        fn parse_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..1600)) {
            let _ = parse(&bytes);
            let _ = ipv4(&bytes);
        }
    }
}
