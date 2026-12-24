//! The datagram formats.
//!
//! ```text
//! init   01 | sender u32 | noise msg 1 (104) | mac1 (16) | mac2 (16)        141 bytes
//! resp   02 | sender u32 | receiver u32 | noise msg 2 (48) | mac1 | mac2     89 bytes
//! data   03 | receiver u32 | counter u64 | AEAD ciphertext
//! retry  04 | receiver u32 | cookie (16) | tag (16)                          37 bytes
//! ```
//!
//! Integers are big-endian. `mac1` is a keyed BLAKE2s tag under a key derived
//! from the *receiver's* public key: it proves the sender knows who it is
//! talking to, so a node ignores everything else without doing any public-key
//! work. `mac2` is the same construction keyed with a cookie the receiver
//! handed out earlier, and is all zero when the sender has no cookie.
//!
//! Parsing never indexes: every length is checked and every failure is `None`.

use crate::keys::{PublicKey, ct_eq16, hash32, mac16};

/// Handshake initiation.
pub const T_INIT: u8 = 1;
/// Handshake response.
pub const T_RESP: u8 = 2;
/// Transport data.
pub const T_DATA: u8 = 3;
/// Stateless retry carrying a cookie.
pub const T_RETRY: u8 = 4;

/// Length of Noise IK message 1 with an 8-byte timestamp payload.
pub const NOISE_INIT_LEN: usize = 32 + 48 + 8 + 16;
/// Length of Noise IK message 2 with an empty payload.
pub const NOISE_RESP_LEN: usize = 32 + 16;
/// Total length of an initiation datagram.
pub const INIT_LEN: usize = 1 + 4 + NOISE_INIT_LEN + 32;
/// Total length of a response datagram.
pub const RESP_LEN: usize = 1 + 4 + 4 + NOISE_RESP_LEN + 32;
/// Total length of a retry datagram.
pub const RETRY_LEN: usize = 1 + 4 + 16 + 16;
/// Bytes before the ciphertext in a data datagram.
pub const DATA_HEADER: usize = 1 + 4 + 8;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;

/// A parsed initiation.
#[derive(Debug)]
pub struct Init<'a> {
    /// The sender's chosen session index.
    pub sender: u32,
    /// The Noise message.
    pub noise: &'a [u8],
    /// The `mac1` tag as received.
    pub mac1: [u8; 16],
    /// The `mac2` tag as received.
    pub mac2: [u8; 16],
    /// The bytes `mac1` covers.
    pub mac1_input: &'a [u8],
    /// The bytes `mac2` covers (everything up to `mac2`).
    pub mac2_input: &'a [u8],
}

/// A parsed response.
#[derive(Debug)]
pub struct Resp<'a> {
    /// The responder's chosen session index.
    pub sender: u32,
    /// The initiator's index, echoed back.
    pub receiver: u32,
    /// The Noise message.
    pub noise: &'a [u8],
    /// The `mac1` tag as received.
    pub mac1: [u8; 16],
    /// The bytes `mac1` covers.
    pub mac1_input: &'a [u8],
}

/// A parsed retry.
#[derive(Debug)]
pub struct Retry {
    /// The initiator's index, echoed back.
    pub receiver: u32,
    /// The cookie to present.
    pub cookie: [u8; 16],
    /// Authenticator over the cookie, bound to the initiation it answers.
    pub tag: [u8; 16],
}

/// A parsed data packet.
#[derive(Debug)]
pub struct Data<'a> {
    /// The receiver's session index.
    pub receiver: u32,
    /// The packet counter, used as the AEAD nonce.
    pub counter: u64,
    /// Ciphertext followed by the tag.
    pub ciphertext: &'a [u8],
}

/// Any datagram.
#[derive(Debug)]
pub enum Packet<'a> {
    /// See [`Init`].
    Init(Init<'a>),
    /// See [`Resp`].
    Resp(Resp<'a>),
    /// See [`Retry`].
    Retry(Retry),
    /// See [`Data`].
    Data(Data<'a>),
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk::<4>()?))
}

fn arr16_at(b: &[u8], at: usize) -> Option<[u8; 16]> {
    b.get(at..)?.first_chunk::<16>().copied()
}

/// Parses a datagram, or returns `None` if it is not well formed.
pub fn parse(d: &[u8]) -> Option<Packet<'_>> {
    match *d.first()? {
        T_INIT if d.len() == INIT_LEN => {
            let mac2_at = INIT_LEN - 16;
            Some(Packet::Init(Init {
                sender: u32_at(d, 1)?,
                noise: d.get(5..5 + NOISE_INIT_LEN)?,
                mac1: arr16_at(d, mac2_at - 16)?,
                mac2: arr16_at(d, mac2_at)?,
                mac1_input: d.get(..mac2_at - 16)?,
                mac2_input: d.get(..mac2_at)?,
            }))
        }
        T_RESP if d.len() == RESP_LEN => {
            let mac1_at = RESP_LEN - 32;
            Some(Packet::Resp(Resp {
                sender: u32_at(d, 1)?,
                receiver: u32_at(d, 5)?,
                noise: d.get(9..9 + NOISE_RESP_LEN)?,
                mac1: arr16_at(d, mac1_at)?,
                mac1_input: d.get(..mac1_at)?,
            }))
        }
        T_RETRY if d.len() == RETRY_LEN => {
            Some(Packet::Retry(Retry { receiver: u32_at(d, 1)?, cookie: arr16_at(d, 5)?, tag: arr16_at(d, 21)? }))
        }
        T_DATA if d.len() >= DATA_HEADER + TAG_LEN => Some(Packet::Data(Data {
            receiver: u32_at(d, 1)?,
            counter: u64::from_be_bytes(*d.get(5..)?.first_chunk::<8>()?),
            ciphertext: d.get(DATA_HEADER..)?,
        })),
        _ => None,
    }
}

/// Key for `mac1` tags addressed to the holder of `receiver`.
pub fn mac1_key(receiver: &PublicKey) -> [u8; 32] {
    hash32(&[b"pleiades mac1", &receiver.0])
}

fn retry_key(responder: &PublicKey) -> [u8; 32] {
    hash32(&[b"pleiades retry", &responder.0])
}

/// Appends an initiation datagram to `out` and returns its `mac1`.
pub fn encode_init(out: &mut Vec<u8>, sender: u32, noise: &[u8], responder: &PublicKey) -> [u8; 16] {
    let start = out.len();
    out.push(T_INIT);
    out.extend_from_slice(&sender.to_be_bytes());
    out.extend_from_slice(noise);
    let mac1 = mac16(&mac1_key(responder), &[out.get(start..).unwrap_or(&[])]);
    out.extend_from_slice(&mac1);
    out.extend_from_slice(&[0; 16]);
    mac1
}

/// Rewrites the `mac2` of an encoded initiation using `cookie`.
pub fn attach_cookie(init: &mut [u8], cookie: &[u8; 16]) {
    let at = init.len().saturating_sub(16);
    let mac2 = mac16(cookie, &[init.get(..at).unwrap_or(&[])]);
    if let Some(slot) = init.get_mut(at..) {
        slot.copy_from_slice(&mac2);
    }
}

/// Appends a response datagram to `out`.
pub fn encode_resp(out: &mut Vec<u8>, sender: u32, receiver: u32, noise: &[u8], initiator: &PublicKey) {
    let start = out.len();
    out.push(T_RESP);
    out.extend_from_slice(&sender.to_be_bytes());
    out.extend_from_slice(&receiver.to_be_bytes());
    out.extend_from_slice(noise);
    let mac1 = mac16(&mac1_key(initiator), &[out.get(start..).unwrap_or(&[])]);
    out.extend_from_slice(&mac1);
    out.extend_from_slice(&[0; 16]);
}

/// Appends a retry datagram answering an initiation whose `mac1` was `init_mac1`.
pub fn encode_retry(out: &mut Vec<u8>, receiver: u32, cookie: &[u8; 16], init_mac1: &[u8; 16], responder: &PublicKey) {
    out.push(T_RETRY);
    out.extend_from_slice(&receiver.to_be_bytes());
    out.extend_from_slice(cookie);
    out.extend_from_slice(&retry_tag(responder, init_mac1, receiver, cookie));
}

fn retry_tag(responder: &PublicKey, init_mac1: &[u8; 16], receiver: u32, cookie: &[u8; 16]) -> [u8; 16] {
    mac16(&retry_key(responder), &[init_mac1, &receiver.to_be_bytes(), cookie])
}

/// Checks a retry against the initiation it should answer.
pub fn retry_is_authentic(r: &Retry, responder: &PublicKey, init_mac1: &[u8; 16]) -> bool {
    ct_eq16(&r.tag, &retry_tag(responder, init_mac1, r.receiver, &r.cookie))
}

/// Checks a `mac1` over `input` addressed to `receiver`.
pub fn mac1_is_valid(receiver: &PublicKey, input: &[u8], mac1: &[u8; 16]) -> bool {
    ct_eq16(mac1, &mac16(&mac1_key(receiver), &[input]))
}

/// Checks a `mac2` over `input` against the cookie we would have issued.
pub fn mac2_is_valid(cookie: &[u8; 16], input: &[u8], mac2: &[u8; 16]) -> bool {
    *mac2 != [0; 16] && ct_eq16(mac2, &mac16(cookie, &[input]))
}

/// Appends a data header to `out`.
pub fn encode_data_header(out: &mut Vec<u8>, receiver: u32, counter: u64) {
    out.push(T_DATA);
    out.extend_from_slice(&receiver.to_be_bytes());
    out.extend_from_slice(&counter.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn pk(n: u8) -> PublicKey {
        PublicKey([n; 32])
    }

    #[test]
    fn init_round_trip_and_macs() {
        let mut buf = Vec::new();
        let noise = [5u8; NOISE_INIT_LEN];
        let mac1 = encode_init(&mut buf, 77, &noise, &pk(1));
        assert_eq!(buf.len(), INIT_LEN);
        let Some(Packet::Init(i)) = parse(&buf) else { panic!("not an init") };
        assert_eq!((i.sender, i.noise, i.mac1), (77, &noise[..], mac1));
        assert!(mac1_is_valid(&pk(1), i.mac1_input, &i.mac1));
        assert!(!mac1_is_valid(&pk(2), i.mac1_input, &i.mac1));
        assert_eq!(i.mac2, [0; 16]);
        assert!(!mac2_is_valid(&[9; 16], i.mac2_input, &i.mac2), "zero mac2 never counts as a cookie");

        attach_cookie(&mut buf, &[9; 16]);
        let Some(Packet::Init(i)) = parse(&buf) else { panic!("not an init") };
        assert!(mac2_is_valid(&[9; 16], i.mac2_input, &i.mac2));
        assert!(!mac2_is_valid(&[8; 16], i.mac2_input, &i.mac2));
        assert!(mac1_is_valid(&pk(1), i.mac1_input, &i.mac1), "mac1 does not cover mac2");
    }

    #[test]
    fn resp_and_retry_round_trip() {
        let mut buf = Vec::new();
        encode_resp(&mut buf, 1, 2, &[3u8; NOISE_RESP_LEN], &pk(4));
        assert_eq!(buf.len(), RESP_LEN);
        let Some(Packet::Resp(r)) = parse(&buf) else { panic!("not a resp") };
        assert_eq!((r.sender, r.receiver), (1, 2));
        assert!(mac1_is_valid(&pk(4), r.mac1_input, &r.mac1));

        let mut buf = Vec::new();
        encode_retry(&mut buf, 9, &[7; 16], &[6; 16], &pk(1));
        assert_eq!(buf.len(), RETRY_LEN);
        let Some(Packet::Retry(r)) = parse(&buf) else { panic!("not a retry") };
        assert!(retry_is_authentic(&r, &pk(1), &[6; 16]));
        assert!(!retry_is_authentic(&r, &pk(1), &[5; 16]), "bound to the initiation");
        assert!(!retry_is_authentic(&r, &pk(2), &[6; 16]), "bound to the responder");
    }

    #[test]
    fn data_round_trip() {
        let mut buf = Vec::new();
        encode_data_header(&mut buf, 5, 0x0102_0304_0506_0708);
        buf.extend_from_slice(&[0xAA; 20]);
        let Some(Packet::Data(d)) = parse(&buf) else { panic!("not data") };
        assert_eq!((d.receiver, d.counter, d.ciphertext.len()), (5, 0x0102_0304_0506_0708, 20));
        assert!(parse(&buf[..DATA_HEADER + TAG_LEN - 1]).is_none());
    }

    proptest! {
        /// Parsing arbitrary bytes never panics, and wrong lengths are refused.
        #[test]
        fn parse_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Some(p) = parse(&bytes) {
                match p {
                    Packet::Init(_) => prop_assert_eq!(bytes.len(), INIT_LEN),
                    Packet::Resp(_) => prop_assert_eq!(bytes.len(), RESP_LEN),
                    Packet::Retry(_) => prop_assert_eq!(bytes.len(), RETRY_LEN),
                    Packet::Data(_) => prop_assert!(bytes.len() >= DATA_HEADER + TAG_LEN),
                }
            }
        }
    }
}
