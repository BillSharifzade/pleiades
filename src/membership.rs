//! The signed member list.
//!
//! A list names every member (name, public key, private address, optional
//! endpoint), carries a version number and is signed with the network's
//! Ed25519 key. The text form is strict and canonical: exactly one byte string
//! encodes a given list, and the parser rejects everything else.
//!
//! ```text
//! pleiades-list 1
//! network lab
//! version 7
//! subnet 10.77.0.0/24
//! member alice 3b6a…64 hex… 10.77.0.1 203.0.113.5:51820
//! member bob   9c01…64 hex… 10.77.0.2 -
//! signature 5e0f…128 hex…
//! ```
//!
//! The signature covers `"pleiades-list-v1\n"` followed by every byte before
//! the `signature` line.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::keys::{NetworkKey, NetworkSigner, PublicKey, decode_hex, hex};

/// Largest accepted list, in bytes.
pub const MAX_LIST_BYTES: usize = 64 * 1024;
/// Most members a list may hold.
pub const MAX_MEMBERS: usize = 512;
const MAX_LINE: usize = 256;
const DOMAIN: &[u8] = b"pleiades-list-v1\n";

/// Why a list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    /// More than [`MAX_LIST_BYTES`] bytes.
    #[error("list is larger than {MAX_LIST_BYTES} bytes")]
    TooLarge,
    /// A grammar violation.
    #[error("line {line}: {msg}")]
    Syntax {
        /// 1-based line number.
        line: usize,
        /// What was wrong.
        msg: &'static str,
    },
    /// The list parsed but breaks a rule (duplicate key, address outside the subnet, …).
    #[error("invalid list: {0}")]
    Invalid(&'static str),
    /// The signature does not verify under the pinned network key.
    #[error("signature does not verify under the network key")]
    BadSignature,
}

fn syntax(line: usize, msg: &'static str) -> ListError {
    ListError::Syntax { line, msg }
}

/// An IPv4 prefix.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Subnet {
    /// Network address (host bits zero).
    pub base: Ipv4Addr,
    /// Prefix length, 8 to 30.
    pub prefix: u8,
}

impl Subnet {
    /// The netmask as an address.
    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0))
    }

    /// Whether `a` is a usable host address in this subnet (not the network or broadcast address).
    pub fn contains_host(&self, a: Ipv4Addr) -> bool {
        let m = u32::from(self.mask());
        let (base, a) = (u32::from(self.base), u32::from(a));
        a & m == base && a != base && a != (base | !m)
    }
}

/// One member of the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Short name: lowercase letters, digits and hyphens.
    pub name: String,
    /// X25519 static public key.
    pub key: PublicKey,
    /// Address on the private network. Only this key may send from it.
    pub addr: Ipv4Addr,
    /// Where to reach the member first, if it has a stable address.
    pub endpoint: Option<SocketAddrV4>,
}

/// The content of a list, before or after signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberList {
    /// Free-form label of the network.
    pub network: String,
    /// Monotonic version; nodes accept only higher ones.
    pub version: u64,
    /// The private address range.
    pub subnet: Subnet,
    /// Members, sorted by name.
    pub members: Vec<Member>,
}

fn valid_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl MemberList {
    /// Checks every rule a list must satisfy.
    pub fn validate(&self) -> Result<(), ListError> {
        if !valid_label(&self.network) {
            return Err(ListError::Invalid("network label must be 1-32 of a-z, 0-9, '-'"));
        }
        if self.version == 0 {
            return Err(ListError::Invalid("version must be at least 1"));
        }
        let s = &self.subnet;
        if !(8..=30).contains(&s.prefix) {
            return Err(ListError::Invalid("subnet prefix must be between 8 and 30"));
        }
        if u32::from(s.base) & !u32::from(s.mask()) != 0 {
            return Err(ListError::Invalid("subnet has host bits set"));
        }
        if self.members.is_empty() {
            return Err(ListError::Invalid("a list needs at least one member"));
        }
        if self.members.len() > MAX_MEMBERS {
            return Err(ListError::Invalid("too many members"));
        }
        let mut keys = HashSet::new();
        let mut addrs = HashSet::new();
        for (i, m) in self.members.iter().enumerate() {
            if !valid_label(&m.name) {
                return Err(ListError::Invalid("member name must be 1-32 of a-z, 0-9, '-'"));
            }
            if let Some(prev) = i.checked_sub(1).and_then(|p| self.members.get(p))
                && prev.name >= m.name
            {
                return Err(ListError::Invalid("members must be sorted by name, names unique"));
            }
            if !keys.insert(m.key) {
                return Err(ListError::Invalid("duplicate public key"));
            }
            if !addrs.insert(m.addr) {
                return Err(ListError::Invalid("duplicate address"));
            }
            if !s.contains_host(m.addr) {
                return Err(ListError::Invalid("member address outside the subnet"));
            }
            if let Some(e) = m.endpoint
                && (e.port() == 0 || e.ip().is_unspecified() || e.ip().is_multicast() || e.ip().is_broadcast())
            {
                return Err(ListError::Invalid("endpoint must be a unicast address with a port"));
            }
        }
        Ok(())
    }

    /// The canonical text of the list without its signature line.
    pub fn body(&self) -> String {
        let mut s = String::with_capacity(128 + self.members.len() * 140);
        let _ = writeln!(s, "pleiades-list 1");
        let _ = writeln!(s, "network {}", self.network);
        let _ = writeln!(s, "version {}", self.version);
        let _ = writeln!(s, "subnet {}/{}", self.subnet.base, self.subnet.prefix);
        for m in &self.members {
            let _ = write!(s, "member {} {} {} ", m.name, m.key, m.addr);
            match m.endpoint {
                Some(e) => {
                    let _ = writeln!(s, "{e}");
                }
                None => s.push_str("-\n"),
            }
        }
        s
    }

    /// Parses and validates the unsigned text (the body, with no signature line).
    pub fn parse_body(text: &[u8]) -> Result<Self, ListError> {
        if text.len() > MAX_LIST_BYTES {
            return Err(ListError::TooLarge);
        }
        let text = std::str::from_utf8(text).map_err(|_| syntax(1, "not UTF-8"))?;
        if !text.is_ascii() {
            return Err(syntax(1, "not ASCII"));
        }
        if !text.ends_with('\n') {
            return Err(syntax(text.lines().count().max(1), "missing final newline"));
        }
        let mut lines = text.split('\n').enumerate().map(|(i, l)| (i + 1, l));
        let mut next = |what: &'static str| -> Result<(usize, Vec<&str>), ListError> {
            let (n, l) = lines.next().ok_or(syntax(0, what))?;
            if l.len() > MAX_LINE {
                return Err(syntax(n, "line too long"));
            }
            Ok((n, l.split(' ').collect()))
        };

        let (n, t) = next("missing header")?;
        if t != ["pleiades-list", "1"] {
            return Err(syntax(n, "expected `pleiades-list 1`"));
        }
        let (n, t) = next("missing network")?;
        let network = match t[..] {
            ["network", l] => l.to_owned(),
            _ => return Err(syntax(n, "expected `network <label>`")),
        };
        let (n, t) = next("missing version")?;
        let version = match t[..] {
            ["version", v] => parse_u64(v).ok_or(syntax(n, "bad version number"))?,
            _ => return Err(syntax(n, "expected `version <number>`")),
        };
        let (n, t) = next("missing subnet")?;
        let subnet = match t[..] {
            ["subnet", s] => parse_subnet(s).ok_or(syntax(n, "bad subnet, expected a.b.c.d/len"))?,
            _ => return Err(syntax(n, "expected `subnet a.b.c.d/len`")),
        };

        let mut members = Vec::new();
        loop {
            let (n, t) = next("missing terminator")?;
            match t[..] {
                [""] => break,
                ["member", name, key, addr, ep] => {
                    if members.len() >= MAX_MEMBERS {
                        return Err(ListError::Invalid("too many members"));
                    }
                    let key = decode_hex::<32>(key).map(PublicKey).ok_or(syntax(n, "bad public key"))?;
                    let addr = parse_ipv4(addr).ok_or(syntax(n, "bad address"))?;
                    let endpoint = if ep == "-" {
                        None
                    } else {
                        Some(parse_endpoint(ep).ok_or(syntax(n, "bad endpoint, expected a.b.c.d:port or -"))?)
                    };
                    members.push(Member { name: name.to_owned(), key, addr, endpoint });
                }
                _ => return Err(syntax(n, "expected `member <name> <key> <addr> <endpoint|->`")),
            }
        }
        // The loop ends on the empty string after the last newline; nothing may follow.
        if lines.next().is_some() {
            return Err(syntax(0, "trailing data"));
        }
        let list = MemberList { network, version, subnet, members };
        list.validate()?;
        if list.body().as_bytes() != text.as_bytes() {
            return Err(syntax(0, "not in canonical form"));
        }
        Ok(list)
    }

    /// Signs the list.
    pub fn sign(&self, signer: &NetworkSigner) -> Result<SignedList, ListError> {
        self.validate()?;
        let body = self.body();
        let sig = signer.sign(&signed_message(body.as_bytes()));
        let mut raw = body.into_bytes();
        raw.extend_from_slice(b"signature ");
        raw.extend_from_slice(hex(&sig).as_bytes());
        raw.push(b'\n');
        Ok(SignedList { list: self.clone(), raw })
    }

    /// The member with this key, if any.
    pub fn by_key(&self, key: &PublicKey) -> Option<&Member> {
        self.members.iter().find(|m| &m.key == key)
    }
}

/// A list together with the exact bytes that carried its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedList {
    list: MemberList,
    raw: Vec<u8>,
}

impl SignedList {
    /// Verifies the signature under `key`, then parses and validates the list.
    ///
    /// The signature is checked first, so unauthenticated bytes are never parsed
    /// beyond locating the final line.
    pub fn parse(bytes: &[u8], key: &NetworkKey) -> Result<Self, ListError> {
        if bytes.len() > MAX_LIST_BYTES {
            return Err(ListError::TooLarge);
        }
        let body_end = bytes
            .strip_suffix(b"\n")
            .and_then(|b| b.iter().rposition(|c| *c == b'\n'))
            .map(|i| i + 1)
            .ok_or(syntax(1, "missing signature line"))?;
        let (body, tail) = bytes.split_at(body_end);
        let tail = std::str::from_utf8(tail).map_err(|_| syntax(0, "bad signature line"))?;
        let sig_hex = tail
            .strip_prefix("signature ")
            .and_then(|t| t.strip_suffix('\n'))
            .ok_or(syntax(0, "expected `signature <hex>` last"))?;
        let sig = decode_hex::<64>(sig_hex).ok_or(syntax(0, "bad signature encoding"))?;
        if !key.verify(&signed_message(body), &sig) {
            return Err(ListError::BadSignature);
        }
        let list = MemberList::parse_body(body)?;
        Ok(SignedList { list, raw: bytes.to_vec() })
    }

    /// The list.
    pub fn list(&self) -> &MemberList {
        &self.list
    }

    /// The version number.
    pub fn version(&self) -> u64 {
        self.list.version
    }

    /// The signed bytes, exactly as they travel and are stored.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + body.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(body);
    m
}

fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok()
}

fn parse_endpoint(s: &str) -> Option<SocketAddrV4> {
    s.parse().ok()
}

fn parse_subnet(s: &str) -> Option<Subnet> {
    let (a, p) = s.split_once('/')?;
    Some(Subnet { base: parse_ipv4(a)?, prefix: u8::try_from(parse_u64(p)?).ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SecretKey;
    use proptest::prelude::*;

    fn member(name: &str, n: u8, ep: Option<&str>) -> Member {
        Member {
            name: name.into(),
            key: SecretKey::from_bytes([n; 32]).public().unwrap(),
            addr: Ipv4Addr::new(10, 77, 0, n),
            endpoint: ep.map(|e| e.parse().unwrap()),
        }
    }

    pub(crate) fn sample(version: u64) -> MemberList {
        MemberList {
            network: "lab".into(),
            version,
            subnet: Subnet { base: Ipv4Addr::new(10, 77, 0, 0), prefix: 24 },
            members: vec![
                member("alice", 1, Some("203.0.113.5:51820")),
                member("bob", 2, None),
                member("carol", 3, None),
            ],
        }
    }

    fn signer() -> NetworkSigner {
        NetworkSigner::from_seed([42; 32])
    }

    #[test]
    fn sign_parse_round_trip() {
        let s = sample(7).sign(&signer()).unwrap();
        let back = SignedList::parse(s.as_bytes(), &signer().verifying_key()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.list(), &sample(7));
    }

    #[test]
    fn wrong_network_key_is_refused() {
        let s = sample(1).sign(&signer()).unwrap();
        let other = NetworkSigner::from_seed([43; 32]).verifying_key();
        assert_eq!(SignedList::parse(s.as_bytes(), &other), Err(ListError::BadSignature));
    }

    #[test]
    fn any_single_bit_flip_is_refused() {
        let s = sample(3).sign(&signer()).unwrap();
        let key = signer().verifying_key();
        for i in 0..s.as_bytes().len() {
            for bit in 0..8 {
                let mut b = s.as_bytes().to_vec();
                b[i] ^= 1 << bit;
                assert!(SignedList::parse(&b, &key).is_err(), "flip at byte {i} bit {bit} accepted");
            }
        }
    }

    #[test]
    fn truncation_and_extension_are_refused() {
        let s = sample(3).sign(&signer()).unwrap();
        let key = signer().verifying_key();
        for n in 0..s.as_bytes().len() {
            assert!(SignedList::parse(&s.as_bytes()[..n], &key).is_err());
        }
        let mut longer = s.as_bytes().to_vec();
        longer.extend_from_slice(b"member x\n");
        assert!(SignedList::parse(&longer, &key).is_err());
    }

    #[test]
    fn rejects_rule_violations() {
        let mut l = sample(1);
        l.members[1].key = l.members[0].key;
        assert!(l.validate().is_err(), "duplicate key");
        let mut l = sample(1);
        l.members[1].addr = l.members[0].addr;
        assert!(l.validate().is_err(), "duplicate address");
        let mut l = sample(1);
        l.members[1].addr = Ipv4Addr::new(10, 78, 0, 2);
        assert!(l.validate().is_err(), "outside subnet");
        let mut l = sample(1);
        l.members[1].addr = Ipv4Addr::new(10, 77, 0, 255);
        assert!(l.validate().is_err(), "broadcast address");
        let mut l = sample(1);
        l.members.swap(0, 1);
        assert!(l.validate().is_err(), "unsorted");
        let mut l = sample(1);
        l.version = 0;
        assert!(l.validate().is_err(), "version zero");
        let mut l = sample(1);
        l.members[0].endpoint = Some("0.0.0.0:1".parse().unwrap());
        assert!(l.validate().is_err(), "unspecified endpoint");
        let mut l = sample(1);
        l.members.clear();
        assert!(l.validate().is_err(), "empty");
    }

    #[test]
    fn non_canonical_text_is_refused() {
        let body = sample(2).body();
        assert!(MemberList::parse_body(body.as_bytes()).is_ok());
        assert!(MemberList::parse_body(body.replace("version 2", "version 02").as_bytes()).is_err());
        assert!(MemberList::parse_body(body.replace('\n', "\r\n").as_bytes()).is_err());
        assert!(MemberList::parse_body(format!("{body}\n").as_bytes()).is_err());
        assert!(MemberList::parse_body(body.replace("member alice", "member  alice").as_bytes()).is_err());
        assert!(MemberList::parse_body(body.to_uppercase().as_bytes()).is_err());
    }

    #[test]
    fn oversize_is_refused_before_parsing() {
        let big = vec![b'a'; MAX_LIST_BYTES + 1];
        assert_eq!(MemberList::parse_body(&big), Err(ListError::TooLarge));
        assert_eq!(SignedList::parse(&big, &signer().verifying_key()), Err(ListError::TooLarge));
    }

    #[test]
    fn subnet_host_rules() {
        let s = Subnet { base: Ipv4Addr::new(10, 0, 0, 0), prefix: 8 };
        assert!(s.contains_host(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!s.contains_host(Ipv4Addr::new(10, 0, 0, 0)));
        assert!(!s.contains_host(Ipv4Addr::new(10, 255, 255, 255)));
        assert!(!s.contains_host(Ipv4Addr::new(11, 0, 0, 1)));
        assert_eq!(s.mask(), Ipv4Addr::new(255, 0, 0, 0));
    }

    proptest! {
        /// Whatever bytes arrive, parsing returns an error or a list that re-encodes identically.
        #[test]
        fn parser_never_panics_and_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            if let Ok(l) = MemberList::parse_body(&bytes) {
                let body = l.body();
                prop_assert_eq!(body.as_bytes(), &bytes[..]);
            }
            let _ = SignedList::parse(&bytes, &signer().verifying_key());
        }

        /// Lines built from plausible tokens exercise the deeper branches.
        #[test]
        fn structured_noise_never_panics(
            ver in "[0-9a-z]{0,6}", net in "[a-z0-9-]{0,8}", mem in "[a-z0-9 .:/-]{0,60}",
        ) {
            let text = format!("pleiades-list 1\nnetwork {net}\nversion {ver}\nsubnet 10.0.0.0/24\nmember {mem}\n");
            let _ = MemberList::parse_body(text.as_bytes());
        }

        /// Any valid list survives sign, encode, parse.
        #[test]
        fn valid_lists_round_trip(version in 1u64..u64::MAX, n in 1u8..40, with_ep in any::<bool>()) {
            let members = (1..=n).map(|i| {
                let ep = with_ep.then(|| format!("192.0.2.{i}:{}", 1000 + u16::from(i)));
                member(&format!("n{i:03}"), i, ep.as_deref())
            }).collect();
            let l = MemberList { members, ..sample(version) };
            let s = l.sign(&signer()).unwrap();
            let back = SignedList::parse(s.as_bytes(), &signer().verifying_key()).unwrap();
            prop_assert_eq!(back.list(), &l);
        }
    }
}
