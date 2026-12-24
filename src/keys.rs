//! Key types, hex encoding and the keyed hashes used by the wire format.
//!
//! No primitive is implemented here. X25519 comes from `snow`'s resolver,
//! Ed25519 from `ed25519-dalek`, BLAKE2s from `blake2`.

use std::fmt;
use std::path::Path;

use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac256, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use snow::params::DHChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::Error;

/// An X25519 public key identifying a member.
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// Parses 64 lowercase hex characters.
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        decode_hex32(s).map(PublicKey).ok_or(Error::BadKey("expected 64 lowercase hex characters"))
    }

    /// The first eight hex characters, for logs and tables.
    pub fn short(&self) -> String {
        hex(self.0.get(..4).unwrap_or(&[]))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.short())
    }
}

/// An X25519 private key. Wiped from memory when dropped.
#[derive(Clone, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl SecretKey {
    /// Wraps 32 bytes of key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SecretKey(bytes)
    }

    /// A fresh key from the operating system's random number generator.
    pub fn generate() -> Result<Self, Error> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|_| Error::Entropy)?;
        Ok(SecretKey(b))
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The matching public key.
    pub fn public(&self) -> Result<PublicKey, Error> {
        let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519).ok_or(Error::Crypto("no X25519"))?;
        dh.set(&self.0);
        let mut out = [0u8; 32];
        out.copy_from_slice(dh.pubkey().get(..32).ok_or(Error::Crypto("short public key"))?);
        Ok(PublicKey(out))
    }

    /// Reads a key file: 64 hex characters and a newline. Refuses files that
    /// other users can read.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = read_secret_file(path)?;
        decode_hex32(text.trim()).map(SecretKey).ok_or(Error::BadKey("key file must hold 64 lowercase hex characters"))
    }

    /// Writes the key to a new file readable only by the owner.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        write_secret_file(path, &hex(&self.0))
    }
}

/// The key that signs member lists.
pub struct NetworkSigner(SigningKey);

impl fmt::Debug for NetworkSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetworkSigner(..)")
    }
}

impl NetworkSigner {
    /// Builds a signer from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        NetworkSigner(SigningKey::from_bytes(&seed))
    }

    /// A fresh signer from the operating system's random number generator.
    pub fn generate() -> Result<Self, Error> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|_| Error::Entropy)?;
        let s = Self::from_seed(b);
        b.zeroize();
        Ok(s)
    }

    /// The public half, which every node pins.
    pub fn verifying_key(&self) -> NetworkKey {
        NetworkKey(self.0.verifying_key())
    }

    /// Signs `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }

    /// Reads a signing-key file (hex seed). Refuses group- or world-readable files.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = read_secret_file(path)?;
        let mut seed =
            decode_hex32(text.trim()).ok_or(Error::BadKey("key file must hold 64 lowercase hex characters"))?;
        let s = Self::from_seed(seed);
        seed.zeroize();
        Ok(s)
    }

    /// Writes the seed to a new file readable only by the owner.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        write_secret_file(path, &hex(&self.0.to_bytes()))
    }
}

/// The public key of the network: the root of trust for member lists.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct NetworkKey(VerifyingKey);

impl fmt::Debug for NetworkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkKey({})", self.id_short())
    }
}

impl fmt::Display for NetworkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(self.0.as_bytes()))
    }
}

impl NetworkKey {
    /// Parses 64 lowercase hex characters.
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let b = decode_hex32(s).ok_or(Error::BadKey("expected 64 lowercase hex characters"))?;
        VerifyingKey::from_bytes(&b).map(NetworkKey).map_err(|_| Error::BadKey("not a valid Ed25519 public key"))
    }

    /// Reads a public key file (hex, whitespace tolerated).
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        Self::from_hex(text.trim())
    }

    /// Verifies a signature. Uses the strict rules that reject malleable encodings.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        self.0.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
    }

    /// A 32-byte identifier of this network, mixed into every handshake so
    /// that nodes of different networks can never complete one.
    pub fn id(&self) -> [u8; 32] {
        hash32(&[b"pleiades network id", self.0.as_bytes()])
    }

    fn id_short(&self) -> String {
        hex(self.0.as_bytes().get(..4).unwrap_or(&[]))
    }

    /// The raw bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

/// BLAKE2s-256 over the concatenation of `parts`.
pub fn hash32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Keyed BLAKE2s truncated to 16 bytes, over the concatenation of `parts`.
pub fn mac16(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut out = [0u8; 16];
    // A key longer than 32 bytes is the only way construction fails; callers
    // pass 16 or 32 bytes. On failure the all-zero output never verifies
    // against a correctly computed tag.
    if let Ok(mut m) = Blake2sMac256::new_from_slice(key) {
        for p in parts {
            m.update(p);
        }
        let full = m.finalize().into_bytes();
        if let Some(head) = full.get(..16) {
            out.copy_from_slice(head);
        }
    }
    out
}

/// Constant-time equality of two 16-byte tags.
pub fn ct_eq16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a.ct_eq(b).into()
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        s.push(char::from_digit(u32::from(b & 15), 16).unwrap_or('0'));
    }
    s
}

/// Decodes strictly lowercase hex into exactly `N` bytes.
pub fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(b.chunks_exact(2)) {
        let hi = nibble(*pair.first()?)?;
        let lo = nibble(*pair.get(1)?)?;
        *o = hi << 4 | lo;
    }
    Some(out)
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    decode_hex::<32>(s)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(unix)]
fn read_secret_file(path: &Path) -> Result<String, Error> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| Error::io(path, e))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(Error::KeyPermissions(path.display().to_string()));
    }
    std::fs::read_to_string(path).map_err(|e| Error::io(path, e))
}

#[cfg(unix)]
fn write_secret_file(path: &Path, text: &str) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::io(path, e))?;
    f.write_all(text.as_bytes()).and_then(|()| f.write_all(b"\n")).map_err(|e| Error::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn x25519_public_key_matches_rfc7748() {
        // RFC 7748 section 6.1, Alice's key pair.
        let sk = decode_hex::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
        let want = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        assert_eq!(SecretKey::from_bytes(sk).public().unwrap().to_string(), want);
    }

    #[test]
    fn ed25519_sign_and_verify() {
        let s = NetworkSigner::from_seed([7; 32]);
        let k = s.verifying_key();
        let sig = s.sign(b"hello");
        assert!(k.verify(b"hello", &sig));
        assert!(!k.verify(b"hellp", &sig));
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(!k.verify(b"hello", &bad));
    }

    #[test]
    fn mac_depends_on_key_and_data() {
        let a = mac16(b"k1", &[b"data"]);
        assert_eq!(a, mac16(b"k1", &[b"da", b"ta"]));
        assert_ne!(a, mac16(b"k2", &[b"data"]));
        assert_ne!(a, mac16(b"k1", &[b"datb"]));
        assert!(ct_eq16(&a, &a));
    }

    #[test]
    fn hex_rejects_uppercase_and_wrong_length() {
        assert!(decode_hex::<2>("00ff").is_some());
        assert!(decode_hex::<2>("00FF").is_none());
        assert!(decode_hex::<2>("00f").is_none());
        assert!(decode_hex::<2>("00fg").is_none());
    }

    #[test]
    fn key_files_are_private_and_round_trip() {
        let dir = std::env::temp_dir().join(format!("pleiades-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("node.key");
        let k = SecretKey::from_bytes([9; 32]);
        k.save(&p).unwrap();
        assert!(k.save(&p).is_err(), "must not overwrite");
        assert_eq!(SecretKey::load(&p).unwrap().as_bytes(), k.as_bytes());
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(SecretKey::load(&p), Err(Error::KeyPermissions(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    proptest! {
        #[test]
        fn hex_round_trips(b in proptest::array::uniform32(any::<u8>())) {
            prop_assert_eq!(decode_hex::<32>(&hex(&b)), Some(b));
        }
    }
}
