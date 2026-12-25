//! The Noise layer: `Noise_IK_25519_ChaChaPoly_BLAKE2s` through the `snow` crate.
//!
//! This module only wires `snow` up. It adds two things around it:
//!
//! * a resolver that draws handshake randomness from a caller-supplied seed, so
//!   a simulation with a fixed seed is reproducible, and that wraps every
//!   cipher so its key is overwritten when the cipher is dropped;
//! * helpers that fix the message layout (an 8-byte timestamp in message 1,
//!   nothing in message 2) and bind the handshake to one network through the
//!   Noise prologue.
//!
//! Transport keys are used through `snow`'s stateless transport state with an
//! explicit nonce, because datagrams arrive out of order.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{BoxedCryptoResolver, CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use snow::{Builder, HandshakeState, StatelessTransportState};

use crate::keys::{NetworkKey, PublicKey, SecretKey};
use crate::wire::{NOISE_INIT_LEN, NOISE_RESP_LEN};

const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// A handshake message failed to build or verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoiseError;

impl std::fmt::Display for NoiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("noise handshake failed")
    }
}

impl std::error::Error for NoiseError {}

impl From<snow::Error> for NoiseError {
    fn from(_: snow::Error) -> Self {
        NoiseError
    }
}

/// Our static key and the network context mixed into every handshake.
pub struct Identity {
    secret: SecretKey,
    public: PublicKey,
    prologue: Vec<u8>,
}

impl Identity {
    /// Builds an identity for a node of the network identified by `network`.
    pub fn new(secret: SecretKey, network: &NetworkKey) -> Result<Self, crate::error::Error> {
        let public = secret.public()?;
        let mut prologue = b"pleiades/1".to_vec();
        prologue.extend_from_slice(&network.id());
        Ok(Identity { secret, public, prologue })
    }

    /// The public key members use to address this node.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    fn builder(&self, seed: [u8; 32]) -> Result<Builder<'_>, NoiseError> {
        let params: NoiseParams = PATTERN.parse()?;
        let resolver: BoxedCryptoResolver = Box::new(SeededResolver { seed });
        Ok(Builder::with_resolver(params, resolver)
            .local_private_key(self.secret.as_bytes())?
            .prologue(&self.prologue)?)
    }
}

/// The initiator's half-finished handshake.
pub struct Initiating(Option<HandshakeState>);

/// Starts a handshake towards `remote`. `timestamp_ms` travels encrypted in
/// message 1 and lets the responder refuse replays.
pub fn initiate(
    id: &Identity,
    remote: &PublicKey,
    seed: [u8; 32],
    timestamp_ms: u64,
) -> Result<(Initiating, [u8; NOISE_INIT_LEN]), NoiseError> {
    let mut hs = id.builder(seed)?.remote_public_key(&remote.0)?.build_initiator()?;
    let mut msg = [0u8; NOISE_INIT_LEN];
    let n = hs.write_message(&timestamp_ms.to_be_bytes(), &mut msg)?;
    if n != NOISE_INIT_LEN {
        return Err(NoiseError);
    }
    Ok((Initiating(Some(hs)), msg))
}

impl Initiating {
    /// Processes message 2 and yields the transport keys.
    ///
    /// A message that fails authentication leaves the handshake as it was, so a forged message
    /// cannot spoil the attempt and the genuine reply can still complete it. Once a message has
    /// authenticated, the state is spent whatever the outcome.
    pub fn finish(&mut self, msg2: &[u8]) -> Result<Keys, NoiseError> {
        let hs = self.0.as_mut().ok_or(NoiseError)?;
        let mut payload = [0u8; 16];
        if hs.read_message(msg2, &mut payload)? != 0 {
            self.0 = None;
            return Err(NoiseError);
        }
        Keys::from_handshake(self.0.take().ok_or(NoiseError)?)
    }
}

/// A verified initiation, before we have answered it.
pub struct Accepted {
    /// The initiator's static key, now authenticated.
    pub remote: PublicKey,
    /// The initiator's timestamp.
    pub timestamp_ms: u64,
    hs: HandshakeState,
}

/// Processes message 1. This is the expensive step (two Diffie-Hellman operations).
pub fn accept(id: &Identity, seed: [u8; 32], msg1: &[u8]) -> Result<Accepted, NoiseError> {
    let mut hs = id.builder(seed)?.build_responder()?;
    let mut payload = [0u8; 64];
    let n = hs.read_message(msg1, &mut payload)?;
    let ts: [u8; 8] = payload.get(..n).and_then(|p| p.try_into().ok()).ok_or(NoiseError)?;
    let remote = hs.get_remote_static().and_then(|s| <[u8; 32]>::try_from(s).ok()).ok_or(NoiseError)?;
    Ok(Accepted { remote: PublicKey(remote), timestamp_ms: u64::from_be_bytes(ts), hs })
}

impl Accepted {
    /// Writes message 2 and yields the transport keys.
    pub fn respond(mut self) -> Result<([u8; NOISE_RESP_LEN], Keys), NoiseError> {
        let mut msg = [0u8; NOISE_RESP_LEN];
        if self.hs.write_message(&[], &mut msg)? != NOISE_RESP_LEN {
            return Err(NoiseError);
        }
        Ok((msg, Keys::from_handshake(self.hs)?))
    }
}

/// Transport keys for one session. Both directions, explicit nonces.
pub struct Keys(StatelessTransportState);

impl Keys {
    fn from_handshake(hs: HandshakeState) -> Result<Self, NoiseError> {
        Ok(Keys(hs.into_stateless_transport_mode()?))
    }

    /// Encrypts `plain` with `nonce` into `out`; returns the length written.
    pub fn seal(&self, nonce: u64, plain: &[u8], out: &mut [u8]) -> Option<usize> {
        self.0.write_message(nonce, plain, out).ok()
    }

    /// Decrypts and authenticates `cipher` with `nonce` into `out`; returns the length written.
    pub fn open(&self, nonce: u64, cipher: &[u8], out: &mut [u8]) -> Option<usize> {
        self.0.read_message(nonce, cipher, out).ok()
    }
}

struct SeededResolver {
    seed: [u8; 32],
}

struct SeededRng(StdRng);

impl Random for SeededRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoResolver for SeededResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(SeededRng(StdRng::from_seed(self.seed))))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        #[cfg(feature = "ring")]
        let cipher =
            snow::resolvers::RingResolver.resolve_cipher(choice).or_else(|| DefaultResolver.resolve_cipher(choice));
        #[cfg(not(feature = "ring"))]
        let cipher = DefaultResolver.resolve_cipher(choice);
        cipher.map(|c| Box::new(Wiping(c)) as Box<dyn Cipher>)
    }
}

/// Forwards to a cipher and overwrites its key with zeros when dropped.
///
/// `snow` does not wipe cipher keys itself. Setting the all-zero key replaces
/// the stored key in place. Other `snow` internals (the handshake's chaining
/// key, ephemeral private keys) are not wiped; that is a limit of the crate.
struct Wiping(Box<dyn Cipher>);

impl Wiping {
    fn wipe(&mut self) {
        self.0.set(&[0u8; 32]);
    }
}

impl Drop for Wiping {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Cipher for Wiping {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn set(&mut self, key: &[u8; 32]) {
        self.0.set(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        self.0.encrypt(nonce, authtext, plaintext, out)
    }

    fn decrypt(&self, nonce: u64, authtext: &[u8], ciphertext: &[u8], out: &mut [u8]) -> Result<usize, snow::Error> {
        self.0.decrypt(nonce, authtext, ciphertext, out)
    }

    fn rekey(&mut self) {
        self.0.rekey();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::NetworkSigner;
    use std::sync::{Arc, Mutex};

    fn net(n: u8) -> NetworkKey {
        NetworkSigner::from_seed([n; 32]).verifying_key()
    }

    fn id(k: u8, network: &NetworkKey) -> Identity {
        Identity::new(SecretKey::from_bytes([k; 32]), network).unwrap()
    }

    #[test]
    fn a_wiped_cipher_holds_the_zero_key() {
        let resolver = SeededResolver { seed: [0; 32] };
        let choice = CipherChoice::ChaChaPoly;
        let seal = |c: &dyn Cipher| {
            let mut out = [0u8; 32];
            let n = c.encrypt(7, b"aad", b"sixteen byte msg", &mut out);
            (out, n)
        };
        let mut key = resolver.resolve_cipher(&choice).unwrap();
        key.set(&[9u8; 32]);
        let before = seal(key.as_ref());

        // The wrapper's wipe is what runs on drop: afterwards the stored key is all zeros.
        let mut wiping = Wiping(key);
        wiping.wipe();
        let after = seal(&wiping);
        let mut zero = resolver.resolve_cipher(&choice).unwrap();
        zero.set(&[0u8; 32]);
        assert_ne!(before, after, "the old key is no longer in use");
        assert_eq!(after, seal(zero.as_ref()), "the cipher now holds the all-zero key");
    }

    #[test]
    fn handshake_agrees_on_keys_and_identities() {
        let n = net(1);
        let (a, b) = (id(1, &n), id(2, &n));
        let (mut init, m1) = initiate(&a, b.public(), [1; 32], 1234).unwrap();
        let acc = accept(&b, [2; 32], &m1).unwrap();
        assert_eq!((acc.remote, acc.timestamp_ms), (*a.public(), 1234));
        let (m2, kb) = acc.respond().unwrap();
        let ka = init.finish(&m2).unwrap();

        let mut ct = [0u8; 64];
        let len = ka.seal(5, b"hello", &mut ct).unwrap();
        let mut pt = [0u8; 64];
        let n = kb.open(5, &ct[..len], &mut pt).unwrap();
        assert_eq!(&pt[..n], b"hello");
        assert!(kb.open(6, &ct[..len], &mut pt).is_none(), "nonce is authenticated");
        let len = kb.seal(0, b"reply", &mut ct).unwrap();
        let n = ka.open(0, &ct[..len], &mut pt).unwrap();
        assert_eq!(&pt[..n], b"reply");
    }

    #[test]
    fn same_seed_gives_same_message_but_fresh_seed_does_not() {
        let n = net(1);
        let (a, b) = (id(1, &n), id(2, &n));
        let m = |seed| initiate(&a, b.public(), seed, 9).unwrap().1;
        assert_eq!(m([4; 32]), m([4; 32]));
        assert_ne!(m([4; 32]), m([5; 32]));
    }

    #[test]
    fn different_network_cannot_handshake() {
        let (a, b) = (id(1, &net(1)), id(2, &net(2)));
        let (_, m1) = initiate(&a, b.public(), [1; 32], 1).unwrap();
        assert!(accept(&b, [2; 32], &m1).is_err());
    }

    #[test]
    fn wrong_responder_key_fails() {
        let n = net(1);
        let (a, b, c) = (id(1, &n), id(2, &n), id(3, &n));
        let (_, m1) = initiate(&a, b.public(), [1; 32], 1).unwrap();
        assert!(accept(&c, [2; 32], &m1).is_err());
    }

    #[test]
    fn corrupted_or_truncated_messages_fail() {
        let n = net(1);
        let (a, b) = (id(1, &n), id(2, &n));
        let (_, m1) = initiate(&a, b.public(), [1; 32], 1).unwrap();
        for i in 0..m1.len() {
            let mut bad = m1;
            bad[i] ^= 0x40;
            assert!(accept(&b, [2; 32], &bad).is_err(), "byte {i}");
        }
        assert!(accept(&b, [2; 32], &m1[..m1.len() - 1]).is_err());
        assert!(accept(&b, [2; 32], &[]).is_err());
    }

    struct Probe(Arc<Mutex<Vec<[u8; 32]>>>);
    impl Cipher for Probe {
        fn name(&self) -> &'static str {
            "probe"
        }
        fn set(&mut self, key: &[u8; 32]) {
            self.0.lock().unwrap().push(*key);
        }
        fn encrypt(&self, _: u64, _: &[u8], _: &[u8], _: &mut [u8]) -> usize {
            0
        }
        fn decrypt(&self, _: u64, _: &[u8], _: &[u8], _: &mut [u8]) -> Result<usize, snow::Error> {
            Ok(0)
        }
    }

    #[test]
    fn dropping_a_cipher_overwrites_its_key_with_zeros() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut w = Wiping(Box::new(Probe(log.clone())));
        w.set(&[0xAB; 32]);
        drop(w);
        let seen = log.lock().unwrap().clone();
        assert_eq!(seen, vec![[0xAB; 32], [0; 32]]);
    }
}
