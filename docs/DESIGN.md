# Design

Pleiades connects a small set of machines into one private IPv4 network. Every member holds an X25519
key pair. A list of members, signed with an Ed25519 key that belongs to the network, says who may join and
which private address each key owns. Members talk to each other directly over UDP; there are no relays and
no NAT traversal.

This document describes how it works and why. Section 9 is the threat model.

## 1. Shape of the code

```
 application ─ IP packet ─▶ ┌────────────┐ ─ UDP datagram ─▶ network
   (TUN)                     │    Node    │
 application ◀─ IP packet ─ │ (no I/O)   │ ◀─ UDP datagram ─ network
                             └────────────┘
                    ▲ Device        ▲ Transport        ▲ Clock
                    └──────── Runtime<D, T, C> ────────┘
```

* `node::Node` is the whole protocol as a state machine. It is driven by four calls
  (`handle_datagram`, `handle_packet`, `handle_timeout`, `offer_list`) and appends results to an `Output`:
  datagrams to send, packets to deliver, events to log. It reads no clock, opens no socket and draws no
  randomness of its own: time arrives as an argument and every random choice comes from a seed given at
  construction.
* `io::Runtime` polls a `Device` and a `Transport` without blocking and feeds the node. `Device` and
  `Transport` are the two extension points: the daemon plugs in a TUN interface and a UDP socket
  (`daemon.rs`), the simulator plugs in queues and a hostile network (`sim.rs`), and
  `examples/in_memory.rs` shows a third.
* The daemon runs one thread for packets (an `epoll` loop through `mio`) and a few short-lived threads
  for the web view, which read a snapshot the loop publishes four times a second. The web view never
  touches the packet path.

Keeping the core free of I/O is what makes the properties in section 8 testable: the same code that runs
in production runs in a simulation with a fake clock, and a failing simulation can be replayed from its
seed.

## 2. Wire format

All integers are big-endian.

```
init    01 | sender u32 | Noise message 1 (104) | mac1 (16) | mac2 (16)         141 bytes
resp    02 | sender u32 | receiver u32 | Noise message 2 (48) | mac1 | mac2      89 bytes
data    03 | receiver u32 | counter u64 | AEAD ciphertext of the frame
retry   04 | receiver u32 | cookie (16) | tag (16)                              37 bytes
```

Noise message 1 carries an 8-byte timestamp as its encrypted payload; message 2 carries nothing.

Inside a `data` packet the plaintext is empty (a keepalive) or one frame, padded with zeros to a multiple of
16 bytes:

| kind | frame | body |
|---|---|---|
| 1 | IP packet | the packet; its own IPv4 length field delimits it |
| 2, 3 | probe, answer | id u32, the sender's member-list version u64 |
| 4 | list chunk | version u64, total length u32, chunk index u16, up to 1000 bytes |
| 5 | link report | up to 40 entries: key prefix (8), rtt µs u32, tx and rx bytes per second u32 |

The parser never indexes a slice: every length is checked and failure is `None`.

## 3. Handshake

`Noise_IK_25519_ChaChaPoly_BLAKE2s`, through the `snow` crate. IK fits because the initiator already
knows the responder's static key from the member list. The prologue is `"pleiades/1"` followed by the
BLAKE2s hash of the network's public key, so nodes of different networks cannot complete a handshake.

After message 1 the responder knows the initiator's static key and looks it up in the member list.
Anything that is not a member is dropped without an answer.

**Replay of message 1.** The payload is the initiator's timestamp in milliseconds. A responder accepts an
initiation only if its timestamp is greater than the last one it accepted from that key. The initiator
sends `max(wall clock, previous timestamp + 1)`, so a wall clock that steps backwards while the node runs
cannot make it replay itself. A node that restarts with its clock set behind its previous timestamps is
refused until the clock catches up; WireGuard has the same property.

**Simultaneous initiation.** Both sides may start a handshake at the same moment. Neither is cancelled.
Each side answers the other's initiation as responder and finishes its own as initiator; the result is two
sessions per direction pair, each side sends on the newest one it can, and both decrypt on all. The test
`both_sides_starting_a_handshake_at_once_converge` checks 20 seeds with crossing messages: traffic arrives
once each way, at most four handshakes happen, and no handshake follows later. To avoid doing this on every
start, a member starts a handshake on its own only if the other has an endpoint and either it has none or its
key is the lower of the two; otherwise it waits for traffic.

**Forged responses.** A response is accepted for processing if its `mac1` is valid (which needs only the
initiator's public key) and its receiver index names a handshake in flight (the index is visible on the
path). Anyone who can see the initiation can therefore send a response that gets that far. It fails
authentication, and the handshake state is kept, because `snow` restores its state when a message is
refused; only the bad message is dropped (`a_forged_response_does_not_spoil_the_handshake`). Each such
message costs two Diffie-Hellman operations, so after 8 failures in one attempt further responses to it are
dropped unread; the next retry starts a fresh attempt with a new index. An attacker who can also drop the
genuine response can still stop the handshake, as with any on-path attacker.

**Retries.** An unanswered initiation is repeated with a new ephemeral key and timestamp after 2 s, then
4, 8, 16 s, until 60 s have passed. After that the peer is reported `unreachable` and a member that
connects eagerly tries again every 30 s. Packets for a peer without a session wait in a queue of 32; older
ones are dropped and counted.

## 4. Handshake cost limits

Message 1 costs the responder two Diffie-Hellman operations, so it must not be possible to buy that work
with cheap packets.

1. **`mac1`.** A keyed BLAKE2s tag under a key derived from the *receiver's* public key. A packet without
   a valid `mac1` costs one hash and nothing else, and gets no reply. Anyone who has the public key (any
   member, anyone who has seen the list) can compute it, so this stops blind noise, not an informed attacker.
2. **Budget.** A token bucket allows `handshake_budget` (100) unauthenticated initiations per second.
3. **Stateless retry.** When the budget is empty the node does no public-key work. It replies with a 37-byte
   `retry` that carries a cookie, `BLAKE2s-MAC(secret, source address and port)[..16]`, and keeps no state. The
   `secret` rotates every 120 s; the previous one is also honoured. The initiator resends the same
   initiation with `mac2 = MAC(cookie, message)`. A sender that spoofs its source address never sees the
   cookie and gets no further. A `retry` is smaller than the packet that caused it, so it cannot be used for
   amplification. Its tag is bound to the `mac1` of the initiation it answers, so an off-path attacker cannot
   make an initiator accept a bogus cookie.
4. **Per-address limit.** Initiations that carry a valid cookie are limited to 2 per second (burst 4) per
   source address, in a table of at most 4096 addresses.
5. **Hard cap.** At most `handshake_hard_cap` (400) initiations per second are processed in total, cookie or
   not.

`handshake_flood_does_bounded_work` runs four attacks against one node. (1) 5000 datagrams that fail `mac1`: no
public-key work is done. (2) 5000 well-formed initiations from as many spoofed addresses in one instant: at
most the budget's burst is processed and the rest get a retry. (3) One address that can read its cookie sends
100 initiations in one instant: at most its per-address burst is processed. (4) For 6 s of simulated time, 20
spoofed initiations every 10 ms (twenty times the budget) plus the cookie-capable address: total work stays
within the budget plus the per-address allowance, and a legitimate member that restarts in the middle and
has a packet queued still connects and delivers it.

The cookie scheme is modelled on WireGuard's. It uses the same primitives (keyed BLAKE2s) but is not
WireGuard's exact construction: cookies travel in the clear (as in DTLS's HelloVerifyRequest and QUIC's
Retry) and the retry tag replaces WireGuard's encrypted cookie reply. It has not been reviewed outside
this project.

## 5. Sessions

A session is a `snow` `StatelessTransportState`: two ChaCha20-Poly1305 keys with explicit nonces. The nonce
is the packet counter in the header, which also feeds a 1984-packet sliding replay window (RFC 6479 style).
The window is checked before decryption and updated only after the tag verifies, so forged packets cannot
move it.

* **Rekey by time.** A session older than 120 s (130 s if we were the responder) causes a new handshake
  the next time a packet is sent on it. Probes every 5 s guarantee there is one.
* **Rekey by count.** After `rekey_after_messages` (2^60) packets on one session, likewise.
* **Expiry.** A session is destroyed 180 s after creation, or at `reject_after_messages`. Sending on it stops
  10 s earlier. At most 4 sessions are kept per peer; a fifth evicts the oldest.
* **Wiping.** `snow` does not zero cipher keys when a state is dropped. A small wrapper around its cipher
  trait overwrites the key with zeros in `Drop` (`noise.rs`, with a test). Private keys held by this crate
  use `zeroize`. Not wiped: `snow`'s handshake state (chaining key, ephemeral private keys) and whatever
  the allocator, swap or a core dump retain.
* **Selection.** A node sends on its newest session that can still send. A responder-side session is
  unconfirmed until a packet decrypts under it; the initiator sends a probe immediately after the handshake
  for that reason. All retained sessions are decrypted, so two nodes that happen to prefer different sessions
  still hear each other.

`rekeying_under_load_loses_nothing_and_wipes_old_keys` sends 20,000 packets each way over several rekeys
(by time) and `rekeying_by_message_count_under_load` over a dozen (by count). On a lossless network every
packet arrives exactly once and in order, and old sessions are gone afterwards.

## 6. Membership

The signed list is the only source of truth about who is in the network. It is a strict, canonical text
format (`membership.rs`): one byte string encodes a given list and the parser accepts nothing else, so there
is no second encoding to confuse a signature check. The signature covers a domain-separation prefix and
every byte before the `signature` line. Parsing checks the signature first and looks at nothing else if it
fails.

Rules: names `[a-z0-9-]{1,32}` sorted and unique; unique keys; unique addresses inside the declared subnet
and not its network or broadcast address; at most 512 members and 64 KiB. Version numbers start at 1 and
only increase.

**Gossip.** Probes and answers carry the sender's list version. A node that sees a peer behind pushes the
whole list in chunks over the encrypted session, at most once every 2 s per peer. A node that adopts a new
list pushes it at once to every connected peer that is behind. A receiving node reassembles chunks (one
assembly per peer, 10 s timeout, size capped), verifies the signature, and refuses anything not newer than
its own version. The daemon writes an adopted list to its `--members` file through a temporary file that is
synced, a rename, and a sync of the directory, so after a power cut the file holds the old list or the new one.

The table that maps a private address to a member is rebuilt from the member list after every adoption, so a
list may move an address from one member to another, or swap two, in any order.

**Removal.** When a list drops a member, every node that adopts it first sends that member the new list
one last time over their live session, then deletes its sessions and forgets it. From then on its
handshakes are refused. The member, if honest, sees it is gone and stops. A removed member that ignores the
list is still cut off at every node that has adopted it. `removed_member_loses_access_within_bound` hands
the new list to one node only, blocks the removed node from hearing it, drops 5% of datagrams, and requires
every other node to have dropped it within three probe intervals (6 s with the test timers, 15 s with the
defaults) on 20 seeds. A node that never receives the list, because it is partitioned, keeps accepting the
removed member until it does.

**Own address.** A list that changes this node's own address or the subnet is refused by this node, which
keeps its old list until restarted with the new one.

## 7. Address ownership, roaming, time

**Ownership.** After decryption an IP packet is accepted only if its source address is the one the list
assigns to the key of the session it arrived on, and its destination is this node's address. Everything else
is counted and dropped (`spoofed_inner_addresses`). On the way out, a packet whose source is not this
node's address is refused as well, and a destination that is not a member has no route.

**Roaming.** A peer's endpoint changes only after a packet from the new address authenticates, passes the
replay window and carries a counter higher than any seen before. A replayed packet from elsewhere changes
nothing, and neither does garbage (`peer_roams_only_after_an_authenticated_packet`). Someone who can
intercept a packet and forward it first from another address can still redirect a peer's replies until the
peer's next packet arrives; they gain availability damage, not content.

**Time.** Timers, expiry and latency use a monotonic clock passed in by the caller. The wall clock is used
for exactly one thing, the handshake timestamp, and that value is forced to increase. A monotonic reading
that goes backwards is clamped: time stands still until it catches up. `clock_jumps_do_not_break_sessions`
moves time forward by an hour, steps the wall clock back by ten minutes, and forward and back by a year.

**Latency.** Each probe carries an id and the answer returns it; the round trip is one sample. The value shown
is the median of the last nine samples, so one slow answer does not move it. The first four probes after a
peer connects for the first time are one second apart so the estimate settles quickly; after that they are
5 s apart plus up to 25% jitter.

## 8. Testing

* Unit tests in every module, with property tests (`proptest`) for the parsers, codecs, replay window and
  frame decoder against reference models, and for hostile input: no byte string makes a parser panic.
* Protocol tests in `node/tests.rs`, on the simulator: loss, duplication, reordering, corruption and
  replay at once, 24 random worlds each for "nothing is delivered twice or altered" and "sessions recover
  after faults and a blackout up to 5 minutes". Plus the named scenarios: removal, spoofed sources,
  floods, clock jumps, simultaneous handshakes, rekeying under load, restarts, roaming, bad lists.
* End to end (`tests/netns.rs`, `tests/e2e/mesh.sh`): four nodes in four network namespaces joined by a
  bridge inside one unprivileged user namespace, with `ping` and TCP transfers verified by SHA-256 over the
  mesh, 2% loss added with `tc netem`, a member removed by giving one node one file, and a node restart. It
  prints a visible `SKIPPED` line and passes if the machine forbids unprivileged namespaces.

## 9. Threat model

Assumptions: the member keys and the network key are generated on trusted machines and kept private; the
`snow`, `ed25519-dalek`, `blake2` and `curve25519-dalek` implementations are correct; the operating system's
random number generator works. **There has been no independent audit of this code or of the protocol around
Noise.**

### Passive observer on the path

Learns: which endpoints exchange UDP packets, when, how much, and the packet sizes rounded up to 16 bytes.
Probes every ~5 s give each pair a visible heartbeat. The first byte and fixed length of handshake
messages identify the protocol; there is no obfuscation. The random session index and the packet counter in
every data header let an observer follow one session across address changes, see rekeys, and count packets.

Does not learn: private addresses, payloads, which member an endpoint is (the initiator's static key is
encrypted in message 1), or anything about packets' content or destinations inside the mesh.

### Active observer on the path, or anywhere on the Internet

Cannot forge, alter or replay packets that are accepted (AEAD and replay window), cannot make a node
answer with anything larger than what it sent, and cannot get a reply without presenting a valid `mac1`.
Whoever knows a node's public key (any member, or anyone who obtained a list) can pass `mac1`, and while the
node is under handshake load can then get a 37-byte `retry` from it, which confirms that something answers
for that key at that address.

Can: drop or delay traffic; fill a node's handshake budget so that members need an extra round trip, or
saturate the hard cap with enough real source addresses (per-address limit 2/s); redirect a peer's replies
briefly by racing an intercepted packet from another address (section 7). Cannot stop two nodes from connecting by racing a forged
response against the genuine one (section 3); to stop a handshake an attacker has to drop the genuine packets.

### Malicious member

Holds valid keys. Can read everything addressed to it and send anything from its own address to any other
member. Cannot read other members' traffic (every pair has its own keys) and cannot send as another member's
address (dropped, counted). Can: send data packets at line rate (each costs one AEAD check; there is no
per-peer rate limit on data), send handshakes (budgeted), claim a high list version in probes to make others
push their list (once per 2 s per peer), send list chunks that cost one signature verification when complete,
and send false link reports, which only change what the web view draws. The overlay is flat: every member
can connect to every service on every other member's private address, so firewall the private interface on
each host. A member can also keep working with nodes that have not yet adopted a list that removes it.

### Stolen node key

The thief is that member until a new list removes it. Past traffic stays private (new ephemeral keys per
session) except what a thief who also recorded traffic and holds the node's *current* session keys can read.

### Stolen network key

The thief can sign lists that nodes accept: add themselves as a member, remove members, move endpoints, and
replace a member's public key with their own, which makes the others handshake with the thief where the
victim used to be. They cannot read past traffic or the traffic of members they did not impersonate. They
can also publish a list with a huge version number, which makes nodes refuse every honest list afterwards.
There is no in-band revocation: recovery is a new network key, a new signed list, and a restart of every node
with the new `--network-key` (delete any saved list newer than the new key's first version).

### Local attackers on a member's machine

A process that can write to the TUN interface acts as that node, as with any VPN. The control socket is mode
0600 and is created inside a private directory and renamed into place, so it is never reachable by others even
briefly. A node run as root puts it in `/run/pleiades/` (created mode 0755; the daemon refuses a directory that
is not owned by root or that others can write to). Any other user gets `$XDG_RUNTIME_DIR`. There is no fallback
to `/tmp`, where another local user could put a socket first and answer `status` and `push` in the daemon's
place; with neither directory available `up` asks for `--control`. `status` and `push` look in both places and,
when the socket belongs to another user, say that it cannot be read and that a node started with `sudo` needs
`sudo` here. The optional web view binds only to loopback, serves read-only data, requires a `Host` header naming
its own address (against DNS rebinding) and sets a CSP with a per-response nonce; it has no
authentication, so any local user can read the peer table. Private key files with group or world access
are refused.

### Not protected

Metadata (who talks to whom, when, how much). Availability. The address of every endpoint in the list.
Anything on a machine that is compromised. A member's address space (no per-member access control).
`snow`'s handshake state in memory after use. Hosts that must be reached through NAT.
