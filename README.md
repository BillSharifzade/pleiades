# pleiades

A small encrypted mesh network: machines that share a signed member list get private addresses and talk to each other directly over UDP.

![The live view of one node in a six-node mesh: the node at the centre, its peers placed by round-trip time on a log scale, traffic moving along the links](assets/constellation.png)

*The live view of node1 in a six-node mesh, from `scripts/demo.sh`. Distance from the centre is round-trip time on a log scale. Edges between other members are what those members report about themselves.*

There has been no independent audit. Read [the threat model](docs/DESIGN.md#9-threat-model) before relying on it.

## Try it

You need Linux, a stable Rust toolchain (1.98 or newer), `python3`, `ip` and `ping`. The demo runs in private user and network namespaces. It changes nothing on your network and needs no root.

```
cargo build --release
scripts/demo.sh
```

It starts six nodes with different link delays, some background traffic, and prints node 1's status every few seconds. The live view is at `http://127.0.0.1:41601/` inside node 1's namespace; to look at it as a picture, run `SHOT=mesh.png scripts/demo.sh`.

For real machines, one network key signs the list and each machine has its own key:

```
pleiades keygen network.key --network            # writes network.key and network.key.pub
pleiades keygen alpha.key                        # prints alpha's public key
pleiades draft --label home \
  --member alpha=<alpha public key>@10.77.0.1@203.0.113.5:51820 \
  --member beta=<beta public key>@10.77.0.2 > list.txt
pleiades sign --key network.key list.txt -o members.signed
sudo pleiades up --key alpha.key --network-key network.key.pub --members members.signed --web 127.0.0.1:41600
pleiades status --watch
```

A member with no endpoint (`beta` above) can still connect out to members that have one. To add or remove a machine, edit the list, sign it again with a higher `--version`, and hand it to any one running node:

```
pleiades push members-v2.signed
```

The node checks the signature and the version, adopts the list, and passes it on to the others over their encrypted sessions.

## How it works

```
 applications ── IP packets ──▶ TUN ──▶ ┌────────────────┐ ──▶ UDP ──▶ the network
                                        │  Node          │
 applications ◀── IP packets ── TUN ◀── │  (no I/O, no   │ ◀── UDP ◀── the network
                                        │   clock)       │
                                        └────────────────┘
```

* **Identity.** Each member has an X25519 key. A list of (name, public key, private address, optional endpoint) is signed with an Ed25519 network key and carries a version number.
* **Sessions.** Two members open a session with a Noise IK handshake (`snow`: X25519, ChaCha20-Poly1305, BLAKE2s). Keys are replaced after 120 s or a set number of packets, and the old keys are overwritten.
* **Ownership.** A decrypted packet is accepted only if its source address is the one the list gives to the key that sent it.
* **Membership.** Nodes pass the newest list to each other. Older lists and lists with a bad signature are refused.
* **Cost limits.** An initiation costs the receiver two Diffie-Hellman operations, so past a budget a node answers with a small stateless cookie request and does no public-key work until the sender proves it can receive at its address.
* **Roaming.** A peer's address changes only after a packet from the new address authenticates and is newer than any seen.
* **The core does no I/O.** `Node` is a state machine: datagrams, packets and the time go in; datagrams, packets and events come out. A `Device` trait (the TUN) and a `Transport` trait (the socket) connect it to the world. The tests run the same code over in-memory implementations with a fake clock and a hostile network.

[`docs/DESIGN.md`](docs/DESIGN.md) has the wire format, every limit and the threat model.

## Extending it

`Device` and `Transport` are the two extension points. [`examples/in_memory.rs`](examples/in_memory.rs) plugs queues into both and runs two nodes through a handshake and a packet in one process:

```
cargo run --example in_memory
```

## What is tested

`cargo test` runs 93 tests: 86 in the library, 6 that drive the real binary, and 1 end-to-end test in network namespaces.

**Protocol, on a simulator.** `src/sim.rs` is an in-memory network with a fake clock. It loses, duplicates, reorders, corrupts and replays datagrams, and it runs hours of protocol time in milliseconds. Every run is seeded, so a failure replays exactly. On it:

* Two property tests run 24 random worlds each (three nodes, up to 30% loss, 30% duplication, 20% corruption, reordering and replay). One shows that no packet is delivered twice or altered and that every delivery carries the right sender. The other shows that sessions recover after the faults and a blackout of up to five minutes.
* A removed member loses access at every other node within three probe intervals, with 5% loss, when only one node is given the new list (20 seeds).
* Spoofed inner source addresses and packets for another member are dropped and counted, in both directions.
* A handshake flood does bounded work: garbage costs a hash, well-formed initiations from thousands of addresses cost at most the budget, and a legitimate member restarting during the flood still gets through.
* Clock jumps: forward an hour, wall clock back ten minutes, forward and back a year, and a monotonic clock that runs backwards.
* Both sides starting a handshake at once, 20 seeds, with crossing messages.
* Rekeying under load by time (20,000 packets each way over several rekeys) and by message count: every packet arrives once, in order, and old keys are gone.
* Replayed handshakes, replayed and duplicated data, a peer that roams, a node that restarts, lists that are stale, forged, conflicting or change a node's own address, and a malicious member pushing a bad list.

**Parsers and codecs.** Property tests against reference models and arbitrary bytes for the replay window, the member list format, the wire format, inner frames, hex decoding and the HTTP parser. A sweep that flips every bit of a signed list, and one that corrupts every byte of a Noise handshake message, check that no altered input is accepted.

**The binary.** `tests/cli.rs` runs `pleiades` itself: key files and their permissions, signing, verifying, tampered and truncated lists, bad member specs, and `up`, `status` and `push` failing with one readable line and exit status 1.

**End to end.** `tests/netns.rs` builds four network namespaces joined by a bridge inside one unprivileged user namespace, starts four daemons, and uses `ping` and a TCP transfer checked by SHA-256. It adds delay and loss with `tc netem`, removes a member by giving one node one file, and restarts a node. If the machine forbids unprivileged namespaces it prints a `SKIPPED` line and passes. A run on this machine:

```
e2e: 1. mesh formed: every node connected to the other 3
e2e: 2. ping works between all 12 ordered pairs
e2e: 3. two 16 MiB TCP transfers verified by SHA-256 (OK 16777216 bytes in 1.95s; OK 16777216 bytes in 1.94s)
e2e: 4. 2 ms delay and 1% loss on every interface: ping loss 1.66667% on the bare network, 4% through the mesh
e2e:    8 MiB TCP transfer under loss verified (OK 8388608 bytes in 10.69s)
e2e: 5. list v2 given to n1 only reached n2 and n3; n4 is cut off, n1-n3 still talk
e2e: 6. a restarted node rejoined, with the list it had saved
e2e: all checks passed
```

The ping loss figures come from 300 pings each, so they differ by a few points from run to run.

`cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` are clean, and CI runs both with the tests and a release build.

## Measured results

RESULTS_BENCH

## Design decisions

* **Noise IK through `snow`, no cryptography of my own.** Nodes know each other's keys in advance, so IK costs one round trip and hides the initiator's identity from observers. Nonces, the replay window and the cookie scheme are mine; the primitives and the handshake are not.
* **A signed list, not a coordinator.** Nothing is online except the members. Revoking a machine means signing one file. The cost is that revocation spreads by gossip, not instantly, and that the network key is a single high-value secret.
* **Address ownership is part of the list.** One check on every packet stops a member sending as another, without a firewall on each host.
* **No I/O in the core.** The protocol takes the time as an argument and draws randomness from a seed, so a failing simulation replays exactly.
* **The view is a read-only snapshot.** The web page and `status` read a JSON snapshot published four times a second. They never touch the packet path, and the TCP listener serves loopback only.

## Limits

* IPv4 only. No NAT traversal and no relays: at least one side of every pair must be reachable at a fixed UDP endpoint.
* One thread handles all packets, one packet per system call. There is no GSO or `sendmmsg` batching, so throughput is limited by per-packet cost.
* A node whose clock is set back behind the timestamps it sent before a restart is refused by its peers until the clock catches up.
* A list that changes a running node's own address or the subnet is refused by that node until it is restarted.
* `snow` does not wipe its handshake state. Session keys are overwritten when a session ends; the chaining key and ephemeral keys of a finished handshake are not.
* Revocation is gossip. A node that is partitioned keeps trusting a removed member until it receives the new list.
* The overlay is flat: every member can reach every port on every other member's private address.
* The web view has no authentication. It binds to loopback and checks the `Host` header, but any local user can read it.
* The network key cannot be rotated in band. Replacing it means a new key, a new list and a restart of every node.
* No independent audit of the code or the protocol around Noise.

## Licence

MIT or Apache-2.0, at your option.
