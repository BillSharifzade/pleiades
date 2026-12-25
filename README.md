# pleiades

A small encrypted mesh network: machines that share a signed member list get private addresses and talk to each other directly over UDP.

![The live view of one node in a six-node mesh: the node at the centre, its peers placed by round-trip time on a log scale, traffic moving along the links](assets/constellation.png)

*The live view of node1 in a six-node mesh, from `scripts/demo.sh`. Distance from the centre is round-trip time on a log scale. Edges between other members are what those members report about themselves.*

There has been no independent audit. Read [the threat model](docs/DESIGN.md#9-threat-model) before relying on it.

## Try it

You need Linux, a stable Rust toolchain (1.98 or newer) with a C compiler, `python3`, `ip` and `ping`. The demo runs in private user and network namespaces. It changes nothing on your network and needs no root.

```
cargo build --release
scripts/demo.sh
```

It starts six nodes with different link delays and some background traffic, and prints node 1's status every few seconds. The live view is at `http://127.0.0.1:21601/` inside node 1's namespace; `SHOT=mesh.png scripts/demo.sh` saves it as a picture instead.

For real machines, one network key signs the list and each machine has its own key (`pleiades` below is `target/release/pleiades`):

```
pleiades keygen network.key --network            # writes network.key and network.key.pub
pleiades keygen alpha.key                        # prints alpha's public key
pleiades draft --label home \
  --member alpha=<alpha public key>@10.77.0.1@203.0.113.5:51820 \
  --member beta=<beta public key>@10.77.0.2 > list.txt
pleiades sign --key network.key list.txt -o members.signed
sudo pleiades up --key alpha.key --network-key network.key.pub --members members.signed --web 127.0.0.1:21600
sudo pleiades status --watch
```

A member with no endpoint (`beta` above) can still connect out to members that have one. To add or remove a machine, edit the list, sign it again with a higher `--version`, and hand it to any one running node:

```
sudo pleiades push members-v2.signed
```

The node checks the signature and the version, adopts the list, and passes it on to the others over their encrypted sessions.

`status` and `push` talk to the running node through a control socket. A node started with `sudo` creates it as `/run/pleiades/pleiades0.sock`, owned by root with mode 0600, so these two commands need `sudo` as well. A node started by another user puts it in `$XDG_RUNTIME_DIR`. There is no fallback to `/tmp`; if neither place is available, `up` stops and asks for `--control PATH`. If the socket exists but cannot be read, the command says so and exits with status 1.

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

`Device` and `Transport` are the extension points. [`examples/in_memory.rs`](examples/in_memory.rs) plugs queues into both and runs two nodes through a handshake and a packet in one process:

```
cargo run --example in_memory
```

## Tests

`cargo test` runs 107 tests: 97 in the library, 9 that drive the real binary, and one end-to-end test that runs four daemons in network namespaces and moves real TCP traffic through the mesh. The protocol is tested on a simulated network with a fake clock that loses, duplicates, reorders, corrupts and replays datagrams; every run is seeded, so a failure replays exactly. [`docs/TESTING.md`](docs/TESTING.md) lists what each group covers and shows the end-to-end output.

## Performance

The protocol core with no system calls, in CPU time of one thread (`examples/core_bench.rs`, i7-13620H):

| | cost |
|---|---|
| full handshake, both sides | 332 µs |
| send path, 1400-byte packet | 0.82 µs (13.7 Gbit/s) |
| receive path, 1400-byte packet | 0.74 µs (15.1 Gbit/s) |

One TCP stream between two network namespaces on that laptop, median of three rounds:

| path | Gbit/s | ping, average |
|---|---|---|
| no tunnel (veth) | 61.8 | 0.003 ms |
| pleiades | 3.07 | 0.038 ms |
| kernel WireGuard | 3.07 | 0.063 ms |

Read the last table with care: both ends and the TCP programs share one laptop, whose speed drops over a few minutes of load, and WireGuard is built to spread over many cores of separate machines. It shows that the daemon keeps up with the kernel in this setup, not that it would elsewhere. The daemon is far slower than the core alone; it makes one system call per packet in each direction.

`scripts/bench.sh` reproduces both tables; [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) has the method and the spread. ChaCha20-Poly1305 comes from `ring` (needs a C compiler); `--no-default-features` uses the pure Rust cipher, about 2.7 times slower per packet.

## Design decisions

* **Noise IK through `snow`, no home-made primitives.** Nodes know each other's keys in advance, so IK costs one round trip and hides the initiator's identity from observers. The primitives and the handshake come from `snow` and `ring`; the nonces, the replay window and the cookie scheme are this project's own and are the parts to review.
* **A signed list, not a coordinator.** Nothing is online except the members. Revoking a machine means signing one file. The cost is that revocation spreads by gossip, not instantly, and that the network key is a single high-value secret.
* **Address ownership is part of the list.** One check on every packet stops a member sending as another, without a firewall on each host.
* **No I/O in the core.** The time is an argument and randomness comes from a seed, so a failing simulation replays exactly.
* **The view is a read-only snapshot.** The web page and `status` read a JSON snapshot published four times a second and never touch the packet path.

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

## Licence

MIT or Apache-2.0, at your option.
