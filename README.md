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
sudo pleiades status --watch
```

A member with no endpoint (`beta` above) can still connect out to members that have one. To add or remove a machine, edit the list, sign it again with a higher `--version`, and hand it to any one running node:

```
sudo pleiades push members-v2.signed
```

`status` and `push` talk to the running node through a control socket. A node started with `sudo` creates it as `/run/pleiades/pleiades0.sock`, owned by root with mode 0600, so these two commands need `sudo` as well. A node started by another user (for example with only `CAP_NET_ADMIN`) puts it in `$XDG_RUNTIME_DIR`. There is no fallback to `/tmp`, and if neither place is available `up` stops and asks for `--control PATH`. If the socket exists but cannot be read, the command says so and exits with status 1.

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

**End to end.** `tests/netns.rs` builds four network namespaces joined by a bridge inside one unprivileged user namespace, starts four daemons, and uses `ping` and a TCP transfer checked by SHA-256. It adds delay and loss with `tc netem`, removes a member by giving one node one file, and restarts a node. One of the four has no endpoint in the list, like a machine behind NAT, so it dials out and the others cannot dial it. If the machine forbids unprivileged namespaces it prints a `SKIPPED` line and passes. A run on this machine:

```
e2e: 1. mesh formed: every node connected to the other 3, including n4, which has no endpoint in the list
e2e: 2. ping works between all 12 ordered pairs
e2e: 3. two 16 MiB TCP transfers verified by SHA-256 (OK 16777216 bytes in 0.45s; OK 16777216 bytes in 0.48s)
e2e: 4. 2 ms delay and 1% loss on every interface: ping loss 5.33333% on the bare network, 3.66667% through the mesh
e2e:    8 MiB TCP transfer under loss verified (OK 8388608 bytes in 8.63s)
e2e: 5. list v2 given to n1 only reached n2 and n3; n4 is cut off, n1-n3 still talk
e2e: 6. a restarted node rejoined, with the list it had saved
e2e: all checks passed
```

The ping loss figures come from 300 pings each, so they differ by a few points from run to run.

`cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` are clean, and CI runs both with the tests and a release build.

## Measured results

Reproduce with `scripts/bench.sh` (add `WG=/path/to/wg` to include kernel WireGuard). It builds the release binary, runs the protocol core with no system calls, then builds two network namespaces joined by a veth pair and measures the same TCP transfer (a Python sender and receiver, three alternating rounds of 5 s per path), 500 pings and the daemons' CPU time. Everything runs in a private user and network namespace, and it finishes in about two minutes.

**Conditions, which matter.** The figures below come from one run on an Intel i7-13620H laptop (Linux 7.3.9), restricted to 6 of its 16 threads at low priority, while other programs kept all 16 busy: the load average was 26 at the start and 24 at the end. Between rounds of the same path, throughput varied by an order of magnitude (the bare veth pair ran between 1.7 and 18.6 Gbit/s), so treat the throughput column as "what a starved process got", not as what the code can do. An earlier run of an earlier build of the same script, at a load of about 15, gave 1.8 Gbit/s through pleiades. I did not tune either side. Kernel WireGuard is `wg` 1.0.20260223 from the Arch package, with the same MTU of 1420.

```
== protocol core, no system calls (examples/core_bench.rs)
handshake_cpu_us=3141.5            # a full handshake, both sides
handshakes_per_s_per_core=318
cipher_seal_gbit_s=1.55            # ChaCha20-Poly1305 alone, 1408-byte messages
cipher_open_gbit_s=1.67
encrypt_ns_per_packet=17033        # the whole send path for a 1400-byte packet
decrypt_ns_per_packet=17149        # the whole receive path
encrypt_gbit_s=0.66
decrypt_gbit_s=0.65

== results (load average now: 24.05 25.28 26.47; 3 rounds of 5 s per path)
| path               |   Gbit/s |       range | ping avg ms | ping max ms |
| veth, no tunnel    |    10.91 | 1.676-18.617 |      0.028 |      0.054 |
| pleiades           |     0.16 | 0.129-0.207 |      0.122 |      0.563 |
| kernel WireGuard   |    0.711 | 0.697-0.862 |      0.175 |      0.522 |

added ping latency, pleiades over veth: 0.094 ms
handshake as measured by the initiator: 10.995 ms; both nodes connected 2395 ms after the processes started
pleiades CPU while carrying TCP: 7.5 s for 0.32 GB, both daemons together: 23.63 CPU-seconds per GB
```

What can be said from this:

* The cipher is the largest single cost. It alone runs at 1.6 Gbit/s on this loaded machine and the whole packet path at 0.65 Gbit/s. I have not profiled the difference, and at this load two consecutive loops of the same work differ by a similar amount. The daemon is single-threaded with one system call per packet, so it will not match a kernel implementation that spreads work over cores.
* On this run kernel WireGuard carried more traffic than pleiades, and pleiades added about 0.09 ms to a ping on the same host. Neither number is reliable at this load.
* The initiator saw a handshake complete in 11 ms, against 3 ms of CPU for both sides in the core benchmark.
* The ping columns are 500 pings 10 ms apart, sent while the paths carried no other traffic.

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
