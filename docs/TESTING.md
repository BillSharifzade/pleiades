# Testing

`cargo test` runs 107 tests: 97 in the library, 9 that drive the real binary, and 1 end-to-end test in network namespaces. `cargo test --lib --no-default-features` runs the library tests with the pure Rust cipher.

**Protocol, on a simulator.** `src/sim.rs` is an in-memory network with a fake clock. It loses, duplicates, reorders, corrupts and replays datagrams, and it runs hours of protocol time in milliseconds. Every run is seeded, so a failure replays exactly. On it:

* Two property tests run 24 random worlds each (three nodes, up to 30% loss, 30% duplication, 20% corruption, reordering and replay). One shows that no packet is delivered twice or altered and that every delivery carries the right sender. The other shows that sessions recover after the faults and a blackout of up to five minutes.
* A removed member loses access at every other node within three probe intervals, with 5% loss, when only one node is given the new list (20 seeds).
* A forged handshake response that arrives before the genuine one is dropped and the handshake still completes.
* A list that moves an address from one member to another (the new owner listed before or after the old one), swaps two addresses, or reuses a removed member's address leaves every member routable.
* Spoofed inner source addresses and packets for another member are dropped and counted, in both directions.
* A handshake flood does bounded work: garbage costs a hash, well-formed initiations from thousands of addresses cost at most the budget, and a legitimate member restarting during the flood still gets through.
* Clock jumps: forward an hour, wall clock back ten minutes, forward and back a year, and a monotonic clock that runs backwards.
* Both sides starting a handshake at once, 20 seeds, with crossing messages.
* Rekeying under load by time (20,000 packets each way over several rekeys) and by message count: every packet arrives once, in order, and old keys are gone.
* Replayed handshakes, replayed and duplicated data, a peer that roams, a node that restarts, lists that are stale, forged, conflicting or change a node's own address, and a malicious member pushing a bad list.

**Parsers and codecs.** Property tests against reference models and arbitrary bytes for the replay window, the member list format, the wire format, inner frames, hex decoding and the HTTP parser. A sweep that flips every bit of a signed list, and one that corrupts every byte of a Noise handshake message, check that no altered input is accepted.

**The binary.** `tests/cli.rs` runs `pleiades` itself: key files and their permissions, signing, verifying, tampered and truncated lists, bad member specs, and `up`, `status` and `push` failing with one readable line and exit status 1. That includes the places `status` looks for a control socket (never `/tmp`), `up` refusing to start where there is no safe place for one, and a socket that exists but cannot be read.

**Files.** Saving the member list replaces the file through a synced temporary file and leaves no temporary behind.

**End to end.** `tests/netns.rs` builds four network namespaces joined by a bridge inside one unprivileged user namespace, starts four daemons, and uses `ping` and a TCP transfer checked by SHA-256. It adds delay and loss with `tc netem`, removes a member by giving one node one file, and restarts a node. One of the four has no endpoint in the list, like a machine behind NAT, so it dials out and the others cannot dial it. If the machine forbids unprivileged namespaces it prints a `SKIPPED` line and passes. Output of a run:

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
