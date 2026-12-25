# Benchmarks

`scripts/bench.sh` reproduces everything here. Add `WG=/path/to/wg` to include kernel WireGuard. It builds the
release binary, runs the protocol core with no system calls (`examples/core_bench.rs`), then builds two network
namespaces joined by a veth pair and measures the same TCP transfer over three paths (a Python sender and
receiver, three alternating rounds of 5 s per path), 500 pings and the daemons' CPU time. It runs inside a private
user and network namespace and takes about two minutes. `BENCH_SECONDS` and `BENCH_ROUNDS` shorten it.

Two kinds of figure appear, and only one of them can be trusted on a busy machine.

* **CPU time of one thread** (the protocol core). The scheduler counts the time the thread actually ran, so other
  programs on the machine do not change it much.
* **Throughput and latency through the daemon.** These depend on what else is running, on frequency scaling and on
  which cores the processes land on. Between rounds of the same path on a loaded machine they vary by an order of
  magnitude. Quote them only from a run on an idle machine, and read the range column.

## Protocol core

The run quoted in the README, on an otherwise idle machine: 332 µs for a full handshake (both sides), 0.82 µs to send
and 0.74 µs to receive a 1400-byte packet, 15.7 Gbit/s to seal and 16.1 Gbit/s to open with the cipher alone.

The comparison of the two ciphers comes from an earlier, busier session.

Machine: Intel i7-13620H, Linux 7.3.9, restricted to 6 of its 16 threads at low priority, with other programs
running. `core_bench` was built twice, with the pure Rust ChaCha20-Poly1305 and with the `ring` feature, and the two
binaries were run alternately four times. Times are thread CPU time per 1400-byte packet. The send path is
framing, padding, the routing lookup, sealing and building the datagram. The receive path is parsing, the replay
check, opening and delivery.

| | pure Rust cipher | `ring` cipher |
|---|---|---|
| send path, per packet | 2.09, 2.57, 2.28, 2.19 µs | 0.78, 0.86, 0.76, 0.79 µs |
| receive path, per packet | 2.13, 2.45, 2.16, 2.10 µs | 0.77, 0.82, 0.82, 0.76 µs |
| cipher alone, seal 1408 bytes | 5.42, 5.32, 5.18, 5.42 Gbit/s | 15.7, 14.5, 15.2, 15.2 Gbit/s |
| cipher alone, open 1408 bytes | 5.48, 5.00, 5.27, 5.48 Gbit/s | 16.6, 15.7, 16.1, 16.6 Gbit/s |
| full handshake, both sides | 349, 392, 366, 385 µs | 362, 406, 379, 342 µs |

The `ring` cipher makes the per-packet path about 2.7 times cheaper, and the handshake is unchanged, as expected:
a handshake is about ten X25519 operations across the two sides and the cipher barely appears in it. The feature is on by default.

**Where the rest of the per-packet time goes.** Almost nowhere. With the `ring` cipher the whole send path costs
0.78 µs and sealing alone costs 0.74 µs (1408 bytes at 15.2 Gbit/s); with the pure Rust cipher the figures are
2.2 µs and 2.3 µs. Everything that is not the cipher (frame encoding, padding, the address lookup, the session
choice, the counter, the datagram buffer) adds up to under 0.1 µs, which is inside the spread between runs. There
is nothing left in the core to optimise that would show up next to the daemon's system calls. This was found by
subtracting the cipher-only loop from the whole path, because `perf` is not installed here; it is not a profile.

**Method note.** Per-packet times taken with the wall clock on a machine with a load average above 20 came out at
about 17 µs for the same code that measures 2.2 µs in CPU time: the wall clock measured the time the thread
spent waiting for a core. `core_bench` therefore reads the thread's CPU time from `/proc/thread-self/schedstat`
twice per batch of 500 packets, and uses the wall clock only if that file is missing (it prints `timer=wall`).

## Through the daemon

Intel i7-13620H laptop, Linux 7.3.9, ten hardware threads for the daemons and the TCP programs, no other program using
more than a few percent of the CPU. Kernel WireGuard is `wg` 1.0.20260223 with the same MTU of 1420; its kernel threads
may use all 16 hardware threads.

```
== results (3 rounds of 5 s per path)
| path               |   Gbit/s |       range | ping avg ms | ping max ms |
| veth, no tunnel    |    61.82 | 26.431-65.701 |      0.003 |      0.027 |
| pleiades           |    3.071 | 3.022-3.076 |      0.038 |      0.222 |
| kernel WireGuard   |     3.07 | 3.058-3.097 |      0.063 |      0.467 |

added ping latency, pleiades over veth: 0.035 ms
handshake as measured by the initiator: 0.314 ms; both nodes connected 305 ms after the processes started
pleiades CPU while carrying TCP: 23.4 s for 5.74 GB, both daemons together: 4.08 CPU-seconds per GB
```

The equal medians are a coincidence. A second run with 4-second rounds, alternating the two tunnels, gave:

| | round 1 | round 2 | round 3 | four streams at once |
|---|---|---|---|---|
| pleiades | 3.87 | 3.69 | 2.95 | 2.82 |
| kernel WireGuard | 3.13 | 2.32 | 2.31 | 2.30 |

What can be said from it:

* Every path slowed down over a few minutes of load, the one without a tunnel too: 62 Gbit/s in the first run, 26 to
  28 at the end of the second. Heat is the likely cause; clock speeds were not recorded. Compare the paths within a
  run, not between runs.
* While carrying one stream, the whole machine used about 2.5 cores with pleiades and 4.7 with WireGuard, including the
  Python sender and receiver. WireGuard hands packets to every core, which pays off when the two ends are separate
  machines with cores to spare. Here both ends share one power budget.
* So this is a comparison for one laptop talking to itself. It does not show how the two compare over a real network,
  with many peers, or on a server.
* Each daemon was busy for about three quarters of one core. It makes one system call per packet in each direction and
  reads from the TUN interface without segmentation offload, so a TCP stream arrives in segments of about 1400 bytes.
* The ping columns are 500 pings 10 ms apart, sent while the paths carried no other traffic.

## Reproducing

```
scripts/bench.sh                                # everything
WG=/path/to/wg scripts/bench.sh                 # with kernel WireGuard
BENCH_SECONDS=1 BENCH_ROUNDS=1 scripts/bench.sh # a quick check that it works
```

The script ends with the protocol core table, in CPU time. It needs `cargo`, `python3`,
`ip`, `ping` and unprivileged user namespaces, and touches no interface, route or firewall rule outside its own
namespaces.
