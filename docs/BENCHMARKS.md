# Benchmarks

`scripts/bench.sh` reproduces everything here. Add `WG=/path/to/wg` to include kernel WireGuard. It builds the
release binary, runs the protocol core with no system calls (`examples/core_bench.rs`), then builds two network
namespaces joined by a veth pair and measures the same TCP transfer over three paths (a Python sender and
receiver, three alternating rounds of 5 s per path), 500 pings and the daemons' CPU time. It runs inside a private
user and network namespace and takes about two minutes. `BENCH_SECONDS` and `BENCH_ROUNDS` shorten it.

Two kinds of figure appear, and only one of them can be trusted on a busy machine.

* **CPU time of one thread** (the protocol core). The scheduler counts the time the thread actually ran, so other
  programs on the machine do not change it much. These are the figures in the README.
* **Throughput and latency through the daemon.** These depend on what else is running, on frequency scaling and on
  which cores the processes land on. Between rounds of the same path on a loaded machine they vary by an order of
  magnitude. Quote them only from a run on an idle machine, and read the range column.

## Protocol core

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

The figures below are from one run of the build before the cipher change (pure Rust cipher), on the machine above
with a load average of 24 to 26. They are kept for the shape of the result, not for the numbers: the bare veth
pair ran between 1.7 and 18.6 Gbit/s from one round to the next. Kernel WireGuard is `wg` 1.0.20260223 with the
same MTU of 1420.

```
== results (load average now: 24.05 25.28 26.47; 3 rounds of 5 s per path)
| path               |   Gbit/s |       range | ping avg ms | ping max ms |
| veth, no tunnel    |    10.91 | 1.676-18.617 |      0.028 |      0.054 |
| pleiades           |     0.16 | 0.129-0.207 |      0.122 |      0.563 |
| kernel WireGuard   |    0.711 | 0.697-0.862 |      0.175 |      0.522 |

added ping latency, pleiades over veth: 0.094 ms
handshake as measured by the initiator: 10.995 ms; both nodes connected 2395 ms after the processes started
pleiades CPU while carrying TCP: 7.5 s for 0.32 GB, both daemons together: 23.63 CPU-seconds per GB
```

What can be said from it:

* At that load no throughput comparison is meaningful. A short run at a load average near 6 on the current build
  (one round of one second per path, so only a smoke test of the script) gave pleiades 2.0 and kernel WireGuard
  3.7 Gbit/s.
* The daemon is single-threaded and makes one system call per packet in each direction. It reads from the TUN
  interface without segmentation offload, so a TCP stream arrives in segments of about 1400 bytes, where a
  kernel tunnel can handle segments of up to 64 KB. This is the likely reason why the daemon is far below the
  15 Gbit/s the core can seal and open; it has not been measured separately.
* The initiator saw a handshake complete in 11 ms under that load, and in 1 ms on a quieter machine, against
  about 0.4 ms of CPU for both sides in the core benchmark: the rest is the network and scheduling.
* The ping columns are 500 pings 10 ms apart, sent while the paths carried no other traffic.

## Reproducing

```
scripts/bench.sh                                # everything
WG=/path/to/wg scripts/bench.sh                 # with kernel WireGuard
BENCH_SECONDS=1 BENCH_ROUNDS=1 scripts/bench.sh # a quick check that it works
```

The script ends with the table the README quotes (the protocol core, in CPU time). It needs `cargo`, `python3`,
`ip`, `ping` and unprivileged user namespaces, and touches no interface, route or firewall rule outside its own
namespaces.
