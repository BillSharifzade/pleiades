#!/usr/bin/env bash
# Reproduces every performance figure in the README.
#
#   scripts/bench.sh                 run everything, print the tables
#   BENCH_SECONDS=10 scripts/bench.sh   longer TCP runs (default 8)
#   WG=/path/to/wg scripts/bench.sh     also compare with kernel WireGuard, if the `wg` tool is available
#
# Needs cargo, python3, ip, ping and unprivileged user namespaces. Nothing outside a private
# user and network namespace is touched: no interface, route or firewall rule on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
SECS=${BENCH_SECONDS:-8}

if [ -z "${PLEIADES_BENCH_INNER:-}" ]; then
  cargo build --release --locked --bin pleiades --example core_bench >&2
  echo "== machine"
  echo "cpu:    $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
  echo "cores:  $(nproc)   kernel: $(uname -r)   load average at start: $(cut -d' ' -f1-3 /proc/loadavg)"
  echo
  echo "== protocol core, no system calls (examples/core_bench.rs)"
  ./target/release/examples/core_bench
  echo
  exec env PLEIADES_BENCH_INNER=1 unshare -Urnm bash "$0" "$@"
fi

BIN=$ROOT/target/release/pleiades
WORK=$(mktemp -d)
WG=${WG:-$(command -v wg || true)}
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
in_ns() { local n=$1; shift; nsenter -t "${NS[$n]}" -n -- "$@"; }

ip link set lo up
NS=()
for n in 1 2; do
  unshare -n sleep 3600 &
  NS[$n]=$!
  PIDS+=("$!")
  while [ "$(readlink /proc/${NS[$n]}/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.02; done
  in_ns "$n" ip link set lo up
done
ip link add va type veth peer name vb
ip link set va netns "${NS[1]}"
ip link set vb netns "${NS[2]}"
in_ns 1 ip addr add 192.168.60.1/24 dev va
in_ns 2 ip addr add 192.168.60.2/24 dev vb
in_ns 1 ip link set va up
in_ns 2 ip link set vb up

tcp() { # tcp ADDR_OF_SERVER  -> gbit/s
  local addr=$1 port=$((5100 + RANDOM % 500))
  in_ns 2 python3 scripts/netbench.py serve "$addr" "$port" "$SECS" >"$WORK/srv" &
  local s=$!
  sleep 0.5
  in_ns 1 python3 scripts/netbench.py send "$addr" "$port" "$SECS"
  wait "$s"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["gbit_s"])' "$WORK/srv"
}
lat() { # lat ADDR -> "avg max mdev" in ms
  in_ns 1 ping -c 400 -i 0.02 -q "$1" | awk -F'[/ =]+' '/^rtt/ { printf "%s %s %s", $6, $7, $8 }'
}
cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }

echo "== underlay (veth pair, MTU 1500)"
BASE_TCP=$(tcp 192.168.60.2)
read -r BASE_AVG BASE_MAX BASE_MDEV <<<"$(lat 192.168.60.2)"
echo "tcp ${BASE_TCP} Gbit/s   ping avg ${BASE_AVG} ms  max ${BASE_MAX} ms"

# --- pleiades -----------------------------------------------------------------------------------
"$BIN" keygen "$WORK/net.key" --network >/dev/null
pub1=$("$BIN" keygen "$WORK/n1.key")
pub2=$("$BIN" keygen "$WORK/n2.key")
"$BIN" draft --label bench --member "n1=$pub1@10.77.0.1@192.168.60.1:51820" --member "n2=$pub2@10.77.0.2@192.168.60.2:51820" >"$WORK/list.txt"
"$BIN" sign --key "$WORK/net.key" "$WORK/list.txt" -o "$WORK/list.signed" 2>/dev/null
T0=$(date +%s%N)
for n in 1 2; do
  cp "$WORK/list.signed" "$WORK/m$n.signed"
  in_ns "$n" "$BIN" up --key "$WORK/n$n.key" --network-key "$WORK/net.key.pub" --members "$WORK/m$n.signed" \
    --iface plt0 --control "$WORK/c$n.sock" >"$WORK/log$n" 2>&1 &
  PIDS+=("$!")
  PL[$n]=$!
done
until "$BIN" status --control "$WORK/c1.sock" 2>/dev/null | grep -q ' connected ' &&
  "$BIN" status --control "$WORK/c2.sock" 2>/dev/null | grep -q ' connected '; do
  sleep 0.02
  [ $(( $(date +%s%N) - T0 )) -lt 20000000000 ] || { echo "mesh did not form" >&2; exit 1; }
done
T_UP=$(( ($(date +%s%N) - T0) / 1000000 ))
HS=$("$BIN" status --control "$WORK/c1.sock" --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
vals = [p["handshake_ms"] for p in s["peers"] if p["handshake_ms"] is not None]
print(vals[0] if vals else "")')
HS2=$("$BIN" status --control "$WORK/c2.sock" --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
vals = [p["handshake_ms"] for p in s["peers"] if p["handshake_ms"] is not None]
print(vals[0] if vals else "")')
HS=${HS:-$HS2}
echo "== pleiades (TUN MTU 1420)"
echo "both nodes connected ${T_UP} ms after launch; handshake measured by the initiator: ${HS} ms"

C1=$(cpu_ticks "${PL[1]}"); C2=$(cpu_ticks "${PL[2]}")
MESH_TCP=$(tcp 10.77.0.2)
C1b=$(cpu_ticks "${PL[1]}"); C2b=$(cpu_ticks "${PL[2]}")
HZ=$(getconf CLK_TCK)
CPU_S=$(awk -v a="$C1" -v b="$C1b" -v c="$C2" -v d="$C2b" -v hz="$HZ" 'BEGIN { printf "%.2f", ((b - a) + (d - c)) / hz }')
BYTES=$(awk -v g="$MESH_TCP" -v s="$SECS" 'BEGIN { printf "%.0f", g * 1e9 / 8 * s }')
CPU_PER_GB=$(awk -v c="$CPU_S" -v b="$BYTES" 'BEGIN { printf "%.2f", c / (b / 1e9) }')
read -r MESH_AVG MESH_MAX MESH_MDEV <<<"$(lat 10.77.0.2)"
echo "tcp ${MESH_TCP} Gbit/s   ping avg ${MESH_AVG} ms  max ${MESH_MAX} ms   cpu ${CPU_S} s for both daemons over ${SECS} s (${CPU_PER_GB} cpu-s per GB)"

kill "${PL[1]}" "${PL[2]}" 2>/dev/null || true
wait "${PL[1]}" "${PL[2]}" 2>/dev/null || true

# --- kernel WireGuard, if its tool is here -----------------------------------------------------------
WG_TCP=; WG_AVG=
if [ -n "$WG" ] && in_ns 1 ip link add wgtest type wireguard 2>/dev/null; then
  in_ns 1 ip link del wgtest
  k1=$("$WG" genkey); k2=$("$WG" genkey)
  p1=$(printf '%s' "$k1" | "$WG" pubkey); p2=$(printf '%s' "$k2" | "$WG" pubkey)
  printf '%s' "$k1" >"$WORK/wg1.key"; printf '%s' "$k2" >"$WORK/wg2.key"
  for n in 1 2; do
    in_ns "$n" ip link add wg0 type wireguard
    in_ns "$n" ip addr add "10.88.0.$n/24" dev wg0
    in_ns "$n" ip link set wg0 mtu 1420
  done
  in_ns 1 "$WG" set wg0 private-key "$WORK/wg1.key" listen-port 51821 peer "$p2" allowed-ips 10.88.0.2/32 endpoint 192.168.60.2:51821
  in_ns 2 "$WG" set wg0 private-key "$WORK/wg2.key" listen-port 51821 peer "$p1" allowed-ips 10.88.0.1/32 endpoint 192.168.60.1:51821
  for n in 1 2; do in_ns "$n" ip link set wg0 up; done
  in_ns 1 ping -c 2 -W 3 -q 10.88.0.2 >/dev/null
  echo "== kernel WireGuard (MTU 1420)"
  WG_TCP=$(tcp 10.88.0.2)
  read -r WG_AVG WG_MAX WG_MDEV <<<"$(lat 10.88.0.2)"
  echo "tcp ${WG_TCP} Gbit/s   ping avg ${WG_AVG} ms  max ${WG_MAX} ms"
else
  echo "== kernel WireGuard: skipped (no usable \`wg\` tool; set WG=/path/to/wg)"
fi

echo
echo "== table (load average at end: $(cut -d' ' -f1-3 /proc/loadavg), ${SECS} s per TCP run)"
printf '| %-22s | %12s | %14s | %14s |\n' path "TCP Gbit/s" "ping avg ms" "ping max ms"
printf '| %-22s | %12s | %14s | %14s |\n' "veth, no tunnel" "$BASE_TCP" "$BASE_AVG" "$BASE_MAX"
printf '| %-22s | %12s | %14s | %14s |\n' "pleiades" "$MESH_TCP" "$MESH_AVG" "$MESH_MAX"
[ -n "$WG_TCP" ] && printf '| %-22s | %12s | %14s | %14s |\n' "kernel WireGuard" "$WG_TCP" "$WG_AVG" "$WG_MAX"
echo
echo "added latency, pleiades vs veth: $(awk -v a="$MESH_AVG" -v b="$BASE_AVG" 'BEGIN { printf "%.3f", a - b }') ms (average of 400 pings)"
echo "handshake, as seen by the initiator: ${HS} ms; both nodes connected ${T_UP} ms after launching the processes"
echo "pleiades CPU: ${CPU_S} s for ${SECS} s of TCP (both daemons together), ${CPU_PER_GB} CPU-seconds per GB"
