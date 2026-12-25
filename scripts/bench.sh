#!/usr/bin/env bash
# Reproduces the performance figures in the README and docs/BENCHMARKS.md.
#
#   scripts/bench.sh                 run everything, print the tables
#   BENCH_SECONDS=10 scripts/bench.sh   longer TCP runs (default 5 s, three alternating rounds per path)
#   WG=/path/to/wg scripts/bench.sh     also compare with kernel WireGuard, if the `wg` tool is available
#
# Set NO_BUILD=1 to use binaries you built already. Needs cargo, python3, ip, ping and unprivileged user namespaces. Nothing outside a private
# user and network namespace is touched: no interface, route or firewall rule on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
SECS=${BENCH_SECONDS:-5}
ROUNDS=${BENCH_ROUNDS:-3}

if [ -z "${PLEIADES_BENCH_INNER:-}" ]; then
  [ -n "${NO_BUILD:-}" ] || cargo build --release --locked --bin pleiades --example core_bench >&2
  echo "== machine"
  echo "cpu:    $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
  echo "cores:  $(nproc)   kernel: $(uname -r)   load average at start: $(cut -d' ' -f1-3 /proc/loadavg)"
  echo
  echo "== protocol core, no system calls (examples/core_bench.rs)"
  CORE=$(./target/release/examples/core_bench)
  echo "$CORE"
  echo
  exec env PLEIADES_BENCH_INNER=1 PLEIADES_BENCH_CORE="$CORE" unshare -Urnm bash "$0" "$@"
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

tcp() { # tcp SERVER_ADDR -> "gbit_s bytes"
  local addr=$1 port=$((5100 + RANDOM % 500))
  in_ns 2 python3 scripts/netbench.py serve "$addr" "$port" "$SECS" >"$WORK/srv" &
  local s=$!
  sleep 0.5
  in_ns 1 python3 scripts/netbench.py send "$addr" "$port" "$SECS"
  wait "$s"
  python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); print(j["gbit_s"], j["bytes"])' "$WORK/srv"
}
lat() { # lat ADDR -> "avg max" in ms, 500 pings 10 ms apart
  in_ns 1 ping -c 500 -i 0.01 -q "$1" | awk -F'[/ =]+' '/^rtt/ { printf "%s %s", $6, $7 }'
}
cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }
median() { sort -g | awk '{ a[NR] = $1 } END { print a[int((NR + 1) / 2)] }'; }
range() { sort -g | awk '{ a[NR] = $1 } END { printf "%s-%s", a[1], a[NR] }'; }

# --- pleiades -----------------------------------------------------------------------------------
"$BIN" keygen "$WORK/net.key" --network >/dev/null
pub1=$("$BIN" keygen "$WORK/n1.key")
pub2=$("$BIN" keygen "$WORK/n2.key")
"$BIN" draft --label bench --member "n1=$pub1@10.77.0.1@192.168.60.1:51820" --member "n2=$pub2@10.77.0.2@192.168.60.2:51820" >"$WORK/list.txt"
"$BIN" sign --key "$WORK/net.key" "$WORK/list.txt" -o "$WORK/list.signed" 2>/dev/null
T0=$(date +%s%N)
PL=()
for n in 1 2; do
  cp "$WORK/list.signed" "$WORK/m$n.signed"
  in_ns "$n" "$BIN" up --key "$WORK/n$n.key" --network-key "$WORK/net.key.pub" --members "$WORK/m$n.signed" \
    --iface plt0 --control "$WORK/c$n.sock" >"$WORK/log$n" 2>&1 &
  PL[$n]=$!
  PIDS+=("$!")
done
until "$BIN" status --control "$WORK/c1.sock" 2>/dev/null | grep -q ' connected ' &&
  "$BIN" status --control "$WORK/c2.sock" 2>/dev/null | grep -q ' connected '; do
  sleep 0.02
  [ $(( $(date +%s%N) - T0 )) -lt 20000000000 ] || { echo "mesh did not form" >&2; exit 1; }
done
T_UP=$(( ($(date +%s%N) - T0) / 1000000 ))
hs_of() {
  "$BIN" status --control "$1" --json | python3 -c '
import json, sys
vals = [p["handshake_ms"] for p in json.load(sys.stdin)["peers"] if p["handshake_ms"] is not None]
print(vals[0] if vals else "")'
}
HS=$(hs_of "$WORK/c1.sock")
[ -n "$HS" ] || HS=$(hs_of "$WORK/c2.sock")

# --- kernel WireGuard, if its tool is here -----------------------------------------------------------
WG_ON=
if [ -n "$WG" ] && in_ns 1 ip link add wgtest type wireguard 2>/dev/null; then
  in_ns 1 ip link del wgtest
  k1=$("$WG" genkey); k2=$("$WG" genkey)
  p1=$(printf '%s' "$k1" | "$WG" pubkey); p2=$(printf '%s' "$k2" | "$WG" pubkey)
  printf '%s\n' "$k1" >"$WORK/wg1.key"; printf '%s\n' "$k2" >"$WORK/wg2.key"
  for n in 1 2; do
    in_ns "$n" ip link add wg0 type wireguard
    in_ns "$n" ip addr add "10.88.0.$n/24" dev wg0
    in_ns "$n" ip link set wg0 mtu 1420
  done
  in_ns 1 "$WG" set wg0 private-key "$WORK/wg1.key" listen-port 51821 peer "$p2" allowed-ips 10.88.0.2/32 endpoint 192.168.60.2:51821
  in_ns 2 "$WG" set wg0 private-key "$WORK/wg2.key" listen-port 51821 peer "$p1" allowed-ips 10.88.0.1/32 endpoint 192.168.60.1:51821
  for n in 1 2; do in_ns "$n" ip link set wg0 up; done
  in_ns 1 ping -c 2 -W 3 -q 10.88.0.2 >/dev/null && WG_ON=1
fi

# --- alternate paths round by round so a busy machine hurts all of them alike -----------------------------
declare -A G
CPU_TICKS=0
MESH_BYTES=0
for r in $(seq 1 "$ROUNDS"); do
  read -r g _ <<<"$(tcp 192.168.60.2)"; G[base]+="$g "
  c0=$(( $(cpu_ticks "${PL[1]}") + $(cpu_ticks "${PL[2]}") ))
  read -r g b <<<"$(tcp 10.77.0.2)"; G[mesh]+="$g "
  CPU_TICKS=$(( CPU_TICKS + $(cpu_ticks "${PL[1]}") + $(cpu_ticks "${PL[2]}") - c0 ))
  MESH_BYTES=$(( MESH_BYTES + b ))
  if [ -n "$WG_ON" ]; then read -r g _ <<<"$(tcp 10.88.0.2)"; G[wg]+="$g "; fi
done
read -r BASE_AVG BASE_MAX <<<"$(lat 192.168.60.2)"
read -r MESH_AVG MESH_MAX <<<"$(lat 10.77.0.2)"
[ -n "$WG_ON" ] && read -r WG_AVG WG_MAX <<<"$(lat 10.88.0.2)"
CPU_S=$(awk -v t="$CPU_TICKS" -v hz="$(getconf CLK_TCK)" 'BEGIN { printf "%.1f", t / hz }')
CPU_PER_GB=$(awk -v c="$CPU_S" -v b="$MESH_BYTES" 'BEGIN { printf "%.2f", c / (b / 1e9) }')

row() { printf '| %-18s | %8s | %11s | %10s | %10s |\n' "$@"; }
echo
echo "== results (load average now: $(cut -d' ' -f1-3 /proc/loadavg); ${ROUNDS} rounds of ${SECS} s per path)"
row path "Gbit/s" "range" "ping avg ms" "ping max ms"
row "veth, no tunnel" "$(echo "${G[base]}" | tr ' ' '\n' | grep . | median)" "$(echo "${G[base]}" | tr ' ' '\n' | grep . | range)" "$BASE_AVG" "$BASE_MAX"
row "pleiades" "$(echo "${G[mesh]}" | tr ' ' '\n' | grep . | median)" "$(echo "${G[mesh]}" | tr ' ' '\n' | grep . | range)" "$MESH_AVG" "$MESH_MAX"
if [ -n "$WG_ON" ]; then
  row "kernel WireGuard" "$(echo "${G[wg]}" | tr ' ' '\n' | grep . | median)" "$(echo "${G[wg]}" | tr ' ' '\n' | grep . | range)" "$WG_AVG" "$WG_MAX"
else
  echo "(kernel WireGuard not measured: no \`wg\` tool; run with WG=/path/to/wg to include it)"
fi
echo
echo "added ping latency, pleiades over veth: $(awk -v a="$MESH_AVG" -v b="$BASE_AVG" 'BEGIN { printf "%.3f", a - b }') ms"
echo "handshake as measured by the initiator: ${HS} ms; both nodes connected ${T_UP} ms after the processes started"
echo "pleiades CPU while carrying TCP: ${CPU_S} s for $(awk -v b="$MESH_BYTES" 'BEGIN { printf "%.2f", b / 1e9 }') GB, both daemons together: ${CPU_PER_GB} CPU-seconds per GB"
echo

# The two tables below are the ones the README and docs/BENCHMARKS.md quote.
core() { printf '%s\n' "$PLEIADES_BENCH_CORE" | awk -F= -v k="$1" '$1 == k { print $2 }'; }
echo "== protocol core, CPU time of one thread: independent of how busy the machine is (timer: $(core timer))"
printf '| %-34s | %-26s |\n' step cost
printf '| %-34s | %-26s |\n' "full handshake, both sides" "$(awk -v u="$(core handshake_cpu_us)" 'BEGIN { printf "%.0f us (%.0f per second)", u, 1e6 / u }')"
printf '| %-34s | %-26s |\n' "send path, $(core packet_bytes)-byte packet" "$(awk -v n="$(core encrypt_ns_per_packet)" -v g="$(core encrypt_gbit_s)" 'BEGIN { printf "%.2f us (%s Gbit/s)", n / 1000, g }')"
printf '| %-34s | %-26s |\n' "receive path, $(core packet_bytes)-byte packet" "$(awk -v n="$(core decrypt_ns_per_packet)" -v g="$(core decrypt_gbit_s)" 'BEGIN { printf "%.2f us (%s Gbit/s)", n / 1000, g }')"
printf '| %-34s | %-26s |\n' "ChaCha20-Poly1305 alone, seal" "$(core cipher_seal_gbit_s) Gbit/s"
printf '| %-34s | %-26s |\n' "ChaCha20-Poly1305 alone, open" "$(core cipher_open_gbit_s) Gbit/s"
