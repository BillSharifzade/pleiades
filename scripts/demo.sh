#!/usr/bin/env bash
# Starts a six-node mesh in private network namespaces, with different latencies and some traffic,
# and serves the live view of node 1 on 127.0.0.1:41601 (inside the namespace).
#
#   scripts/demo.sh                 run until interrupted, printing the status table of node 1 every few seconds
#   SHOT=out.png scripts/demo.sh    wait for the mesh to settle, save a screenshot of the web view, and exit
#   SHOT_WIDTH=420 SHOT=narrow.png scripts/demo.sh    the same at a phone width
#
# Set NO_BUILD=1 to use binaries you built already. Needs cargo, python3, ip, tc, ping, unprivileged user namespaces. Touches nothing on the host network.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

if [ -z "${PLEIADES_DEMO_INNER:-}" ]; then
  [ -n "${NO_BUILD:-}" ] || cargo build --release --locked --bin pleiades >&2
  exec env PLEIADES_DEMO_INNER=1 unshare -Urnm bash "$0" "$@"
fi

BIN=$ROOT/target/release/pleiades
N=6
WORK=$(mktemp -d)
# one-way delay in ms added on each node's link, so the picture has some depth
DELAY=(0 6 14 3 38 22 9)
NSPID=()
PIDS=()
cleanup() { for p in "${PIDS[@]:-}" "${NSPID[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
in_ns() { local i=$1; shift; nsenter -t "${NSPID[$i]}" -n -- "$@"; }

ip link set lo up
ip link add br0 type bridge
ip link set br0 up
for i in $(seq 1 $N); do
  unshare -n sleep 3600 &
  NSPID[$i]=$!
  while [ "$(readlink /proc/${NSPID[$i]}/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.02; done
  ip link add "vh$i" type veth peer name "vn$i"
  ip link set "vh$i" master br0
  ip link set "vh$i" up
  ip link set "vn$i" netns "${NSPID[$i]}"
  in_ns "$i" ip link set lo up
  in_ns "$i" ip link set "vn$i" name eth0
  in_ns "$i" ip addr add "192.168.50.$i/24" dev eth0
  in_ns "$i" ip link set eth0 up
  if [ "${DELAY[$i]}" -gt 0 ]; then tc qdisc add dev "vh$i" root netem delay "${DELAY[$i]}ms" 2>/dev/null || true; fi
done

"$BIN" keygen "$WORK/net.key" --network >/dev/null
specs=()
for i in $(seq 1 $N); do
  pub=$("$BIN" keygen "$WORK/n$i.key")
  specs+=(--member "node$i=$pub@10.77.0.$i@192.168.50.$i:51820")
done
"$BIN" draft --label demo "${specs[@]}" >"$WORK/list.txt"
"$BIN" sign --key "$WORK/net.key" "$WORK/list.txt" -o "$WORK/list.signed" 2>/dev/null
for i in $(seq 1 $N); do
  cp "$WORK/list.signed" "$WORK/m$i.signed"
  in_ns "$i" "$BIN" up --key "$WORK/n$i.key" --network-key "$WORK/net.key.pub" --members "$WORK/m$i.signed" \
    --iface plt0 --control "$WORK/c$i.sock" --web "127.0.0.1:41601" >"$WORK/log$i" 2>&1 &
  PIDS+=("$!")
done

# Steady background traffic between a few pairs, so the particles and rates are real.
for pair in "1 2" "3 1" "1 4" "5 1" "1 6" "2 5" "4 6" "3 6"; do
  set -- $pair
  in_ns "$1" ping -i 0.2 -s 1300 -q "10.77.0.$2" >/dev/null 2>&1 &
  PIDS+=("$!")
done

echo "demo: waiting for the mesh to form" >&2
for _ in $(seq 1 120); do
  [ "$("$BIN" status --control "$WORK/c1.sock" 2>/dev/null | grep -c ' connected ')" -eq $((N - 1)) ] && break
  sleep 0.5
done
sleep 25

if [ -n "${SHOT:-}" ]; then
  W=${SHOT_WIDTH:-1280}
  H=${SHOT_HEIGHT:-860}
  in_ns 1 google-chrome-stable --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
    --user-data-dir="$WORK/chrome" --window-size="$W,$H" --virtual-time-budget=6000 \
    --screenshot="$SHOT" "http://127.0.0.1:41601/" >/dev/null 2>&1
  [ -n "${SHOT_TEXT:-}" ] && "$BIN" status --control "$WORK/c1.sock" >"$SHOT_TEXT"
  exit 0
fi

echo "demo: view at http://127.0.0.1:41601/ (inside node 1's namespace); Ctrl-C to stop" >&2
while true; do
  "$BIN" status --control "$WORK/c1.sock" || true
  sleep 5
done
