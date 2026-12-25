#!/usr/bin/env bash
# End-to-end test: four nodes in separate network namespaces, ordinary tools over the mesh.
#
# Must run inside `unshare -Urnm` (tests/netns.rs does that): this shell becomes the "switch"
# namespace, each node gets its own network namespace joined to it by a veth pair and a bridge.
# Nothing outside the unprivileged user namespace is touched.
#
#   mesh.sh BIN WORKDIR
set -euo pipefail

BIN=$1
WORK=$2
HERE=$(cd "$(dirname "$0")" && pwd)
N=4
NSPID=()
NODEPID=()

log() { printf 'e2e: %s\n' "$*"; }
fail() {
  printf 'e2e: FAIL: %s\n' "$*" >&2
  for i in $(seq 1 $N); do
    [ -f "$WORK/log$i" ] && { echo "--- node $i log (tail) ---" >&2; tail -n 15 "$WORK/log$i" >&2; }
  done
  exit 1
}
cleanup() {
  for p in "${NODEPID[@]:-}" "${NSPID[@]:-}"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT

in_ns() { local i=$1; shift; nsenter -t "${NSPID[$i]}" -n -- "$@"; }
status() { "$BIN" status --control "$WORK/c$1.sock" 2>/dev/null; }
connected() { status "$1" | grep -c ' connected ' || true; }
wait_for() {
  local what=$1 tries=$2
  shift 2
  for ((t = 0; t < tries; t++)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  fail "timed out waiting for $what"
}
all_connected() { for i in $(seq 1 $N); do [ "$(connected "$i")" -eq $((N - 1)) ] || return 1; done; }

start_node() {
  local i=$1
  in_ns "$i" "$BIN" up --key "$WORK/n$i.key" --network-key "$WORK/net.key.pub" --members "$WORK/m$i.signed" \
    --iface plt0 --control "$WORK/c$i.sock" --web "127.0.0.1:$((21600 + i))" >"$WORK/log$i" 2>&1 &
  NODEPID[$i]=$!
}

# --- topology -------------------------------------------------------------------------------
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
done
in_ns 1 ping -c 1 -W 2 192.168.50.2 >/dev/null || fail "underlay does not work"
log "underlay up: $N namespaces on a bridge"

# --- keys and the signed list -----------------------------------------------------------------
"$BIN" keygen "$WORK/net.key" --network >/dev/null
members=()
members_wo4=()
for i in $(seq 1 $N); do
  pub=$("$BIN" keygen "$WORK/n$i.key")
  # n4 is listed without an endpoint, like a machine behind NAT: it can dial the others but nobody can dial it.
  spec="n$i=$pub@10.77.0.$i"
  [ "$i" -ne 4 ] && spec="$spec@192.168.50.$i:51820"
  members+=(--member "$spec")
  [ "$i" -ne 4 ] && members_wo4+=(--member "$spec")
done
"$BIN" draft --label e2e "${members[@]}" >"$WORK/list.txt"
"$BIN" sign --key "$WORK/net.key" "$WORK/list.txt" -o "$WORK/list1.signed" 2>/dev/null
"$BIN" draft --label e2e "${members_wo4[@]}" >"$WORK/list_wo4.txt"
"$BIN" sign --key "$WORK/net.key" --version 2 "$WORK/list_wo4.txt" -o "$WORK/list2.signed" 2>/dev/null
for i in $(seq 1 $N); do cp "$WORK/list1.signed" "$WORK/m$i.signed"; done
"$BIN" verify --network-key "$WORK/net.key.pub" "$WORK/list1.signed" >/dev/null

# --- 1. the mesh forms ------------------------------------------------------------------------
for i in $(seq 1 $N); do start_node "$i"; done
wait_for "all nodes to see all peers connected" 60 all_connected
log "1. mesh formed: every node connected to the other $((N - 1)), including n4, which has no endpoint in the list"

# --- 2. ping, every ordered pair --------------------------------------------------------------
for i in $(seq 1 $N); do
  for j in $(seq 1 $N); do
    [ "$i" -eq "$j" ] && continue
    in_ns "$i" ping -c 3 -W 2 -q "10.77.0.$j" >/dev/null || fail "ping n$i -> n$j over the mesh"
  done
done
log "2. ping works between all $((N * (N - 1))) ordered pairs"

# --- 3. TCP transfers, two at once ------------------------------------------------------------
SIZE=$((16 * 1024 * 1024))
in_ns 3 python3 "$HERE/xfer.py" serve 10.77.0.3 5001 $SIZE >"$WORK/xfer_a" 2>&1 &
sa=$!
in_ns 2 python3 "$HERE/xfer.py" serve 10.77.0.2 5002 $SIZE >"$WORK/xfer_b" 2>&1 &
sb=$!
sleep 1
in_ns 1 python3 "$HERE/xfer.py" send 10.77.0.3 5001 $SIZE
in_ns 4 python3 "$HERE/xfer.py" send 10.77.0.2 5002 $SIZE
wait "$sa" || fail "transfer n1 -> n3 corrupted or incomplete"
wait "$sb" || fail "transfer n4 -> n2 corrupted or incomplete"
log "3. two 16 MiB TCP transfers verified by SHA-256 ($(cat "$WORK/xfer_a"); $(cat "$WORK/xfer_b"))"

# --- 4. loss and delay ------------------------------------------------------------------------
if tc qdisc add dev vh1 root netem delay 2ms loss 1% 2>/dev/null; then
  for i in 2 3 4; do tc qdisc add dev "vh$i" root netem delay 2ms loss 1%; done
  for i in $(seq 1 $N); do in_ns "$i" tc qdisc add dev eth0 root netem delay 2ms loss 1%; done
  loss_of() { sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p'; }
  base=$(in_ns 1 ping -c 300 -i 0.02 -W 2 -q 192.168.50.2 | loss_of)
  loss=$(in_ns 1 ping -c 300 -i 0.02 -W 2 -q 10.77.0.2 | loss_of)
  log "4. 2 ms delay and 1% loss on every interface: ping loss ${base:-?}% on the bare network, ${loss:-?}% through the mesh"
  awk -v l="${loss:-100}" -v b="${base:-0}" 'BEGIN { exit !(l < b + 12) }' || fail "the mesh loses far more than the network under it"
  in_ns 2 python3 "$HERE/xfer.py" serve 10.77.0.2 5003 $((8 * 1024 * 1024)) >"$WORK/xfer_c" 2>&1 &
  sc=$!
  sleep 1
  in_ns 3 python3 "$HERE/xfer.py" send 10.77.0.2 5003 $((8 * 1024 * 1024))
  wait "$sc" || fail "transfer under loss corrupted or incomplete"
  log "   8 MiB TCP transfer under loss verified ($(cat "$WORK/xfer_c"))"
  for i in $(seq 1 $N); do tc qdisc del dev "vh$i" root 2>/dev/null || true; in_ns "$i" tc qdisc del dev eth0 root 2>/dev/null || true; done
else
  log "4. SKIPPED loss phase: netem is not available here"
fi

# --- 5. remove a member by giving one node one file -------------------------------------------
"$BIN" push --control "$WORK/c1.sock" "$WORK/list2.signed" >/dev/null
removed() {
  for i in 1 2 3; do [ "$(connected "$i")" -eq 2 ] || return 1; status "$i" | grep -q ' n4 ' && return 1; done
  return 0
}
wait_for "n1..n3 to drop n4 after the new list went to n1 only" 40 removed
if in_ns 4 ping -c 2 -W 1 -q 10.77.0.1 >/dev/null 2>&1; then fail "removed member n4 can still reach n1"; fi
in_ns 1 ping -c 2 -W 2 -q 10.77.0.3 >/dev/null || fail "remaining members lost each other"
log "5. list v2 given to n1 only reached n2 and n3; n4 is cut off, n1-n3 still talk"

# --- 6. a node restarts -----------------------------------------------------------------------
kill "${NODEPID[2]}"
wait "${NODEPID[2]}" 2>/dev/null || true
[ ! -e "$WORK/c2.sock" ] || fail "control socket left behind after SIGTERM"
start_node 2
back() { [ "$(connected 2)" -eq 2 ] && [ "$(connected 1)" -eq 2 ]; }
wait_for "n2 to rejoin after a restart" 60 back
in_ns 1 ping -c 2 -W 2 -q 10.77.0.2 >/dev/null || fail "n2 unreachable after restart"
grep -q 'n2 up:.*list v2' "$WORK/log2" || fail "restarted n2 did not use the saved v2 list"
log "6. a restarted node rejoined, with the list it had saved"

# --- 7. a node started as root without --control ---------------------------------------------
# Inside this user namespace the script is root, so the default is /run/pleiades. /run is replaced by an empty
# tmpfs that only this mount namespace sees, so nothing on the host is touched.
mount -t tmpfs tmpfs /run || { log "7. SKIPPED default control socket: cannot mount a tmpfs on /run here"; log "all checks passed"; exit 0; }
kill "${NODEPID[3]}"
wait "${NODEPID[3]}" 2>/dev/null || true
in_ns 3 "$BIN" up --key "$WORK/n3.key" --network-key "$WORK/net.key.pub" --members "$WORK/m3.signed" \
  --iface plt0 >"$WORK/log3" 2>&1 &
NODEPID[3]=$!
wait_for "the default control socket" 40 test -S /run/pleiades/plt0.sock
[ "$(stat -c '%a %u' /run/pleiades)" = "755 0" ] || fail "/run/pleiades is $(stat -c '%a %u' /run/pleiades), want 755 owned by root"
[ "$(stat -c '%a %u' /run/pleiades/plt0.sock)" = "600 0" ] || fail "the control socket is $(stat -c '%a %u' /run/pleiades/plt0.sock), want 600 owned by root"
default_status() { "$BIN" status --iface plt0 | grep -c ' connected ' | grep -qx 2; }
wait_for "status to find the node without --control" 60 default_status
kill "${NODEPID[3]}"
wait "${NODEPID[3]}" 2>/dev/null || true
[ ! -e /run/pleiades/plt0.sock ] || fail "default control socket left behind after SIGTERM"
log "7. started as root without --control: /run/pleiades is 755, the socket is 600 and status finds it by interface name"

log "all checks passed"
