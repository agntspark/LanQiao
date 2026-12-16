#!/bin/sh
# Optional isolated Linux test. All interface/route changes occur in two new
# network namespaces. No host routes, outside traffic, /etc files or real keys.
set -eu
cd "$(dirname "$0")/.."
if [ "$(id -u)" != 0 ] || [ ! -c /dev/net/tun ]; then
    echo 'SKIP: requires root, Linux TUN and namespace support in a disposable VM' >&2
    exit 77
fi
for t in ip ping unshare nsenter openssl readlink; do command -v "$t" >/dev/null || exit 77; done
test -x ./lq || { echo 'build lq first' >&2; exit 1; }
# Enter a new namespace before configuring anything. The inner script must see only lo.
unshare --net sh -eu <<'INNER'
[ "$(ip -o link show | wc -l)" -eq 1 ] && ip link show dev lo >/dev/null || exit 1
umask 077
tmp=$(mktemp -d)
spid= cpid= netpid=
teardown() {
    rc=$?
    trap - EXIT INT HUP TERM
    if [ "$rc" != 0 ]; then cat "$tmp"/*.log >&2 || true; fi
    for pid in "$cpid" "$spid" "$netpid"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; fi
    done
    wait || :
    rm -rf "$tmp"
    exit "$rc"
}
trap teardown EXIT
trap 'exit 1' INT HUP TERM
sh keygen.sh server "$tmp/server" >/dev/null
sh keygen.sh client "$tmp/client" >/dev/null
cp "$tmp/server/me.pem" "$tmp/client/peer.pem"
cp "$tmp/client/me.pem" "$tmp/server/peer.pem"
openssl rand -out "$tmp/server/pair.key" 32
cp "$tmp/server/pair.key" "$tmp/client/pair.key"
unshare --net sleep 90 &
netpid=$!
sleep 1
kill -0 "$netpid"
[ "$(readlink "/proc/$netpid/ns/net")" != "$(readlink /proc/self/ns/net)" ]
client() { nsenter -t "$netpid" -n -- "$@"; }
ip link add lq-test-s type veth peer name lq-test-c
ip link set lq-test-c netns "$netpid"
ip link set lo up
client ip link set lo up
ip addr add 192.0.2.1/30 dev lq-test-s
client ip addr add 192.0.2.2/30 dev lq-test-c
ip link set lq-test-s mtu 1280 up
client ip link set lq-test-c mtu 1280 up
ip tuntap add dev lq0 mode tun
client ip tuntap add dev lq0 mode tun
ip addr add 10.77.39.1/30 dev lq0
client ip addr add 10.77.39.2/30 dev lq0
ip link set lq0 mtu 1160 up
client ip link set lq0 mtu 1160 up
./lq server 192.0.2.1 41178 "$tmp/server" >"$tmp/server.log" 2>&1 &
spid=$!
sleep 1
nsenter -t "$netpid" -n -- ./lq client 192.0.2.1 41178 "$tmp/client" >"$tmp/client.log" 2>&1 &
cpid=$!
sleep 2
client ping -4 -M do -c 3 -W 2 -s 1132 10.77.39.1
kill -USR1 "$cpid"
sleep 2
client ping -4 -M do -c 3 -W 2 -s 1132 10.77.39.1
echo 'PASS namespace TUN/ICMP and manual rekey at outer MTU 1280'
INNER
