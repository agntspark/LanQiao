#!/bin/sh
# Dedicated VPS, Debian/Ubuntu, root. Does not modify unrelated nftables tables.
set -eu
dev=lq0
name=lqudp
state=/run/lqudp.network
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
case "$1" in
down)
    [ -e "$state" ] || exit 0
    if nft list table ip lqudp >/dev/null 2>&1; then nft delete table ip lqudp; fi
    if ip link show "$dev" >/dev/null 2>&1; then ip tuntap del dev "$dev" mode tun; fi
    rm -f "$state"
    exit 0;;
up) ;;
*) echo "usage: net.sh up WAN | down" >&2; exit 2;;
esac
wan=$2
case "$wan" in ''|*[!a-zA-Z0-9_.-]*) echo 'invalid egress interface' >&2; exit 2;; esac
ip link show dev "$wan" >/dev/null
id "$name" >/dev/null
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || { echo 'IPv4 forwarding is off. See README.' >&2; exit 1; }
[ ! -e "$state" ] || { echo "stop first" >&2; exit 1; }
if ip link show dev "$dev" >/dev/null 2>&1 || nft list table ip lqudp >/dev/null 2>&1; then
    echo "lq0 or table lqudp already exists, refusing to overwrite" >&2; exit 1
fi
ip tuntap add dev "$dev" mode tun user "$name"
trap 'ip tuntap del dev lq0 mode tun >/dev/null 2>&1 || true' EXIT
ip addr add 10.77.39.1/30 dev "$dev"
ip link set dev "$dev" mtu 1160 up
nft -f - <<RULES
table ip lqudp {
    chain inbound {
        type filter hook input priority -5; policy accept;
        iifname "lq0" ip saddr 10.77.39.2 ip daddr 10.77.39.1 icmp type echo-request accept
        iifname "lq0" drop
    }
    chain transit {
        type filter hook forward priority -5; policy accept;
        iifname "lq0" ip saddr != 10.77.39.2 drop
        iifname "lq0" oifname != "$wan" drop
        iifname "lq0" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } drop
        oifname "lq0" ct state established,related accept
        oifname "lq0" drop
    }
    chain natout {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "$wan" ip saddr 10.77.39.2 masquerade
    }
}
RULES
touch "$state"
trap - EXIT
