#!/usr/bin/env bash
# Fresh LQ/3 VPS installation. No VCS token, remote firewall reset or secret output.
set -Eeuo pipefail
umask 077
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
mode=install
client_cert=
case "${1:-}" in
  '') ;;
  --self-test|--status) mode=$1 ;;
  --client-cert) [[ $# == 2 && -s $2 ]] || { echo 'Expected a client X.509 certificate path' >&2; exit 2; }
                 client_cert=$(realpath -- "$2") ;;
  *) echo "Usage: bash vps/install.sh [--self-test | --status | --client-cert FILE]" >&2; exit 2 ;;
esac
[[ $# -le 1 || -n $client_cert ]] || exit 2
fail() { echo "LQ/3: $*" >&2; exit 1; }
log() { printf '\n[LQ/3] %s\n' "$*"; }
base=/etc/lqudp
unit=/etc/systemd/system/lqudp.service
bin=/usr/local/bin/lq
net=/usr/local/libexec/lq-net
forward=/etc/sysctl.d/90-lqudp.conf
mark=$base/installed-by-lq3
archive=$base/export/router.tar
tundir=/dev/net/tun
user=lqudp
port=41178
probe_pid=
stage=
rollback=no
created_user=no
changed_forward=no
created_forward=no
starting=no
cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    set +e
    if [[ -n $probe_pid ]]; then
        kill "$probe_pid" 2>/dev/null
        wait "$probe_pid" 2>/dev/null
    fi
    if [[ $rollback == yes ]]; then
        echo 'Install failed. Rolling back files created by this run.' >&2
        if [[ $starting == yes ]]; then
            systemctl disable --now lqudp.service >/dev/null 2>&1
            if systemctl is-active --quiet lqudp.service; then
                echo 'Service is still running. Preserved service files for manual recovery.' >&2
                [[ -z $stage ]] || rm -rf -- "$stage"
                exit 1
            fi
            [[ ! -e /run/lqudp.network ]] || "$net" down
        fi
        if [[ $created_forward == yes ]]; then rm -f -- "$forward"; fi
        if [[ $changed_forward == yes ]]; then sysctl -q -w net.ipv4.ip_forward=0; fi
        rm -f -- "$unit" "$bin" "$net"
        systemctl daemon-reload >/dev/null 2>&1
        # Only the private directories made by this invocation are eligible.
        rm -rf -- "$base/keys" "$base/export"
        rm -f -- "$base/vps.conf" "$mark"
        rmdir "$base" 2>/dev/null || :
        if [[ $created_user == yes ]]; then userdel "$user" || echo 'Check residual service account.' >&2; fi
    fi
    [[ -z $stage ]] || rm -rf -- "$stage"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
runcheck() {
    runuser -u "$user" -- "$bin" verify server "$base/keys" >/dev/null &&
    systemctl is-enabled --quiet lqudp.service &&
    systemctl is-active --quiet lqudp.service &&
    [[ $(sysctl -n net.ipv4.ip_forward) == 1 ]] &&
    ip -o -4 addr show dev lq0 | grep -Fq '10.77.39.1/30' &&
    nft list table ip lqudp >/dev/null || return 1
    local pid sockets
    pid=$(systemctl show -p MainPID --value lqudp.service) || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    sockets=$(ss -H -ulnp "sport = :$port") || return 1
    [[ $sockets == *"pid=$pid,"* ]]
}
report() {
    log "Service active. UDP $port, tunnel 10.77.39.1/30, WAN $(cat "$base/vps.conf")."
    if [[ -f $archive ]]; then
        echo "Private pairing archive: $archive (root only). Transfer over verified SSH and delete the VPS copy after import."
    else
        echo 'No export archive present. Existing endpoint keys have not been changed.'
    fi
    echo "Check cloud and host ingress for UDP $port. The service check cannot verify public reachability."
}
if [[ $mode != --self-test ]]; then
    [[ $EUID == 0 ]] || fail 'Run with sudo or as root.'
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    unset CC CFLAGS LDFLAGS CPPFLAGS MAKEFLAGS SODIUM BASH_ENV OPENSSL_CONF OPENSSL_MODULES LD_PRELOAD LD_LIBRARY_PATH
    [[ -d /run/systemd/system && -c $tundir ]] || fail 'Requires systemd and /dev/net/tun. No installation performed.'
    . /etc/os-release
    case "$ID-$VERSION_ID" in debian-12|debian-13|ubuntu-22.04|ubuntu-24.04) ;;
      *) fail 'Supported VPS images: Debian 12/13, Ubuntu 22.04/24.04.';; esac
    exec 9>/run/lq3-installer.lock
    flock -n 9 || fail 'Installer already running.'
    if [[ -f $mark ]]; then
        [[ -z $client_cert ]] || fail 'Existing pairing preserved. A second client cannot be added with install.'
        runcheck || fail 'Existing install unhealthy. Inspect systemctl status lqudp and journalctl -u lqudp. No overwrite.'
        report; exit 0
    fi
    [[ $mode != --status ]] || fail 'No managed installation.'
    for dest in "$base" "$bin" "$net" "$unit" "$forward" /run/lqudp.network /etc/systemd/system/lqudp.service.d; do
        [[ ! -e $dest && ! -L $dest ]] || fail "Refusing to overwrite $dest"
    done
    if id "$user" >/dev/null 2>&1 || getent group "$user" >/dev/null; then fail 'Existing lqudp account/group.'; fi
    if systemctl cat lqudp.service >/dev/null 2>&1; then fail 'Existing systemd unit.'; fi
    log 'Installing build and runtime packages'
    export DEBIAN_FRONTEND=noninteractive
    umask 022
    apt-get update
    apt-get -y --no-install-recommends install build-essential libssl-dev libsodium-dev openssl iproute2 nftables procps util-linux passwd tar python3
    umask 077
    wan=$(ip -4 route get 1.1.1.1 | awk 'NR==1 {for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}')
    [[ $wan =~ ^[a-zA-Z0-9_.-]+$ && $wan != lo && $wan != lq0 ]] || fail 'Cannot determine IPv4 uplink.'
    ip link show dev "$wan" >/dev/null
    if ip link show dev lq0 >/dev/null 2>&1; then fail 'lq0 already exists.'; fi
    routes=$(ip -4 route show table all)
    printf '%s\n' "$routes" | python3 -c '
import ipaddress,sys
target=ipaddress.ip_network("10.77.39.0/30")
for row in sys.stdin:
    parts=row.split()
    if not parts: continue
    dst=parts[1] if parts[0] in ("local","broadcast","unreachable","blackhole","prohibit","throw") else parts[0]
    try: prefix=ipaddress.ip_network(dst,strict=False)
    except ValueError: continue
    if prefix.prefixlen and target.overlaps(prefix): sys.exit("Existing route overlaps 10.77.39.0/30")
'
    tables=$(nft list tables)
    if grep -Fxq 'table ip lqudp' <<< "$tables"; then fail 'nftables table already exists.'; fi
    sockets=$(ss -H -uan "sport = :$port")
    [[ -z $sockets ]] || fail "UDP $port is busy."
    previous=$(sysctl -n net.ipv4.ip_forward)
    [[ $previous == 0 || $previous == 1 ]] || fail 'Unknown forwarding state.'
fi

stage=$(mktemp -d)
log 'Building LQ/3 from source'
for f in lq.c credentials.h envelope.h; do cp -- "$src/$f" "$stage/$f"; done
sodium=-lsodium
if [[ $mode == --self-test ]] && [[ $(cc -print-file-name=libsodium.so) == libsodium.so ]]; then
    sodium=-l:libsodium.so.23
fi
cc -std=c11 -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now \
    "$stage/lq.c" -o "$stage/lq" -lssl -lcrypto "$sodium" -ldl -pthread
# Generate independent, disposable credentials for the local loopback proof.
pair() {
    local path=$1 existing=$2
    mkdir -m 700 "$path"
    sh "$src/keygen.sh" server "$path/server" >/dev/null 2>&1
    if [[ -n $existing ]]; then
        mkdir -m 700 "$path/client"
        # Extract exactly the public X.509 object. Never copy trailing private material.
        openssl x509 -in "$existing" -out "$path/server/peer.pem"
    else
        sh "$src/keygen.sh" client "$path/client" >/dev/null 2>&1
        cp "$path/client/me.pem" "$path/server/peer.pem"
    fi
    openssl rand -out "$path/server/pair.key" 32
    cp "$path/server/pair.key" "$path/client/pair.key"
    cp "$path/server/me.pem" "$path/client/peer.pem"
    "$stage/lq" verify server "$path/server" >/dev/null
    if [[ -z $existing ]]; then "$stage/lq" verify client "$path/client" >/dev/null; fi
}
pair "$stage/test" ''
probe_port=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"$stage/lq" echo 127.0.0.1 "$probe_port" "$stage/test/server" >"$stage/probe.log" 2>&1 &
probe_pid=$!
sleep 0.4
kill -0 "$probe_pid"
timeout 27 "$stage/lq" check 127.0.0.1 "$probe_port" "$stage/test/client"
kill "$probe_pid"; wait "$probe_pid"; probe_pid=
pair "$stage/live" "$client_cert"
files=(peer.pem pair.key)
if [[ -z $client_cert ]]; then files+=(me.pem key.pem); fi
tar -cf "$stage/router.tar" -C "$stage/live/client" "${files[@]}"
mkdir "$stage/roundtrip"
tar --no-same-owner -xf "$stage/router.tar" -C "$stage/roundtrip"
if [[ -z $client_cert ]]; then "$stage/lq" verify client "$stage/roundtrip" >/dev/null; fi
if [[ $mode == --self-test ]]; then
    log 'PASS compile, credential generation, mutual authentication, 1252-byte path check and client archive. No system changes.'
    exit 0
fi

log "Setting up dedicated service on $wan and enabling host IPv4 forwarding"
mkdir -m 700 "$base"
rollback=yes
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
created_user=yes
chgrp "$user" "$base"; chmod 750 "$base"
install -d -m 700 -o "$user" -g "$user" "$base/keys"
for f in key.pem me.pem peer.pem pair.key; do
    install -m 600 -o "$user" -g "$user" "$stage/live/server/$f" "$base/keys/$f"
done
install -d -m 700 "$base/export"
install -m 600 "$stage/router.tar" "$archive"
printf 'WAN=%s\n' "$wan" > "$base/vps.conf"
install -D -m 755 "$stage/lq" "$bin"
install -D -m 755 "$src/vps/net.sh" "$net"
install -D -m 644 "$src/vps/lqudp.service" "$unit"
runuser -u "$user" -- "$bin" verify server "$base/keys" >/dev/null
if [[ $previous == 0 ]]; then
    created_forward=yes
    printf 'net.ipv4.ip_forward=1\n' > "$forward"
    changed_forward=yes
    sysctl -q -w net.ipv4.ip_forward=1
fi
systemctl daemon-reload
starting=yes
systemctl enable --now lqudp.service
ok=no
for attempt in {1..10}; do
    sleep 1
    if runcheck; then ok=yes; break; fi
done
[[ $ok == yes ]] || fail 'Post-install health check failed. See journalctl -u lqudp.'
printf 'version=3\nprevious_forward=%s\n' "$previous" > "$mark"
rollback=no
report
