#!/bin/sh
# SPDX-License-Identifier: MIT
# The automatic MTU of a WireGuard tunnel (burrow.routing automatic_mtu) with
# real packets: an uplink of a small MTU on whose far side fragments are lost,
# as behind some DS-Lite gateways. Small packets pass whatever the tunnel's MTU
# is; a transfer passes only when what WireGuard sends fits the uplink. In
# network namespaces of its own.
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/netns/mtu.sh

here="$(cd "$(dirname "$0")" && pwd)"

if [ "${BURROW_MTU_INNER:-}" != 1 ]; then
	export BURROW_MTU_INNER=1
	set -- -m -n -p -f --kill-child --mount-proc sh "$0" "$@"
	[ "$(id -u)" = 0 ] || set -- -r --map-users=auto --map-groups=auto "$@"
	exec unshare "$@"
fi

set -u
UCODE="${UCODE:-ucode}"
W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-mtu.XXXXXX")" || exit 1
PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "${W:?}"' EXIT
trap 'exit 143' INT TERM
fails=0
is() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       - got '$2', want '$3'"
		fails=$((fails + 1))
	fi
}
if ! ip link add pv_a type wireguard 2>/dev/null; then
	echo 'skip the automatic MTU with real packets: the kernel has no wireguard here'
	exit 0
fi

unshare -n sleep 100 &
far=$!
PIDS="$far"
n=0
while [ "$(readlink /proc/$far/ns/net)" = "$(readlink /proc/self/ns/net)" ] && [ $n -lt 50 ]; do
	n=$((n + 1))
	sleep 0.05
done
farx() { nsenter -t $far -n -- "$@"; }
(umask 077; wg genkey > "$W/near"; wg genkey > "$W/far")
ip link add up0 mtu 1460 type veth peer name e0 mtu 1460 netns $far
ip addr add 192.0.2.2/24 dev up0
ip link set up0 up
ip addr add 10.2.0.2/24 dev pv_a
wg set pv_a private-key "$W/near" peer "$(wg pubkey < "$W/far")" endpoint 192.0.2.1:51820 allowed-ips 10.2.0.0/24
farx sh -c "ip link set lo up; ip addr add 192.0.2.1/24 dev e0; ip link set e0 up; ip link add wg0 mtu 1420 type wireguard
	wg set wg0 listen-port 51820 private-key '$W/far' peer '$(wg pubkey < "$W/near")' allowed-ips 10.2.0.2/32
	ip addr add 10.2.0.1/24 dev wg0; ip link set wg0 up"
# Before the kernel puts them together again (priority -400).
farx nft -f - <<'X'
table inet lossy {
	chain in {
		type filter hook prerouting priority -450;
		ip frag-off & 0x3fff != 0 drop
	}
}
X
farx socat -u TCP4-LISTEN:7001,fork,reuseaddr "SYSTEM:wc -c > '$W/part' && mv '$W/part' '$W/got'" 2>/dev/null &
PIDS="$PIDS $!"

# netifd's answer, and the uplink as a hardware port: a veth is no uplink to
# burrow.
mkdir "$W/bin"
cat > "$W/bin/ubus" <<'X'
#!/bin/sh
echo '{ "interface": [ { "interface": "wan", "up": true, "proto": "static", "l3_device": "up0" } ] }'
X
cat > "$W/bin/ip" <<X
#!/bin/sh
[ "\$*" = '-d -j link show dev up0' ] && { echo '[ { "ifname": "up0" } ]'; exit 0; }
exec $(command -v ip) "\$@"
X
chmod 755 "$W/bin/ubus" "$W/bin/ip"
# connect [MTU]: the tunnel as a connect makes it, with that MTU set by the user
connect() {
	set -- ${1:+-D "mtu=$1"} -S "$here/mtu.uc"
	[ -n "${UCODE_EXTRA_L:-}" ] && set -- -L "$UCODE_EXTRA_L" "$@"
	m=$(PATH="$W/bin:$PATH" BURROW_RUN_DIR="$W" BURROW_STATE_DIR="$W" timeout 20 "$UCODE" -L "$here/../mocks/*.uc" \
		-L "$here/../../files/usr/share/ucode/*.uc" "$@")
	ip link set pv_a down
	ip link set pv_a mtu "$m" up
}
small() { ping -c 1 -W 3 10.2.0.1 >/dev/null 2>&1 && echo passes; }
# A megabyte into the tunnel, and how much of it came.
large() {
	rm -f "$W/got"
	head -c 1000000 /dev/zero | timeout 5 socat -u - TCP4:10.2.0.1:7001,connect-timeout=3 2>/dev/null
	n=0
	while [ ! -s "$W/got" ] && [ $n -lt 10 ]; do
		n=$((n + 1))
		sleep 0.1
	done
	[ "$(cat "$W/got" 2>/dev/null | tr -d ' ')" = 1000000 ] && echo passes || echo 'does not pass'
}

connect 1420
is 'a tunnel of MTU 1420 over an uplink of 1460: a small packet and a transfer' "$m $(small) $(large)" '1420 passes does not pass'
connect
is 'with the automatic MTU both pass' "$m $(small) $(large)" '1380 passes passes'
[ $fails = 0 ]
