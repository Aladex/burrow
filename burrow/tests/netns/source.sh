#!/bin/sh
# SPDX-License-Identifier: MIT
# What leaves a tunnel (table inet burrow_source, burrow.source), in a real
# kernel with real conntrack and NAT. Everything runs in network namespaces of
# its own; nothing of the host's network is touched.
#
# The router is this script's namespace: a LAN client, a WAN and a tunnel, each
# in a namespace of its own, and the same server behind the WAN and behind the
# tunnel, which notes the sources it is asked from. The tunnel is a veth device:
# the rules know it by its name, and WireGuard would add nothing to them. The
# firewall is a few rules in fw4's place, at fw4's priorities: the tunnel is
# masqueraded, the WAN is not (as behind DS-Lite) or has a fixed source NAT.
#
# A flow is there first, over the WAN; then the default route moves into the
# tunnel. Each case is measured without the table too, where it has to show the
# fault.
#
# That the kernel forgets an address written to /proc/net/nf_conntrack is
# OpenWrt's own patch. Where the kernel does not have it the addresses are only
# printed, and the entries end by a short timeout; where it does, what becomes
# of the other flows with such an address is measured too.
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/netns/source.sh

here="$(cd "$(dirname "$0")" && pwd)"

if [ "${BURROW_SOURCE_INNER:-}" != 1 ]; then
	export BURROW_SOURCE_INNER=1
	# Processes of its own as well: whatever it started ends with it, and nothing
	# is left that would hold the caller's pipe open.
	set -- -m -n -p -f --kill-child --mount-proc sh "$0" "$@"
	[ "$(id -u)" = 0 ] || set -- -r --map-users=auto --map-groups=auto "$@"
	exec unshare "$@"
fi

set -u
UCODE="${UCODE:-ucode}"
W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-source.XXXXXX")" || exit 1
PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "${W:?}"' EXIT
trap 'exit 143' INT TERM
# The run directory of the calls: none() begins another.
runs=0
RUN="$W/run0"
mkdir "$RUN"
fails=0
passes=0
is() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
		passes=$((passes + 1))
	else
		echo "FAIL $1"
		echo "       - got '$2', want '$3'"
		fails=$((fails + 1))
	fi
}
src() {
	set -- "$@" -S "$here/source.uc"
	[ -n "${UCODE_EXTRA_L:-}" ] && set -- -L "$UCODE_EXTRA_L" "$@"
	BURROW_RUN_DIR="$RUN" BURROW_STATE_DIR="$RUN" timeout 30 "$UCODE" -L "$here/../mocks/*.uc" \
		-L "$here/../../files/usr/share/ucode/*.uc" "$@"
}

nsx() {
	eval "p=\$NS_$1"
	shift
	nsenter -t "$p" -n -- "$@"
}
newns() {
	unshare -n sleep 600 &
	eval "NS_$1=$!"
	PIDS="$PIDS $!"
	n=0
	while [ "$(readlink "/proc/$!/ns/net")" = "$(readlink /proc/self/ns/net)" ] && [ $n -lt 50 ]; do
		n=$((n + 1))
		sleep 0.05
	done
	nsx "$1" ip link set lo up
}
X=198.51.100.7
X6=2001:db8:ffff::7
X2=198.51.100.8
# side NS DEV ADDR ADDR6 FAR FAR6
side() {
	newns "$1"
	eval "p=\$NS_$1"
	ip link add "$2" type veth peer name e0 netns "$p"
	ip addr add "$3" dev "$2"
	ip -6 addr add "$4" dev "$2" nodad
	ip link set "$2" up
	nsx "$1" sh -c "ip addr add $5 dev e0; ip -6 addr add $6 dev e0 nodad; ip link set e0 up"
}
for f in all default; do
	echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter
done
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip link set lo up
side lan br0 192.168.1.1/24 2001:db8:1::1/64 192.168.1.2/24 2001:db8:1::2/64
side wan wan0 192.0.2.2/24 2001:db8:2::2/64 192.0.2.1/24 2001:db8:2::1/64
side tun pv_a 10.2.0.2/24 2001:db8:a::2/64 10.2.0.1/24 2001:db8:a::1/64
nsx lan sh -c 'ip route add default via 192.168.1.1; ip -6 route add default via 2001:db8:1::1'
for n in wan tun; do
	nsx $n sh -c "for f in all e0; do echo 0 > /proc/sys/net/ipv4/conf/\$f/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/\$f/arp_ignore; done
		ip addr add $X/32 dev lo; ip addr add $X2/32 dev lo; ip -6 addr add $X6/128 dev e0 nodad"
	nsx $n nft -f - <<'X'
table inet seen {
	set four { type ipv4_addr; flags dynamic; size 64; }
	set six { type ipv6_addr; flags dynamic; size 64; }
	chain in {
		type filter hook prerouting priority -300;
		udp dport 7000 add @four { ip saddr }
		udp dport 7000 add @six { ip6 saddr }
	}
}
X
	nsx $n socat -T 9 TCP4-LISTEN:7001,fork,reuseaddr PIPE 2>/dev/null &
	PIDS="$PIDS $!"
	# From the address it was asked at.
	nsx $n socat -T 1 "UDP4-LISTEN:7000,bind=$X2,fork,reuseaddr" PIPE 2>/dev/null &
	PIDS="$PIDS $!"
	nsx $n socat -T 1 "UDP4-LISTEN:7000,bind=$X,fork,reuseaddr" PIPE 2>/dev/null &
	PIDS="$PIDS $!"
	nsx $n socat -T 1 "UDP6-LISTEN:7000,bind=[$X6],fork,reuseaddr" PIPE 2>/dev/null &
	PIDS="$PIDS $!"
done
nsx wan sh -c 'ip route add default via 192.0.2.2; ip -6 route add default via 2001:db8:2::2'
nsx tun sh -c 'ip route add default via 10.2.0.2; ip -6 route add default via 2001:db8:a::2'

# firewall WAN-NAT [offload]: a few rules in fw4's place
firewall() {
	table='' add=''
	if [ "${2:-}" = offload ]; then
		table='flowtable ft { hook ingress priority filter; devices = { br0, wan0, pv_a }; }'
		add='meta l4proto udp flow add @ft'
	fi
	nft -f - <<X
table inet fw4 {
}
delete table inet fw4
table inet fw4 {
	$table
	chain forward {
		type filter hook forward priority filter; policy accept;
		$add
	}
	chain srcnat {
		type nat hook postrouting priority srcnat; policy accept;
		${1:+oifname "wan0" $1}
		oifname "pv_a" masquerade
	}
	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "pv_a" udp dport 7100 dnat ip to 192.168.1.2:7000
		iifname "pv_a" tcp dport 7101 dnat ip to 192.168.1.2:7001
		iifname "pv_a" tcp dport 7102 dnat ip to 192.168.1.2:7002
	}
}
X
}
to_wan() {
	ip route replace default via 192.0.2.1 dev wan0
	ip -6 route replace default via 2001:db8:2::1 dev wan0
}
to_tun() {
	ip route replace default dev pv_a
	ip -6 route replace default dev pv_a
}
# ask FAMILY SPORT [ADDRESS]: a datagram of the LAN's flow with that port, and its
# answer.
ask() {
	a="${3:-$X}"
	[ "$1" = 6 ] && a="[$X6]"
	echo hello | nsx lan timeout 3 socat -T 0.5 - "UDP$1:$a:7000,sourceport=$2,reuseaddr" 2>/dev/null
}
# seen SET: the sources the server behind the tunnel was asked from, since.
seen() {
	nsx tun nft list set inet seen "$1" | tr -d '\n\t' | sed -n 's/.*elements = { *\([^}]*[^ }]\) *}.*/\1/p'
	nsx tun nft flush set inet seen "$1"
}
# Every flow without traffic ends.
forgotten() {
	c=/proc/sys/net/netfilter/nf_conntrack_udp_timeout
	echo 1 > $c
	echo 1 > ${c}_stream
	ask 4 41002 >/dev/null
	sleep 2.5
	# Long enough that no other flow of this run ends by itself, also one
	# that is taken off a flowtable, which costs it some of its time.
	echo 600 > $c
	echo 600 > ${c}_stream
}
none() {
	nft delete table inet burrow_source 2>/dev/null
	runs=$((runs + 1))
	RUN="$W/run$runs"
	mkdir "$RUN"
}

port=41000
# before FAMILY WHAT: a flow of the LAN's over the WAN, on a port of its own.
before() {
	to_wan
	port=$((port + 1))
	is "$2: a flow is there over the WAN" "$(ask "$1" $port)" hello
}
for f in '4 four 192.168.1.2 10.2.0.2' '6 six 2001:db8:1::2 2001:db8:a::2'; do
	set -- $f
	far=$X
	[ "$1" = 6 ] && far=$X6
	firewall ''
	none
	before "$1" "IPv$1"
	to_tun
	ask "$1" $port >/dev/null
	is "IPv$1: without the rules it goes into the tunnel with the client's own address" "$(seen "$2")" "$3"
	src -D cmd=sync || is 'the table loads' no yes
	before "$1" "IPv$1"
	to_tun
	is "IPv$1: with them it gets no answer" "$(ask "$1" $port)" ''
	is "IPv$1: and nothing of it leaves" "$(seen "$2")" ''
	is "IPv$1: a new flow goes" "$(ask "$1" 40999)" hello
	is "IPv$1: with the tunnel's address" "$(seen "$2")" "$4"
	is "IPv$1: the far address of the old one is kept" "$(src -D cmd=release)" "$far"
	is "IPv$1: once" "$(src -D cmd=release)" ''
	[ "$1" = 6 ] || {
		to_wan
		ask 4 40801 >/dev/null
		ask 4 40802 $X2 >/dev/null
		to_tun
		ask 4 40801 >/dev/null
		ask 4 40802 $X2 >/dev/null
		is 'IPv4: of two addresses both are' "$(src -D cmd=release)" "$X $X2"
		seen four >/dev/null
	}
	[ "$1" = 4 ] || continue
	forgotten
	is 'IPv4: once it is forgotten the same flow goes again' "$(ask 4 $port)" hello
	is "IPv4: and with the tunnel's address" "$(seen four)" 10.2.0.2
done

# A WAN with a fixed source address, which the kernel does not end by itself.
firewall 'snat ip to 192.0.2.2'
none
before 4 'fixed source NAT'
to_tun
ask 4 $port >/dev/null
is "fixed source NAT: without the rules the WAN's address goes into the tunnel" "$(seen four)" 192.0.2.2
src -D cmd=sync
before 4 'fixed source NAT'
to_tun
ask 4 $port >/dev/null
is 'fixed source NAT: with them nothing does' "$(seen four)" ''

# Offloaded flows: they do not come past postrouting.
if firewall 'snat ip to 192.0.2.2' offload 2>/dev/null; then
	for w in without with; do
		none
		[ $w = with ] && src -D cmd=sync
		before 4 "offloaded, $w the rules"
		ask 4 $port >/dev/null
		to_tun
		for i in 1 2 3 4; do ask 4 $port >/dev/null; done
		is "offloaded, $w the rules: what leaves" "$(seen four)" "$([ $w = with ] || echo 192.0.2.2)"
	done
else
	echo 'skip offloaded flows: the kernel has no flowtable here'
fi
firewall ''

# The router's own packets.
none
src -D cmd=sync
to_tun
seen four >/dev/null
echo hello | timeout 3 socat -T 0.5 - "UDP4:$X:7000,bind=10.2.0.2:42000" >/dev/null 2>&1
is "the router's own go with the tunnel's address" "$(seen four)" 10.2.0.2
nft delete table inet fw4
echo hello | timeout 3 socat -T 0.5 - "UDP4:$X:7000,bind=192.0.2.2:42001" >/dev/null 2>&1
is 'and not with another' "$(seen four)" ''
ask 4 42002 >/dev/null
is 'without the firewall nothing of the LAN leaves' "$(seen four)" ''
seen six >/dev/null
ask 6 42003 >/dev/null
is 'nor over IPv6' "$(seen six)" ''
is 'none of those is kept: they are refused from their first packet, and would be again' "$(src -D cmd=release)" ''
firewall ''

# Flows the far end begins.
nsx lan socat -T 1 UDP4-LISTEN:7000,bind=192.168.1.2,fork,reuseaddr PIPE 2>/dev/null &
PIDS="$PIDS $!"
sleep 0.3
in_to() { echo hello | nsx tun timeout 3 socat -T 0.5 - "UDP4:$1,bind=10.2.0.1:$2" 2>/dev/null; }
is 'a forwarded port is answered' "$(in_to 10.2.0.2:7100 43000)" hello
is 'a flow to a LAN address is not, where the far end is a provider' "$(in_to 192.168.1.2:7000 43001)" ''
is 'nor is its address kept' "$(src -D cmd=release)" ''
socat -T 1 UDP4-LISTEN:7003,bind=192.168.1.1,fork,reuseaddr PIPE 2>/dev/null &
PIDS="$PIDS $!"
sleep 0.2
is "nor one to the router's own LAN address" "$(in_to 192.168.1.1:7003 43004)" ''
is 'and that address is not kept either' "$(src -D cmd=release)" ''
none
src -D cmd=sync -D open=1
is "and is, where the configuration is the user's own" "$(in_to 192.168.1.2:7000 43002)" hello
is 'as is a forwarded port' "$(in_to 10.2.0.2:7100 43003)" hello
seen four >/dev/null
before 4 'there'
to_tun
ask 4 $port >/dev/null
is 'there: what the LAN began is still refused' "$(seen four)" ''

# The other flows with an address that is forgotten.
if echo 203.0.113.250 2>/dev/null > /proc/net/nf_conntrack; then
	none
	src -D cmd=sync
	entries() { grep -c "port=$1 " /proc/net/nf_conntrack; }
	nsx lan socat -T 9 TCP4-LISTEN:7001,bind=192.168.1.2,fork,reuseaddr PIPE 2>/dev/null &
	PIDS="$PIDS $!"
	nsx lan socat -T 9 TCP4-LISTEN:7002,bind=192.168.1.2,fork,reuseaddr SYSTEM:'echo one; sleep 4; echo two; sleep 1' 2>/dev/null &
	PIDS="$PIDS $!"
	seen four >/dev/null
	before 4 'forgotten'
	old=$port
	to_tun
	is 'forgotten: another flow to the same address goes' "$(ask 4 44001)" hello
	is 'forgotten: and one to another' "$(ask 4 44002 $X2)" hello
	talk() { (echo one; sleep 4; echo two; sleep 1) | "$@" 2>/dev/null | tr '\n' ' '; }
	talk nsx lan socat -T 9 - "TCP4:$X:7001,sourceport=44003,connect-timeout=3" > "$W/out" &
	out=$!
	talk nsx tun socat -T 9 - "TCP4:10.2.0.2:7101,bind=$X:44004,connect-timeout=3" > "$W/in" &
	in=$!
	sleep 7 | nsx tun socat -T 9 - "TCP4:10.2.0.2:7102,bind=$X:44005,connect-timeout=3" 2>/dev/null | tr '\n' ' ' > "$W/lan" &
	lan=$!
	sleep 1.5
	ask 4 $old >/dev/null
	is 'forgotten: the refused one is' "$(src -D cmd=release -D real=1)" "$X"
	is 'forgotten: with every entry of that address' "$(entries 44001) $(entries 44003) $(entries 44004)" '0 0 0'
	is 'forgotten: and none of another' "$(entries 44002)" 1
	is 'forgotten: the refused flow goes again' "$(ask 4 $old)" hello
	is 'forgotten: so does the other' "$(ask 4 44001)" hello
	is "forgotten: all with the tunnel's address" "$(seen four)" 10.2.0.2
	ask 4 $old >/dev/null
	is 'forgotten: it is not forgotten again' "$(src -D cmd=release -D real=1)" ''
	wait $out $in $lan
	is 'forgotten: a connection from the LAN goes on' "$(cat "$W/out")" 'one two '
	is 'forgotten: one to a forwarded port too, when the far end speaks next' "$(cat "$W/in")" 'one two '
	is 'forgotten: but it ends when the LAN does' "$(cat "$W/lan")" 'one '
else
	echo 'skip what becomes of other flows: this kernel does not take an address to forget'
fi

# A tunnel the user routes.
src -D cmd=sync -D masq=0
is 'a tunnel that is not masqueraded has no rules' "$(nft list table inet burrow_source 2>&1 | grep -c chain)" 0

echo
echo "$passes ok, $fails failed"
[ "$fails" = 0 ]
