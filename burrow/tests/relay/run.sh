#!/bin/sh
# SPDX-License-Identifier: MIT
# The relay of a WireGuard instance as a real process on a real kernel: started
# through burrow.relay as its user, checked in /proc, reached from the loopback
# and connecting to a server through the device it was given, under the routes
# and rules burrow and netifd make; and stopped, whoever started it.
#
# It runs twice: with a stand-in for the program (standin.c, built with cc),
# and with the program itself, built by relay/build.sh. Without Go that half is
# skipped, and says so; RELAY= names a program that is built already.
#
# Everything is in a mount, PID and network namespace of its own with a fresh
# root, as an unprivileged user through a user namespace, or as root (CI)
# directly. The router is this script's namespace; behind its two WANs and its
# tunnel are three others, each with the server's address and a server that
# counts who came: a connection that took another way is seen there. The
# tunnel is a veth named like one, and netifd's answer says it is WireGuard, so
# no module is needed.
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/relay/run.sh
#
# Needs cc, ip, socat, setpriv, nsenter, unshare (util-linux 2.38 or later for
# --map-users=auto when not root), chroot and mount.

here="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$here/../../.." && pwd)"
UCODE="${UCODE:-ucode}"
UCODE_EXTRA_L="${UCODE_EXTRA_L:-}"

if [ -e /.burrow-relay-root ]; then
	stage=test
elif [ "$$" = 1 ]; then
	stage=root
else
	stage=outer
fi

if [ "$stage" = outer ]; then
	W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-relay.XXXXXX")" || exit 1
	trap 'rm -rf "$W"' EXIT INT TERM
	cc -O2 -Wall -o "$W/standin" "$here/standin.c" || { echo "FAIL the stand-in does not build"; exit 1; }
	if [ -n "${RELAY:-}" ]; then
		cp "$RELAY" "$W/program" || exit 1
	elif command -v go >/dev/null 2>&1; then
		OUT="$W/program" sh "$REPO/relay/build.sh" >"$W/build.log" 2>&1 || {
			echo "FAIL burrow-relay does not build"
			tail -5 "$W/build.log"
			exit 1
		}
	fi
	UCODE="$(command -v "$UCODE")"
	export W UCODE
	rc=0
	for which in standin program; do
		if [ ! -f "$W/$which" ]; then
			echo "skip the program itself: no Go to build it with (RELAY= names one)"
			continue
		fi
		export which
		if [ "$(id -u)" = 0 ]; then
			unshare -m -p -n -f sh "$0" >"$W/$which.log" 2>&1 &
		else
			unshare -r --map-users=auto --map-groups=auto -m -p -n -f sh "$0" >"$W/$which.log" 2>&1 &
		fi
		eval "PID_$which=$!"
	done
	# Both at a time: nothing is shared but the two programs.
	for which in standin program; do
		[ -f "$W/$which" ] || continue
		eval "wait \$PID_$which" || rc=1
		echo "== $which =="
		cat "$W/$which.log"
	done
	exit $rc
fi

if [ "$stage" = root ]; then
	[ -n "${W:-}" ] && [ -d "$W" ] || { echo "FAIL no work directory"; exit 1; }
	set -e
	NR="$W/root-$which"
	mkdir -p "$NR"
	mount -t tmpfs -o mode=0755 tmpfs "$NR"
	: > "$NR/.burrow-relay-root"
	mkdir -p "$NR/usr" "$NR/proc" "$NR/dev" "$NR/tmp/bin" "$NR/etc/iproute2" "$NR/run" "$NR/var"
	chmod 1777 "$NR/tmp"
	# /usr, but for its libexec, which gets the program.
	for d in /usr/*; do
		n="${d##*/}"
		if [ "$n" = libexec ]; then
			continue
		elif [ -L "$d" ]; then
			ln -s "$(readlink "$d")" "$NR/usr/$n"
		elif [ -d "$d" ]; then
			mkdir -p "$NR/usr/$n"
			mount --rbind "$d" "$NR/usr/$n"
		fi
	done
	mkdir -p "$NR/usr/libexec"
	cp "$W/$which" "$NR/usr/libexec/burrow-relay"
	cp "$W/standin" "$NR/tmp/farend"
	chmod 0755 "$NR/usr/libexec/burrow-relay"
	mount -t proc proc "$NR/proc"
	mount --rbind /dev "$NR/dev"
	for l in bin sbin lib lib64 lib32; do
		if [ -L "/$l" ]; then
			ln -s "$(readlink "/$l")" "$NR/$l"
		elif [ -d "/$l" ]; then
			mkdir -p "$NR/$l"
			mount --rbind "/$l" "$NR/$l"
		fi
	done
	for d in "$REPO" "$(dirname "$UCODE")" ${UCODE_EXTRA_L:+$(dirname "$UCODE_EXTRA_L")}; do
		[ -d "$NR$d" ] && continue
		mkdir -p "$NR$d"
		mount --rbind "$d" "$NR$d"
	done
	printf 'root:x:0:0:root:/root:/bin/sh\nburrowrelay:x:431:431:relay:/var:/bin/false\nother:x:432:432:other:/var:/bin/false\n' > "$NR/etc/passwd"
	printf 'root:x:0:\nburrowrelay:x:431:\nother:x:432:\n' > "$NR/etc/group"
	set +e
	chroot "$NR" /bin/sh "$REPO/burrow/tests/relay/run.sh"
	exit $?
fi

# ── inside the fresh root ───────────────────────────────────────────────
set -u
LIB="$REPO/burrow/files/usr/share/ucode"
MOCKS="$REPO/burrow/tests/mocks"
BIN=/usr/libexec/burrow-relay
S1=198.51.100.1
S2=198.51.100.2
unset BURROW_RUN_DIR BURROW_STATE_DIR

fails=0
passes=0
ok() { echo "ok   $1"; passes=$((passes + 1)); }
fail() {
	echo "FAIL $1"
	[ -n "${2:-}" ] && echo "       - $2"
	fails=$((fails + 1))
}
# has LABEL TEXT PATTERN: whether TEXT matches the shell pattern.
has() {
	case "$2" in $3) ok "$1" ;; *) fail "$1" "$2" ;; esac
}
is() {
	if [ "$2" = "$3" ]; then ok "$1"; else fail "$1" "got '$2', want '$3'"; fi
}
uc() {
	if [ -n "${UCODE_EXTRA_L:-}" ]; then
		timeout 30 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" -L "$UCODE_EXTRA_L" "$@"
	else
		timeout 30 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" "$@"
	fi
}
# rel CMD [NAME=VALUE...]: one call (rel.uc); what is logged goes to a file.
rel() {
	c="$1"
	shift
	for v in "$@"; do set -- "$@" -D "$v"; shift; done
	uc -D cmd="$c" "$@" -S "$REPO/burrow/tests/relay/rel.uc" 2>>/tmp/said.log
}
# procd (without the -- ucode of 24.10 takes ubus' options for its own), and an
# `ip` that reports the kind of a veth as a physical port's.
cat > /tmp/bin/ubus <<'X'
#!/bin/sh
exec "$UCODE" -L "${UCODE_EXTRA_L:-/none/*.so}" -S -- "$PROCD" "$@"
X
cat > /tmp/bin/ip <<'X'
#!/bin/sh
case "$*" in
"-d -j link show dev "*)
	"$REAL_IP" "$@" | sed -e 's/"link_netnsid":[0-9]*,//g' -e 's/"link_index":[0-9]*,//g' -e 's/"link":"[^"]*",//g' \
		-e 's/"info_kind":"veth"/"info_kind":""/g' ;;
*) exec "$REAL_IP" "$@" ;;
esac
X
PROCD="$REPO/burrow/tests/relay/procd.uc"
REAL_IP="$(command -v ip)"
export PROCD REAL_IP UCODE UCODE_EXTRA_L
chmod 0755 /tmp/bin/ubus /tmp/bin/ip
PATH="/tmp/bin:$PATH"
export PATH

# ── the router and what is around it ────────────────────────────────────
holder() {
	unshare -n /bin/sleep 1000 &
	eval "NS_$1=$!"
	n=0
	while [ "$(readlink "/proc/$!/ns/net")" = "$(readlink /proc/self/ns/net)" ] && [ $n -lt 50 ]; do
		n=$((n + 1))
		/bin/sleep 0.05
	done
}
nsx() {
	eval "p=\$NS_$1"
	shift
	nsenter -n -t "$p" "$@"
}
# link NAME DEV ADDR FAR: device DEV of the router, its far side in a namespace
# of its own, with a server at both server addresses there. It answers ARP for
# its own address only: a server is behind a gateway, not on the link. The far
# side of the tunnel answers for every address, as a tunnel has no neighbours
# and takes whatever is routed into it.
link() {
	holder "$1"
	eval "p=\$NS_$1"
	ip link add "$2" type veth peer name far0 netns "$p"
	ip addr add "$3" dev "$2"
	ip link set "$2" up
	nsx "$1" sh -c "echo 1 > /proc/sys/net/ipv4/conf/all/arp_ignore; echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
		ip link set lo up; ip addr add $S1/32 dev lo; ip addr add $S2/32 dev lo; ip addr add $4/24 dev far0; ip link set far0 up
		ip route add default via ${3%/*}"
	: > "/tmp/hits.$1"
	# In a process group of its own, which its number is kept of: $! may be a
	# shell around it, and killing that one leaves the server at its port.
	nsx "$1" setsid sh -c 'echo $$ > "/tmp/srv.$1"; exec socat TCP4-LISTEN:443,fork,reuseaddr SYSTEM:"echo hit >> /tmp/hits.$1; exec cat"' sh "$1" 2>/dev/null &
}
hits() { wc -l < "/tmp/hits.$1" | tr -d ' '; }
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter
ip link set lo up
link wan eth0 192.0.2.2/24 192.0.2.1
link wanb eth1 192.0.3.2/24 192.0.3.1
link tun pv_a 10.64.1.2/24 10.64.1.1
# An uplink without a gateway, as PPPoE and DS-Lite have: whatever is routed to
# it is taken there. Its server is behind a hop of a smaller MTU, and offers
# segments that do not fit through it.
S3=198.51.100.3
link ptp eth2 192.0.5.2/24 192.0.5.1
holder beyond
ip link add far1 netns "$NS_ptp" type veth peer name s0 netns "$NS_beyond"
nsx ptp sh -c "echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv4/conf/far0/proxy_arp
	echo 0 > /proc/sys/net/ipv4/conf/all/arp_ignore; ip addr add 192.0.6.1/24 dev far1; ip link set far1 mtu 1300 up; ip route add $S3 via 192.0.6.2"
nsx beyond sh -c "ip link set lo up; ip addr add $S3/32 dev lo; ip addr add 192.0.6.2/24 dev s0; ip link set s0 mtu 1300 up
	ip route add default via 192.0.6.1 advmss 1460"
nsx beyond socat TCP4-LISTEN:443,fork,reuseaddr EXEC:cat 2>/dev/null &
nsx tun sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/arp_ignore'
ip route add default via 192.0.2.1 dev eth0
ip route add default via 192.0.3.1 dev eth1 metric 9
/bin/sleep 0.3
D='{"target":"0.0.0.0","mask":0,"source":"0.0.0.0/0","nexthop"'
cat > /tmp/dump.json <<X
{ "interface": [
  { "interface": "pv_a", "up": true, "proto": "wireguard", "l3_device": "pv_a", "route": [ $D:"0.0.0.0"} ] },
  { "interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth0", "route": [ $D:"192.0.2.1"} ],
    "ipv4-address": [ { "address": "192.0.2.2", "mask": 24 } ] },
  { "interface": "wanb", "up": true, "proto": "dhcp", "l3_device": "eth1", "metric": 9, "route": [ $D:"192.0.3.1"} ] },
  { "interface": "ptp", "up": true, "proto": "pppoe", "l3_device": "eth2", "metric": 12, "route": [ $D:"0.0.0.0"} ] } ] }
X
# talk: a datagram to the relay's port, and what comes back.
talk() {
	printf 'hello' | timeout 5 socat -t 2 -T 2 - UDP4:127.0.0.1:28460 2>/dev/null
}
pid() { ps -eo pid,user:16,args | awk -v b="$BIN" '$3 == b { print $1 }'; }
routes() { ip -4 route show table main metric 28460; }

# ── a start ─────────────────────────────────────────────────────────────
R=$(rel ready server=$S1 uplink=wan)
is 'a relay is started and found ready' "$R" '{ "ready": true }'
P=$(pid)
is 'it is one process' "$(echo "$P" | wc -w | tr -d ' ')" 1
is 'as its user, with no other group' "$(sed -n 's/^\(Uid\|Gid\|Groups\):[ 	]*//p' "/proc/$P/status" | tr -s ' 	\n' ' ')" '431 431 431 431 431 431 431 431 431 '
is 'without a capability, and none to gain' "$(sed -n 's/^\(CapPrm\|CapEff\|NoNewPrivs\):[ 	]*//p' "/proc/$P/status" | tr '\n' ' ')" '0000000000000000 0000000000000000 1 '
has 'its command line' "$(tr '\0' ' ' < "/proc/$P/cmdline")" "$BIN -mode udp2tcp -listen 127.0.0.1:28460 -remote $S1:443 -device eth0 "
is 'it does not connect before there is something to carry' "$(hits wan)" 0
R=$(rel ready server=$S1 uplink=wan)
is 'asked again, it is the same one' "$R $(pid)" "{ \"ready\": true } $P"
is 'a datagram comes back from the server' "$(talk)" hello
is 'which was reached through the uplink' "$(hits wan) $(hits wanb) $(hits tun)" '1 0 0'

# ── the tunnel's routes, and burrow's rules ─────────────────────────────
# netifd puts a route in with "create or replace": a tunnel's default of the
# WAN's metric takes the WAN's place.
restart() { rel stop >/dev/null; : > /tmp/hits.wan; : > /tmp/hits.wanb; : > /tmp/hits.tun; }
restart
rel ready server=$S1 uplink=wan >/dev/null
ip route replace default dev pv_a
has "the tunnel's default replaced the WAN's" "$(ip -4 route show default metric 0)" '*dev pv_a*'
has "and the relay's own route is there beside it" "$(routes)" "$S1 via 192.0.2.1 dev eth0*"
is 'the relay still reaches its server' "$(talk)" hello
is 'through its uplink alone' "$(hits wan) $(hits wanb) $(hits tun)" '1 0 0'
has 'no leak is seen' "$(rel leak server=$S1)" '*"relay": null*'
# What that route is for: without it the server would have to be on the link.
restart
rel ready server=$S1 uplink=wan >/dev/null
ip route del $S1/32 metric 28460
is "without it nothing comes back" "$(talk)" ''
is 'and nothing goes anywhere else either' "$(hits wan) $(hits wanb) $(hits tun)" '0 0 0'
L=$(rel leak server=$S1)
printf 'hello' | timeout 5 socat -t 1 - "TCP4:$S1:443,connect-timeout=2" >/dev/null 2>&1
is 'where a connection that is not bound arrives' "$(hits wan) $(hits wanb) $(hits tun)" '0 0 1'
has 'the plain route now leads into the tunnel' "$L" '*"plain": "198.51.100.1 is routed through WireGuard interface pv_a"*'
has "which is not the relay's" "$L" '*"relay": null*'
rel tend server=$S1 uplink=wan >/dev/null
has 'the next look puts it back' "$(routes)" "$S1 via 192.0.2.1 dev eth0*"

# The endpoint guard, the steering of a network, netifd's rule for the
# interface's table, and the table itself.
ip rule add priority 89999 to $S1/32 unreachable
ip rule add priority 20000 iif br-lan lookup 77
ip rule add priority 21000 iif br-lan prohibit
ip rule add priority 90007 iif lo lookup 77
ip route add default dev pv_a table 77
restart
is 'under every rule of burrow it starts' "$(rel ready server=$S1 uplink=wan)" '{ "ready": true }'
is 'and reaches its server' "$(talk)" hello
is 'through its uplink alone, still' "$(hits wan) $(hits wanb) $(hits tun)" '1 0 0'
# The guard table of a process tunnel on the same router, and a kill switch
# and an IPv6 block as fw4 has them: for what is forwarded.
if command -v nft >/dev/null 2>&1; then
	rel table > /tmp/table.nft
	cat >> /tmp/table.nft <<'X'
table inet fw4 {
	chain forward { type filter hook forward priority filter; policy drop; }
	chain output { type filter hook output priority filter; policy accept; }
}
X
	if nft -f /tmp/table.nft 2>/dev/null; then
		ok "burrow's guard table is loaded"
	else
		# A kernel without the modules for them: the rest, which has every
		# rule for what the router itself sends.
		sed '/reject\|fib daddr\|ct state\|ct status\|ct mark\|dnat ip\|type nat/d' /tmp/table.nft > /tmp/less.nft
		if nft -f /tmp/less.nft; then
			ok "burrow's guard table is loaded, without its reject, NAT, fib and conntrack rules (no modules)"
		else
			fail "burrow's guard table is loaded"
		fi
	fi
	has 'with the filter for the engine user' "$(nft list table inet burrow | tr '\n' ' ')" '*meta skuid 427*'
	restart
	rel ready server=$S1 uplink=wan >/dev/null
	is "the relay's packets pass it" "$(talk) $(hits wan) $(hits wanb) $(hits tun)" 'hello 1 0 0'
	setpriv --reuid 427 --regid 427 --clear-groups socat -T 2 - "TCP4:$S1:443,so-bindtodevice=eth0,connect-timeout=2" </dev/null >/dev/null 2>&1
	is 'which stops the engine user on the same way' "$(hits wan)" 1
	nft delete table inet burrow
	nft delete table inet fw4
else
	echo 'skip the guard table: no nft'
fi

# No way out through its uplink: not by the other WAN, not by the tunnel.
restart
rel ready server=$S1 uplink=wan >/dev/null
nsx wan ip link set far0 down
is 'with a dead uplink nothing comes back' "$(talk)" ''
is 'and it takes no other way' "$(hits wan) $(hits wanb) $(hits tun)" '0 0 0'
ip link set eth0 down
is 'nor when the device is down' "$(talk)" ''
is 'and no other way is taken' "$(hits wan) $(hits wanb) $(hits tun)" '0 0 0'
ip link set eth0 up
nsx wan sh -c 'ip link set far0 up; ip route replace default via 192.0.2.2'
/bin/sleep 0.2

# ── another uplink, another server, the user's own route ────────────────
restart
rel ready server=$S1 uplink=wan >/dev/null
P=$(pid)
is 'another uplink is another process' "$(rel ready server=$S1 uplink=wanb)" '{ "ready": true }'
if [ "$(pid)" != "$P" ] && [ ! -d "/proc/$P" ]; then ok 'the first one is gone'; else fail 'the first one is gone' "$(pid)"; fi
is 'the server is reached' "$(talk)" hello
is 'through the other WAN' "$(hits wan) $(hits wanb) $(hits tun)" '0 1 0'
has 'with one route' "$(routes)" "$S1 via 192.0.3.1 dev eth1*"
rel ready server=$S2 uplink=wanb >/dev/null
is 'another server, on the same port' "$(talk) $(routes | cut -d' ' -f1)" "hello $S2"
restart
is 'nothing is left' "$(pid)$(routes)$(ls /tmp/burrow | grep '^burrow_relay_')" ''
R=$(rel ready server=$S2)
has "without an uplink the kernel's route decides, and one into the tunnel is refused" "$R" '*"ready": false*leads into the tunnel itself*'
ip route add $S2/32 via 192.0.3.1 dev eth1
is 'one to a WAN is taken' "$(rel ready server=$S2) $(talk) $(hits wanb)" '{ "ready": true } hello 1'
ip route del $S2/32 via 192.0.3.1 dev eth1
is 'and kept while the tunnel hides it' "$(rel running server=$S2)" '{ "ready": true }'
restart

# ── an uplink without a gateway ─────────────────────────────────────────
# The tunnel's default is in the place of the WAN's. The kernel keeps what it
# learns of the path with the route it finds, and finds none for a socket on
# another device than that default's: a segment too long for the path is then
# sent again and again, and everything behind it waits.
big() { head -c 1400 /dev/zero | tr '\0' x | timeout 6 socat -b 2000 -t 3 -T 3 - UDP4:127.0.0.1:28460 2>/dev/null | wc -c | tr -d ' '; }
rel ready server=$S3 uplink=ptp >/dev/null
is 'a server behind an uplink without a gateway has its route on the device' "$(ip -N -4 route show table main proto 113 | sed 's/ *$//')" "$S3 dev eth2 scope 253 metric 28460"
is 'it is reached' "$(talk)" hello
is 'also with more than fits through the path at once' "$(big) $(talk)" '1400 hello'
rel tend server=$S3 uplink=ptp >/dev/null
is 'one that is there is left as it is' "$(routes | wc -l | tr -d ' ')" 1
rel ready server=$S1 uplink=wan >/dev/null
has 'an uplink with a gateway takes its place' "$(routes)" "$S1 via 192.0.2.1 dev eth0*"
rel ready server=$S3 uplink=ptp >/dev/null
restart
is 'and it goes with the relay' "$(pid)$(routes)" ''

# ── the router's own default route ──────────────────────────────────────
# The calls netifd makes, in its order, on one metric: every route goes in with
# "create or replace" and comes out by itself.
nup() { ip route replace default dev pv_a proto static scope link; }
ndown() { ip route del default dev pv_a proto static scope link; }
default() { ip -4 route show default | sed 's/ *$//'; }
OURS='default via 192.0.2.1 dev eth0 proto static'
ip route del default metric 9
ip route replace default via 192.0.2.1 dev eth0 proto static
nup
is "netifd puts the tunnel's default in the place of the WAN's" "$(default)" 'default dev pv_a proto static scope link'
ndown
is 'and leaves none when the tunnel goes down' "$(default)" ''
nup
# Up over UDP so far; now over a relay.
is 'the default of the uplink the relay leaves by is known all the same' "$(rel keep uplink=wan)" '{ "kept": true }'
ndown
rel ready server=$S1 uplink=wan >/dev/null
nup
is 'the relay reaches its server' "$(talk)" hello
rel give >/dev/null
is "nothing is put beside the tunnel's" "$(default)" 'default dev pv_a proto static scope link'
rel stop >/dev/null
ndown
is 'with the relay and the tunnel gone there is none' "$(default)" ''
is 'it is put back' "$(rel give) $(default)" "{ \"kept\": false } $OURS"
is 'and leads out' "$(ip route get 203.0.113.9 | sed -n 's/.* dev \([^ ]*\).*/\1/p')" eth0
# Kept from the table itself, before the first ifup.
is 'the same when it was still there' "$(rel keep uplink=wan)" '{ "kept": true }'
nup
ndown
is 'it is put back as well' "$(rel give) $(default)" "{ \"kept\": false } $OURS"
ip route del default via 192.0.2.1 dev eth0 proto static
is 'and netifd can take it out as its own' "$(default)" ''
ip route add default via 192.0.3.1 dev eth1 metric 9
ip route replace default dev pv_a
restart

# ── routes that are not the relay's ─────────────────────────────────────
# Made by hand or by netifd, with the metric burrow's own has.
own() { ip -N -4 route show table main proto 113; }
ip route add default via 192.0.3.1 dev eth1 proto static metric 28460
ip route add 203.0.113.0/24 dev eth1 metric 28460
THEIRS="$(routes)"
rel ready server=$S1 uplink=wan >/dev/null
has "burrow's route carries its own protocol number" "$(own)" "$S1 via 192.0.2.1 dev eth0 metric 28460*"
rel tend server=$S1 uplink=wan >/dev/null
rel ready server=$S2 uplink=wanb >/dev/null
is 'another server takes the route along, and no other' "$(own | cut -d' ' -f1-5) $(routes | grep -vc "^$S2 ")" "$S2 via 192.0.3.1 dev eth1 2"
restart
is "somebody else's routes of that metric are as they were" "$(routes)" "$THEIRS"
ip route del default via 192.0.3.1 dev eth1 metric 28460
ip route del 203.0.113.0/24 dev eth1 metric 28460
# The very same route, made by somebody else.
ip route add $S1/32 via 192.0.2.1 dev eth0 proto static metric 28460
is 'an identical route is used' "$(rel ready server=$S1 uplink=wan) $(talk) $(own)" '{ "ready": true } hello '
restart
has 'and left where it was' "$(routes)" "$S1 via 192.0.2.1 dev eth0 proto static*"
ip route del $S1/32 metric 28460
rel ready server=$S1 uplink=wan >/dev/null
ip route del $S1/32 metric 28460
ip route add $S1/32 via 192.0.2.1 dev eth0 metric 28460
restart
has "one that took the place of burrow's stays too" "$(routes)" "$S1 via 192.0.2.1 dev eth0*"
ip route del $S1/32 metric 28460
# Another way to the same server, with the same metric.
ip route add $S1/32 via 192.0.3.1 dev eth1 proto static metric 28460
is 'with one in its place the relay takes no other way for it' "$(rel ready server=$S1 uplink=wan) $(talk) $(hits wan) $(hits wanb) $(hits tun)" '{ "ready": true }  0 0 0'
has 'but it is said' "$(rel status)" '*"running": true*could not be made: another route*'
has 'and it is not replaced' "$(routes)" "$S1 via 192.0.3.1 dev eth1 proto static*"
ip route del $S1/32 metric 28460
rel tend server=$S1 uplink=wan >/dev/null
has 'once it is gone the route is made' "$(own) $(rel status)" "$S1 via 192.0.2.1 *\"error\": null*"
# The record is lost with everything else of the relay.
kill -9 "$(pid)"
ubus call service delete '{"name":"burrow-relays"}' >/dev/null
rm -f /tmp/burrow/burrow_relay_pv_a.json
restart
is 'without its record the route is found by that number' "$(own)" ''
# A tunnel that stays up keeps its relay.
rel ready server=$S1 uplink=wan >/dev/null
P=$(pid)
is 'under a tunnel that does not go down the relay stays' "$(rel stop up=1) $(pid) $(rel state)" "{ \"stopped\": false } $P { \"state\": \"running\" }"
has 'and its route' "$(own)" "$S1 via 192.0.2.1 *"
restart

# ── what goes wrong ─────────────────────────────────────────────────────
socat -u UDP4-RECV:28460,bind=127.0.0.1 /dev/null &
T=$!
/bin/sleep 0.2
R=$(rel ready server=$S1 uplink=wan)
has "somebody else's port is named, and nothing is started" "$R$(pid)" '*port 28460*another program*}'
kill $T
wait $T 2>/dev/null
R=$(EMU_AS_ROOT=1 rel ready server=$S1 uplink=wan)
has 'one that runs as root is not used' "$R" '*"ready": false*does not run as the user it must*'
is 'nor left running' "$(pid)" ''
rel stop >/dev/null
rel ready server=$S1 uplink=wan >/dev/null
P=$(pid)
kill -9 "$P"
/bin/sleep 0.2
has 'one that is killed is said to have ended' "$(rel status)" '*"running": false*exit code 137*'
is 'which procd starts again, so the tunnel waits' "$(rel running server=$S1 uplink=wan)" '{ "ready": true }'
ubus respawn pv_a
is 'and then it is there' "$(rel ready server=$S1 uplink=wan) $(talk)" '{ "ready": true } hello'
# The program is replaced as a package does it.
P=$(pid)
cp "$BIN" "$BIN.new"
mv "$BIN.new" "$BIN"
has 'a program that was replaced is seen' "$(rel running server=$S1 uplink=wan)" '*"ready": false*not the one*'
is 'and taken into use' "$(rel ready server=$S1 uplink=wan)" '{ "ready": true }'
if [ "$(pid)" != "$P" ]; then ok 'in a new process'; else fail 'in a new process'; fi
restart
# One procd does not know of, and somebody else's that looks like it.
ARGS="-mode udp2tcp -listen 127.0.0.1:28460 -remote $S1:443 -device eth0"
setpriv --reuid 431 --regid 431 --clear-groups "$BIN" $ARGS >/dev/null 2>&1 &
O=$!
/bin/sleep 0.3
is 'a relay nobody knows of is ended, and one started' "$(rel ready server=$S1 uplink=wan) $(pid | wc -w | tr -d ' ')" '{ "ready": true } 1'
kill -9 $O 2>/dev/null
wait $O 2>/dev/null
restart
setpriv --reuid 432 --regid 432 --clear-groups sh -c 'exec -a x /bin/sleep 100' x 127.0.0.1:28460 2>/dev/null &
O=$!
/bin/sleep 0.2
rel ready server=$S1 uplink=wan >/dev/null
restart
if kill -0 $O 2>/dev/null; then ok "another user's process is left alone"; else fail "another user's process is left alone"; fi
kill $O 2>/dev/null
# The relay's own user, and the address among the arguments of a shell.
setpriv --reuid 431 --regid 431 --clear-groups /bin/sh -c '/bin/sleep 100; :' ignored 127.0.0.1:28460 2>/dev/null &
O=$!
/bin/sleep 0.2
rel ready server=$S1 uplink=wan >/dev/null
restart
if kill -0 $O 2>/dev/null; then ok 'nor is another program of its user ended'; else fail 'nor is another program of its user ended'; fi
kill $O 2>/dev/null
# The program itself as root: it may be the relay, and is not burrow's to end.
"$BIN" $ARGS >/dev/null 2>&1 &
O=$!
/bin/sleep 0.3
is 'one that cannot be told is neither ended nor called gone' "$(rel stop) $(pid)" "{ \"stopped\": false } $O"
has 'and the reason is said' "$(rel status)" "*process $O may be it and cannot be told*"
kill -9 $O 2>/dev/null
wait $O 2>/dev/null
is 'until it has gone' "$(rel stop)$(ls /tmp/burrow | grep '^burrow_relay_')" '{ "stopped": true }'

if [ "$which" = standin ]; then
	for c in 'exit 2|*exit code 2*' 'exit 127|*another architecture*' 'noport|*does not hold its port 28460*'; do
		echo "${c%%|*}" > /tmp/standin
		has "one that does \"${c%%|*}\"" "$(rel ready server=$S1 uplink=wan)" "${c#*|}"
		is 'is not left there' "$(pid)" ''
		has 'and not tried again at once' "$(rel ready server=$S1 uplink=wan) $(pid)" "${c#*|}"
		rel stop >/dev/null
	done
	echo deaf > /tmp/standin
	rel ready server=$S1 uplink=wan >/dev/null
	is 'one that ignores TERM is gone all the same' "$(rel stop) $(pid)" '{ "stopped": true } '
	: > /tmp/standin
else
	for m in proton-tls proton-tcp; do
		is "the program takes the mode $m" "$(rel ready server=$S1 uplink=wan mode=$m)" '{ "ready": true }'
		has 'as it is asked for' "$(tr '\0' ' ' < "/proc/$(pid)/cmdline")" "* -mode $m *"
	done
	/bin/sleep 0.1
	P=$(pid)
	is 'and it ends when it is told to' "$(rel stop) $(pid)" '{ "stopped": true } '
fi
# ── WireGuard through it ────────────────────────────────────────────────
# The far end takes the datagrams out again: first for a server that answers
# them, then for WireGuard itself, where the kernel has it.
: > /tmp/standin
# held PROTO PORT STATE: the sockets in that state (0A listens, 07 is any of
# UDP's) at that port there; the second field is a socket's own address.
held() { nsx wan awk -v p=":$(printf %04X "$2")\$" -v s="$3" '$2 ~ p && $4 == s' "/proc/net/$1"; }
# leaves LABEL PROTO PORT STATE: whether nobody holds it, two seconds from now
# at the latest.
leaves() {
	n=0
	while [ -n "$(held "$2" "$3" "$4")" ] && [ $n -lt 40 ]; do
		n=$((n + 1))
		/bin/sleep 0.05
	done
	is "$1" "$(held "$2" "$3" "$4")" ''
}
kill -TERM "-$(cat /tmp/srv.wan)"
leaves 'the first server leaves its port to the far end' tcp 443 0A
nsx wan /tmp/farend serve 443 51820 &
# Each datagram gets a child that holds the port as well. Its answer is not what
# it was sent, so that no echo on the way can pass for it.
nsx wan setsid sh -c 'echo $$ > /tmp/echo.pid; exec socat UDP4-RECVFROM:51820,fork SYSTEM:"sed s/hello/answer/"' 2>/dev/null &
U=$!
/bin/sleep 0.2
rel ready server=$S1 uplink=wan >/dev/null
is 'a datagram goes to a UDP server behind the far end, and back' "$(talk)" answer
kill -TERM "-$(cat /tmp/echo.pid)"
wait $U 2>/dev/null
leaves 'and that server leaves its port to WireGuard' udp 51820 07
restart
if ! command -v wg >/dev/null 2>&1; then
	echo 'skip WireGuard through the relay: no wg'
elif ! ip link add wgtest type wireguard 2>/dev/null; then
	echo 'skip WireGuard through the relay: the kernel has no wireguard here'
else
	ip link del wgtest
	ip link del pv_a
	for k in near far; do (umask 077; wg genkey > /tmp/$k.key); wg pubkey < /tmp/$k.key > /tmp/$k.pub; done
	nsx wan sh -c "ip link add wg0 type wireguard; ip addr add 10.64.1.1/24 dev wg0
		wg set wg0 listen-port 51820 private-key /tmp/far.key peer $(cat /tmp/near.pub) allowed-ips 10.64.1.2/32; ip link set wg0 up"
	rel ready server=$S1 uplink=wan >/dev/null
	ip link add pv_a type wireguard
	ip addr add 10.64.1.2/24 dev pv_a
	wg set pv_a private-key /tmp/near.key peer "$(cat /tmp/far.pub)" allowed-ips 0.0.0.0/0 endpoint 127.0.0.1:28460 persistent-keepalive 25
	ip link set pv_a up
	ip route replace default dev pv_a
	if ping -c 2 -W 3 10.64.1.1 >/dev/null 2>&1; then ok 'WireGuard comes up through the relay'; else fail 'WireGuard comes up through the relay' "$(wg show pv_a)"; fi
	has "with the tunnel as the router's default way out, no leak is seen" "$(rel leak server=$S1)" '*"relay": null*'
	restart
fi
is 'nothing is left at the end' "$(pid)$(routes)$(ls /tmp/burrow | grep '^burrow_relay_')$(ubus call service list '{"name":"burrow-relays"}')" '{ }'

echo
echo "$passes ok, $fails failed"
[ "$fails" = 0 ]
