#!/bin/sh
# SPDX-License-Identifier: MIT
# The guard table of process tunnels (table inet burrow) in a real kernel,
# measured with real packets. Everything runs in network namespaces of its
# own: as an unprivileged user through a user namespace, or as root (CI)
# directly; nothing of the host's network is touched.
#
# The router is this script's namespace. Around it, each in a namespace of
# its own: an unprotected LAN client, a protected guest client, the WAN (with
# the DS-Lite AFTR, the "internet" and the engine's endpoint), and the far
# side of the instance's tunnel. burrow's real publisher renders and loads
# the table, with the configuration from the uci mock and netifd's answer
# from a file; nft, ip, the kernel's forwarding and tunnels are real.
#
# What has to hold, the house incident first:
#
#   * with the table loaded, forwarded LAN traffic (IPv4 through DS-Lite,
#     whose IPv4-in-IPv6 encapsulation has no socket, and IPv6), kernel
#     WireGuard and the router's own traffic flow as before;
#   * the protected guest reaches nothing but its tunnel, and nothing but
#     its tunnel reaches it; its DNS goes to the resolver through the tunnel,
#     and DNS to the router itself is refused;
#   * the engine uid reaches its endpoint through its bound device, the
#     uplink's own envelope included, and nothing else, loopback included;
#   * real fw4 rules (a ruleset rendered from firewall4) coexist: a fw4
#     reload leaves the table alone, and an ICMP flow established before the
#     guest was protected is cut off;
#   * concurrent publications always leave every instance's claims in the
#     kernel; a publication stopped after its load leaves a consistent epoch;
#     a full batch that fails leaves the minimal one; boot renders from the
#     configuration; a router without process tunnels gets no nft command;
#   * the uplink matrix: Ethernet, VLAN, PPPoE, DS-Lite, MAP-E, IPIP and WWAN,
#     each with the envelope derived from its real device stack.
#
# Two stand-ins, and only these: veth and dummy devices take the place of
# physical ports (ip reports their kind as '' to burrow, as a physical
# port's), and a
# veth into a namespace that answers takes the place of the instance's TUN
# and its engine. PPPoE and WWAN are veth devices named like theirs: their
# kernel framing adds nothing to the envelope, which is what is tested.
#
# Then a process tunnel end to end, from its draft to the package's removal
# (tests/netns/e2e.sh, which says what it measures), its rows counted here.
# Then a provider's API reached through the provider's own tunnel when the
# uplink cannot reach it (tests/netns/api-tunnel.sh), its rows counted here
# too; it needs curl and openssl as well, and socat built with OpenSSL.
# And what leaves a WireGuard tunnel (tests/netns/source.sh) and its automatic
# MTU (tests/netns/mtu.sh), counted too.
#
# Needs nft, ip, ss, ping, socat, setpriv, nsenter, unshare (util-linux 2.38 or
# later for --map-users=auto when not root), and wg for the WireGuard case
# (WG= names it; without it that case is reported as skipped); for the end
# to end, cc, chroot and mount as well.
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/netns/run.sh

here="$(cd "$(dirname "$0")" && pwd)"

if [ "${BURROW_NETNS_INNER:-}" != 1 ]; then
	export BURROW_NETNS_INNER=1
	if [ "$(id -u)" = 0 ]; then
		exec unshare -n sh "$0" "$@"
	fi
	exec unshare -r --map-users=auto --map-groups=auto -n sh "$0" "$@"
fi

set -u
LIB="$here/../../files/usr/share/ucode"
MOCKS="$here/../mocks"
FW4="$here/../fixtures/fw4-24.10.nft"
UCODE="${UCODE:-ucode}"
REAL_IP="$(command -v ip)"
REAL_NFT="$(command -v nft)"
WGBIN="${WG:-$(command -v wg || true)}"
ENGINE_UID=427

W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-netns.XXXXXX")" || exit 1
mkdir -p "$W/bin" "$W/tunnel" "$W/state" "$W/run" "$W/root/etc"
PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$W"' EXIT
# Stopped (a timeout's TERM): clean up and stop, rather than run on with the
# namespaces gone and report what that breaks.
trap 'exit 143' INT TERM

printf 'root:x:0:0:root:/root:/bin/ash\nburrowtun:x:%s:%s:burrowtun:/var:/bin/false\n' $ENGINE_UID $ENGINE_UID \
	> "$W/root/etc/passwd"

# ip as burrow sees it: veth and dummy devices are physical ports, with no
# kind and no parent (the kernel names a veth's peer, in another namespace,
# as its link). A veth named like a Wi-Fi interface (phyN-apM, phyN-staM)
# has no kind at all, as a wireless device has none: only a bridge port's
# data, or no linkinfo when it is in no bridge.
cat > "$W/bin/ip" <<EOF
#!/bin/sh
if [ "\$1 \$2 \$3 \$4 \$5" = "-d -j link show dev" ]; then
	out=\$("$REAL_IP" "\$@") || exit \$?
	case "\$6" in
	phy[0-9]*-*)
		echo "\$out" | sed -e 's/"link":"[^"]*",//g' -e 's/"linkinfo":{"info_kind":"veth"},//' -e 's/"info_kind":"veth",//'
		exit 0 ;;
	esac
	case "\$out" in
	*'"info_kind":"veth"'*|*'"info_kind":"dummy"'*)
		echo "\$out" | sed -e 's/"link_netnsid":[0-9]*,//g' -e 's/"link_index":[0-9]*,//g' \
			-e 's/"link":"[^"]*",//g' -e 's/"info_kind":"veth"/"info_kind":""/g' \
			-e 's/"info_kind":"dummy"/"info_kind":""/g' ;;
	*)
		echo "\$out" ;;
	esac
	exit 0
fi
exec "$REAL_IP" "\$@"
EOF
# nft, with every call logged.
cat > "$W/bin/nft" <<EOF
#!/bin/sh
echo "nft \$*" >> "$W/nft.log"
exec "$REAL_NFT" "\$@"
EOF
chmod 0755 "$W/bin/ip" "$W/bin/nft"

fails=0
passes=0
ok() {
	echo "ok   $1"
	passes=$((passes + 1))
}
fail() {
	echo "FAIL $1"
	[ -n "${2:-}" ] && echo "       - $2"
	fails=$((fails + 1))
}
# check LABEL CMD...: CMD must succeed. refuse LABEL CMD...: it must fail.
check() {
	l="$1"
	shift
	if "$@" >/dev/null 2>&1; then ok "$l"; else fail "$l" "$*"; fi
}
refuse() {
	l="$1"
	shift
	if "$@" >/dev/null 2>&1; then fail "$l" "$*"; else ok "$l"; fi
}

# ── namespaces ──────────────────────────────────────────────────────────
# newns NAME: a namespace that lives as long as this script.
newns() {
	unshare -n sleep 3600 &
	eval "NS_$1=$!"
	PIDS="$PIDS $!"
	sleep 0.1
	nsx "$1" ip link set lo up
}
nsx() {
	n="$1"
	shift
	eval "p=\$NS_$n"
	nsenter -t "$p" -n -- "$@"
}
# veth ROUTERSIDE NS NSSIDE
veth() {
	ip link add "$1" type veth peer name "$3"
	eval "p=\$NS_$2"
	ip link set "$3" netns "$p"
	ip link set "$1" up
	nsx "$2" ip link set "$3" up
}
bg_in() {
	n="$1"
	shift
	eval "p=\$NS_$n"
	nsenter -t "$p" -n -- "$@" >/dev/null 2>&1 &
	PIDS="$PIDS $!"
}

# ── the publisher ───────────────────────────────────────────────────────
pub_env() {
	set -- env BURROW_MOCK_UCI="$W/uci.json" NETIFD_DUMP="$W/dump.json" BURROW_TUNNEL_DIR="$W/tunnel" \
		BURROW_STATE_DIR="$W/state" BURROW_RUN_DIR="$W/run" BURROW_TEST_ROOT="$W/root" PATH="$W/bin:$PATH" \
		BURROW_FIREWALL_INIT="${FWINIT:-/nonexistent}" \
		timeout 60 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" "$@"
	if [ -n "${UCODE_EXTRA_L:-}" ]; then
		"$@" -L "$UCODE_EXTRA_L" -S "$here/pub.uc"
	else
		"$@" -S "$here/pub.uc"
	fi
}
# need_table WHAT: the measurements that follow mean something only with the
# table in the kernel; without it they are failed, not passed by accident.
need_table() {
	if nft list table inet burrow >/dev/null 2>&1 && table_has "$1"; then
		ok "the table is loaded ($1)"
		return 0
	fi
	fail "the table is loaded ($1): the measurements below are void" "$(nft list ruleset 2>&1 | head -5)"
	return 1
}
pub() {
	mode="$1"
	shift
	flags=""
	for f in "$@"; do flags="$flags -D $f=1"; done
	pub_env -D cmd=publish -D mode="$mode" $flags
}
activate() {
	pub_env -D cmd=activate -D inst="$1" >/dev/null
}
envelope() {
	pub_env -D cmd=envelope -D dev="$1" -D proto="$2"
}
# table_has TEXT: the guard table holds TEXT outside its set of the
# router's local networks (protect_local4), whose elements name the LAN's
# and the guest's devices too; that set is looked at on its own.
table_has() {
	nft list table inet burrow 2>/dev/null |
		awk '/^\tset protect_local4 \{/ { skip = 1 } !skip { print } skip && /^\t\}/ { skip = 0 }' |
		grep -q -- "$1"
}
# guards DEV TUN: DEV is guarded in the kernel, claimed for TUN's instance
# by the publication the kernel holds (committed or not).
guards() {
	nft list set inet burrow protected_devs 2>/dev/null | grep -q -- "\"$1\"" &&
		[ "$(pub_env -D cmd=holds -D dev="$1" -D tun="$2")" = true ]
}
drops() {
	nft list counter inet burrow burrow_engine_drops 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p'
}
reset_state() {
	nft delete table inet burrow 2>/dev/null
	rm -rf "$W/tunnel" "$W/state" "$W/nft.log"
	mkdir -p "$W/tunnel" "$W/state"
}

# ── traffic ─────────────────────────────────────────────────────────────
pings() {
	nsx "$1" ping -c 1 -W 1 "$2"
}
pings6() {
	nsx "$1" ping -6 -c 1 -W 1 "$2"
}
# tcp_as UID DEV ADDR PORT: a TCP exchange from the router as UID, bound to
# DEV like the engine's sockets; succeeds when the far side answered.
tcp_as() {
	out=$(timeout 6 setpriv --reuid "$1" --regid "$1" --clear-groups \
		socat -T 3 - "TCP:$3:$4,so-bindtodevice=$2,connect-timeout=3" </dev/null 2>/dev/null)
	[ "$out" = pong ]
}
# tcp6_as UID DEV ADDR PORT: the same over IPv6.
tcp6_as() {
	out=$(timeout 6 setpriv --reuid "$1" --regid "$1" --clear-groups \
		socat -T 3 - "TCP6:[$3]:$4,so-bindtodevice=$2,connect-timeout=3" </dev/null 2>/dev/null)
	[ "$out" = pong ]
}
# udp_from NS ADDR [QUERY]: a DNS-sized UDP exchange to ADDR:53; prints the
# answer.
udp_from() {
	echo "${3:-q}" | nsx "$1" timeout 4 socat -T 2 - "UDP4:$2:53" 2>/dev/null
}
# udp_bound NS ADDR:PORT: a UDP socket of NS (router for this one) is bound
# to ADDR:PORT, waiting up to 3 s for it.
udp_bound() {
	ub_n=0
	while [ $ub_n -lt 30 ]; do
		if [ "$1" = router ]; then ub_s=$(ss -Hlun src "$2")
		else ub_s=$(nsx "$1" ss -Hlun src "$2"); fi
		[ -n "$ub_s" ] && return 0
		ub_n=$((ub_n + 1))
		sleep 0.1
	done
	return 1
}
# udp_port NS ADDR SPORT: udp_from from a fixed source port, so that two
# calls are one conntrack flow.
udp_port() {
	echo q | nsx "$1" timeout 4 socat -T 2 - "UDP4:$2:53,sourceport=$3,reuseaddr" 2>/dev/null
}
# tcp_dns NS ADDR: a DNS-sized TCP exchange to ADDR:53; prints the answer.
tcp_dns() {
	nsx "$1" timeout 6 socat -T 3 - "TCP:$2:53,connect-timeout=3" </dev/null 2>/dev/null
}
# tcp_from NS ADDR PORT: a TCP exchange from namespace NS; prints the answer.
tcp_from() {
	nsx "$1" timeout 6 socat -T 3 - "TCP:$2:$3,connect-timeout=3" </dev/null 2>/dev/null
}
# udp53_seen NS: how many UDP datagrams to port 53 namespace NS received
# since the probe table was put there (probe53_on NS).
probe53_on() {
	nsx "$1" nft add table inet probe53
	nsx "$1" nft add chain inet probe53 in '{ type filter hook prerouting priority -300; policy accept; }'
	nsx "$1" nft add rule inet probe53 in udp dport 53 counter
}
udp53_seen() {
	nsx "$1" nft list chain inet probe53 in 2>/dev/null | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'
}
probe53_off() {
	nsx "$1" nft delete table inet probe53 2>/dev/null
}

# ════════════════════════════════════════════════════════════════════════
# The house: LAN, guest, WAN behind DS-Lite (IPv4) and native IPv6, and the
# guest's tunnel.
# ════════════════════════════════════════════════════════════════════════
newns lan
newns guest
newns wan
newns tun
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv6.conf.all.forwarding=1

ip link add br-lan type bridge
ip link add br-guest type bridge
veth lan0 lan c0
veth guest0 guest c0
ip link set lan0 master br-lan
ip link set guest0 master br-guest
ip link set br-lan up
ip link set br-guest up
ip addr add 192.168.1.1/24 dev br-lan
ip addr add 2001:db8:2::1/64 dev br-lan nodad
ip addr add 192.168.3.1/24 dev br-guest
nsx lan ip addr add 192.168.1.2/24 dev c0
nsx lan ip addr add 2001:db8:2::2/64 dev c0 nodad
nsx lan ip route add default via 192.168.1.1
nsx lan ip -6 route add default via 2001:db8:2::1
nsx guest ip addr add 192.168.3.2/24 dev c0
nsx guest ip route add default via 192.168.3.1

# WAN: eth1 carries native IPv6; IPv4 goes through DS-Lite (ds-wan) to the
# AFTR, which decapsulates and routes back through the same tunnel.
veth eth1 wan w0
ip addr add 2001:db8:1::5/64 dev eth1 nodad
nsx wan ip addr add 2001:db8:1::1/64 dev w0 nodad
ip link add ds-wan type ip6tnl mode ipip6 local 2001:db8:1::5 remote 2001:db8:1::1 dev eth1
ip link set ds-wan up
ip addr add 192.0.0.2/32 dev ds-wan
ip route add default dev ds-wan
ip -6 route add 2001:db8:9::/64 via 2001:db8:1::1
nsx wan ip link add ds-aftr type ip6tnl mode ipip6 local 2001:db8:1::1 remote 2001:db8:1::5 dev w0
nsx wan ip link set ds-aftr up
nsx wan ip link add inet0 type dummy
nsx wan ip link set inet0 up
nsx wan ip addr add 198.51.100.10/32 dev inet0
nsx wan ip addr add 185.199.0.10/32 dev inet0
nsx wan ip addr add 2001:db8:9::10/128 dev inet0 nodad
nsx wan ip route add 192.0.0.2/32 dev ds-aftr
nsx wan ip route add 192.168.0.0/16 dev ds-aftr
nsx wan ip -6 route add 2001:db8:2::/64 via 2001:db8:1::5
bg_in wan socat TCP-LISTEN:443,bind=185.199.0.10,fork,reuseaddr SYSTEM:'echo pong'
bg_in wan socat TCP-LISTEN:443,bind=198.51.100.10,fork,reuseaddr SYSTEM:'echo pong'
bg_in wan socat TCP-LISTEN:80,bind=185.199.0.10,fork,reuseaddr SYSTEM:'echo pong'
bg_in wan socat TCP6-LISTEN:443,bind=[2001:db8:9::10],fork,reuseaddr SYSTEM:'echo pong'

# The guest's tunnel: pv_main stands in for the TUN with its engine; the far
# side answers for the internet address and the resolver.
veth pv_main tun t0
ip addr add 10.99.0.1/30 dev pv_main
nsx tun ip addr add 10.99.0.2/30 dev t0
nsx tun ip link add inet0 type dummy
nsx tun ip link set inet0 up
nsx tun ip addr add 198.51.100.10/32 dev inet0
nsx tun ip addr add 94.140.14.14/32 dev inet0
nsx tun ip route add default via 10.99.0.1
bg_in tun socat UDP4-LISTEN:53,bind=94.140.14.14,fork,reuseaddr SYSTEM:'echo tunnel-dns'
# A service of the router's own on loopback.
socat TCP-LISTEN:7,bind=127.0.0.1,fork,reuseaddr SYSTEM:'echo pong' >/dev/null 2>&1 &
PIDS="$PIDS $!"
# The router's own resolver, on both LANs.
socat UDP4-LISTEN:53,bind=192.168.3.1,fork,reuseaddr SYSTEM:'echo router-dns' >/dev/null 2>&1 &
PIDS="$PIDS $!"
socat UDP4-LISTEN:53,bind=192.168.1.1,fork,reuseaddr SYSTEM:'echo router-dns' >/dev/null 2>&1 &
PIDS="$PIDS $!"
socat TCP4-LISTEN:53,bind=192.168.3.1,fork,reuseaddr SYSTEM:'echo router-tcp' >/dev/null 2>&1 &
PIDS="$PIDS $!"
socat TCP4-LISTEN:53,bind=192.168.1.1,fork,reuseaddr SYSTEM:'echo router-tcp' >/dev/null 2>&1 &
PIDS="$PIDS $!"
# The UDP listeners name their family (UDP4-): socat 1.8.0.0, Ubuntu 24.04's,
# cannot bind UDP-LISTEN or UDP-RECV to an address without it ("unknown
# address family 0") and exits. The DNS rows below measure answers against
# these responders, and a refused query only shows the guard when they would
# have answered, so they must be up before any of it is measured.
check "the tunnel's resolver is listening (94.140.14.14:53)" udp_bound tun 94.140.14.14:53
check "the router's resolver is listening on the guest (192.168.3.1:53)" udp_bound router 192.168.3.1:53
check "the router's resolver is listening on the LAN (192.168.1.1:53)" udp_bound router 192.168.1.1:53
# The routing the instance's netifd rules set up (G1): the guest's traffic
# looks up the instance's table, whose default is the tunnel.
ip rule add iif br-guest lookup 100 priority 20000
ip route add default via 10.99.0.2 dev pv_main table 100
# And the local subnets mirrored into that table, as the steering does, so
# what the guest answers to the LAN goes back to the LAN.
ip route add 192.168.1.0/24 dev br-lan table 100
# The modem's management network on the WAN port: the uplink's own link
# network, which a WireGuard instance's table routes locally too. eth1 is
# an uplink: the IPv6 default leaves through it. The link types the
# publisher reads from sysfs are written under the test root: this
# namespace's devices are not in the host's /sys.
ip addr add 192.168.100.5/24 dev eth1
nsx wan ip addr add 192.168.100.1/24 dev w0
ip -6 route add default via 2001:db8:1::1 dev eth1
ip route add 192.168.100.0/24 dev eth1 table 100
bg_in wan socat TCP-LISTEN:80,bind=192.168.100.1,fork,reuseaddr SYSTEM:'echo modem'
mkdir -p "$W/root/sys/class/net/eth1" "$W/root/sys/class/net/ds-wan"
echo 1 > "$W/root/sys/class/net/eth1/type"
echo 769 > "$W/root/sys/class/net/ds-wan/type"
# A service on the LAN and one on the guest network, and a resolver of the
# owner's on the LAN (a NAS with its own DNS, say).
bg_in lan socat TCP-LISTEN:8888,bind=192.168.1.2,fork,reuseaddr SYSTEM:'echo lan-svc'
bg_in guest socat TCP-LISTEN:8888,bind=192.168.3.2,fork,reuseaddr SYSTEM:'echo guest-svc'
bg_in lan socat UDP4-LISTEN:53,bind=192.168.1.2,fork,reuseaddr SYSTEM:'echo lan-dns'
check "the owner's resolver is listening on the LAN (192.168.1.2:53)" udp_bound lan 192.168.1.2:53
sleep 0.3

cat > "$W/uci.json" <<'EOF'
{
 "burrow": {
  "main": { ".type": "instance", "interface": "pv_main", "enabled": "1", "tunnel": "process", "vpn_dns": "filtering",
   "source_network": [ "guest" ], "routing_table": "100" },
  "wgo": { ".type": "instance", "interface": "wg0", "enabled": "1", "source_network": [ "lan" ] }
 },
 "network": {
  "lan": { ".type": "interface", "proto": "static", "device": "br-lan" },
  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },
  "wan6": { ".type": "interface", "proto": "dhcpv6", "device": "eth1" },
  "wan": { ".type": "interface", "proto": "dslite", "tunlink": "wan6" },
  "wg0": { ".type": "interface", "proto": "wireguard", "vpn_type": "burrow" }
 },
 "firewall": {
  "zl": { ".type": "zone", "name": "lan", "network": [ "lan" ] },
  "zg": { ".type": "zone", "name": "guest", "network": [ "guest" ] },
  "zw": { ".type": "zone", "name": "wan", "masq": "1", "network": [ "wan", "wan6" ] }
 },
 "dhcp": {}
}
EOF
cat > "$W/dump.json" <<'EOF'
{ "interface": [
 { "interface": "lan", "up": true, "proto": "static", "l3_device": "br-lan", "device": "br-lan",
   "ipv4-address": [ { "address": "192.168.1.1", "mask": 24 } ],
   "ipv6-address": [ { "address": "2001:db8:2::1", "mask": 64 } ] },
 { "interface": "guest", "up": true, "proto": "static", "l3_device": "br-guest", "device": "br-guest",
   "ipv4-address": [ { "address": "192.168.3.1", "mask": 24 } ] },
 { "interface": "wan6", "up": true, "proto": "dhcpv6", "l3_device": "eth1", "device": "eth1" },
 { "interface": "wan_4", "up": true, "proto": "dslite", "l3_device": "ds-wan", "device": "ds-wan",
   "data": { "zone": "wan" } }
] }
EOF

echo "── [$(date +%s)] baseline, no table"
check 'baseline: the LAN reaches the internet over DS-Lite' pings lan 198.51.100.10
check 'baseline: the LAN reaches the internet over IPv6' pings6 lan 2001:db8:9::10
check 'baseline: the guest is steered into its tunnel' pings guest 198.51.100.10
ip rule del iif br-guest lookup 100 priority 20000
check 'baseline: without its steering the guest leaks to the WAN (what the guards exist for)' \
	pings guest 198.51.100.10
ip rule add iif br-guest lookup 100 priority 20000
check 'baseline: the engine uid reaches anything' tcp_as $ENGINE_UID ds-wan 198.51.100.10 443
check 'baseline: the engine uid reaches a service on loopback' tcp_as $ENGINE_UID lo 127.0.0.1 7
check 'baseline: the engine uid reaches the internet over IPv6' tcp6_as $ENGINE_UID eth1 2001:db8:9::10 443
check 'baseline: the LAN reaches the guest' pings lan 192.168.3.2

# ── the full table, with the engine admitted ────────────────────────────
ENV=$(envelope ds-wan dslite)
case "$ENV" in
	*'"dev": "eth1"'*'"2001:db8:1::1"'*) ok "the DS-Lite envelope is derived from the real stack: $ENV" ;;
	*) fail 'the DS-Lite envelope is derived from the real stack' "$ENV" ;;
esac
ELEMENTS=$(echo "$ENV" | sed -n 's/^{ "elements": \(.*\) }$/\1/p')
mkdir -p "$W/tunnel/pv_main"
printf '{ "run": true, "gen": "1111111111111111111111111111111111111111111111111111111111111111", "argv": [ "/opt/trusttunnel_client/trusttunnel_client", "-c", "/tmp/burrow-tunnel/pv_main/engine.toml" ], "config_sha": "3333333333333333333333333333333333333333333333333333333333333333", "bound_if": "ds-wan", "endpoint": { "addr": "185.199.0.10", "port": 443 }, "envelope": %s, "dns4": "94.140.14.14" }\n' \
	"$ELEMENTS" > "$W/tunnel/pv_main/intent.json"
R=$(pub update)
case "$R" in *'"loaded": "full"'*) ok "published: $R" ;; *) fail 'published' "$R" ;; esac
# Before its claims are committed the guest forwards nothing, not even into
# its own tunnel.
check 'not committed: the guest is guarded' guards br-guest pv_main
refuse 'not committed: the guest has no forward pair' table_has '"br-guest" . "pv_main"'
refuse 'not committed: the guest does not reach its own tunnel' pings guest 198.51.100.10
refuse 'not committed: the engine is not admitted' table_has '185.199.0.10 . 443'
activate main
R=$(pub update)
check 'the engine is admitted once its claims are activated' table_has '185.199.0.10 . 443'
check 'committed: the guest reaches its tunnel' pings guest 198.51.100.10
refuse "the WireGuard instance's networks are not claimed" table_has br-lan

echo "── [$(date +%s)] the liveness probe through the tunnel (real ping and curl)"
# probe_through DEV MS [TARGETS]: burrow.probe once, measured.
probe_through() {
	pub_env -D cmd=probe -D dev="$1" -D ms="$2" ${3:+-D targets="$3"}
}
took_at_most() {
	t=$(printf '%s' "$1" | sed -n 's/.*"took": \([0-9]*\).*/\1/p')
	[ -n "$t" ] && [ "$t" -le "$2" ]
}
nsx tun ip addr add 1.1.1.1/32 dev inet0
nsx tun ip addr add 9.9.9.9/32 dev inet0
# The answer comes back to the TUN's own address from an address `main`
# routes through the uplink. Without netifd's rule for the address of an
# ip4table interface (interface-ip.c: from <addr> lookup <table>) a strict
# reverse-path filter drops it: the probe depends on that rule.
rpf_was=$(sysctl -n net.ipv4.conf.pv_main.rp_filter)
sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.pv_main.rp_filter=1
R=$(probe_through pv_main 15000 1.1.1.1)
case "$R" in *'"ok": false'*) ok "strict rp_filter without netifd's source rule: the answer is dropped, a miss: $R" ;;
	*) fail 'the probe needs the source rule under a strict rp_filter' "$R" ;; esac
ip rule add from 10.99.0.1 lookup 100 priority 10000
R=$(probe_through pv_main 15000)
case "$R" in *'"ok": true'*'"via": "ping"'*) ok "with it, under the same strict filter, the far side answers the ping bound to the TUN: $R" ;;
	*) fail 'the probe pings through the TUN' "$R" ;; esac
# Only through the device: the far side of the uplink has 1.1.1.1 too, and
# is not asked when the TUN's far side does not answer.
nsx wan ip addr add 1.1.1.1/32 dev inet0
nsx tun ip addr del 1.1.1.1/32 dev inet0
nsx tun ip addr del 9.9.9.9/32 dev inet0
R=$(probe_through pv_main 15000)
case "$R" in *'"ok": false'*) ok "nothing answers through the TUN: a miss, though the uplink would answer: $R" ;;
	*) fail 'a silent tunnel is a miss' "$R" ;; esac
if took_at_most "$R" 15000; then ok 'the miss came within its 15 s'; else fail 'the miss within 15 s' "$R"; fi
R=$(probe_through pv_main 2500)
case "$R" in *'"ok": null'*) ok "with 2.5 s nothing is concluded: $R" ;; *) fail 'no result in 2.5 s' "$R" ;; esac
if took_at_most "$R" 2700; then ok 'and nothing outlived the 2.5 s'; else fail 'nothing outlives 2.5 s' "$R"; fi
# The curl fallback: ICMP dropped on the far side, the trace URL answered
# over TLS by a certificate for 1.1.1.1 that curl is told to trust.
if command -v openssl >/dev/null 2>&1; then
	nsx tun ip addr add 1.1.1.1/32 dev inet0
	nsx tun nft add table inet noicmp
	nsx tun nft add chain inet noicmp in '{ type filter hook input priority 0; policy accept; }'
	nsx tun nft add rule inet noicmp in meta l4proto icmp drop
	openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=1.1.1.1' -addext 'subjectAltName=IP:1.1.1.1' \
		-keyout "$W/trace.key" -out "$W/trace.crt" >/dev/null 2>&1
	bg_in tun openssl s_server -accept 1.1.1.1:443 -cert "$W/trace.crt" -key "$W/trace.key" -www -quiet
	sleep 0.5
	R=$(CURL_CA_BUNDLE="$W/trace.crt" probe_through pv_main 15000 1.1.1.1)
	case "$R" in *'"ok": true'*'"via": "curl"'*) ok "the ping dropped, the trace URL answers through the TUN: by curl: $R" ;;
		*) fail 'the curl fallback through the TUN' "$R" ;; esac
	R=$(probe_through pv_main 15000 1.1.1.1)
	case "$R" in *'"ok": false'*) ok "a certificate curl does not trust is no answer: $R" ;;
		*) fail 'an untrusted certificate is a miss' "$R" ;; esac
	nsx tun nft delete table inet noicmp
	nsx tun ip addr del 1.1.1.1/32 dev inet0
else
	echo "skip the curl fallback: no openssl"
fi
nsx wan ip addr del 1.1.1.1/32 dev inet0 2>/dev/null
ip rule del from 10.99.0.1 lookup 100 priority 10000
sysctl -qw net.ipv4.conf.pv_main.rp_filter="$rpf_was"

echo "── [$(date +%s)] the house incident: nothing else is touched"
need_table '"br-guest" . "pv_main"'
check '(a) forwarded LAN IPv4 still flows, through the socket-less DS-Lite encapsulation' pings lan 198.51.100.10
check '(a) forwarded LAN IPv6 still flows' pings6 lan 2001:db8:9::10
nft add table inet probe
nft add chain inet probe out '{ type filter hook postrouting priority 300; policy accept; }'
nft add rule inet probe out oifname eth1 meta l4proto 4 counter
d0=$(drops)
for i in 1 2 3; do nsx lan ping -c 1 -W 1 198.51.100.10 >/dev/null 2>&1; done
enc=$(nft list chain inet probe out | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${enc:-0}" -ge 3 ] && [ "$(drops)" = "$d0" ]; then
	ok "(b) the LAN's IPv4-in-IPv6 packets left eth1 ($enc of them) and none counted as the engine's"
else
	fail '(b) the LAN'"'"'s encapsulated packets leave eth1, none counted as the engine'"'"'s' "enc=$enc drops $d0 -> $(drops)"
fi
nft delete table inet probe
if [ -n "$WGBIN" ] && [ -x "$WGBIN" ]; then
	k1=$("$WGBIN" genkey)
	k2=$("$WGBIN" genkey)
	p1=$(echo "$k1" | "$WGBIN" pubkey)
	p2=$(echo "$k2" | "$WGBIN" pubkey)
	ip link add wg0 type wireguard
	nsx wan ip link add wg1 type wireguard
	echo "$k1" > "$W/k1"
	echo "$k2" > "$W/k2"
	"$WGBIN" set wg0 private-key "$W/k1" peer "$p2" endpoint '[2001:db8:1::1]:51820' allowed-ips 10.77.0.2/32
	nsx wan "$WGBIN" set wg1 private-key "$W/k2" listen-port 51820 peer "$p1" allowed-ips 10.77.0.1/32
	ip addr add 10.77.0.1/24 dev wg0
	nsx wan ip addr add 10.77.0.2/24 dev wg1
	ip link set wg0 up
	nsx wan ip link set wg1 up
	check '(c) a kernel WireGuard tunnel of the router still works' sh -c \
		"ping -c 1 -W 2 10.77.0.2 || ping -c 1 -W 2 10.77.0.2"
else
	echo "skip (c) kernel WireGuard: no wg binary (set WG=)"
fi
check "(f) the router's own traffic still flows" ping -c 1 -W 1 198.51.100.10
check "(f) root's own sockets are not the engine's" tcp_as 0 ds-wan 198.51.100.10 443
check "(f) nor is a relay's, bound to its uplink as its own user" tcp_as 431 ds-wan 198.51.100.10 443

# ── routes that are not in effect withdraw nothing ──────────────────────
# A protected guest whose configuration gains a default route that is not in
# effect keeps its guards: a claim is withdrawn only when the kernel routes
# the household's way out through it. Measured with the guest's steering
# removed, so that only the guards stand between it and the WAN: no echo
# request of the guest may reach the WAN's receiver.
# not_in_effect LABEL UCI-SECTIONS [KERNEL-SETUP KERNEL-TEARDOWN DUMP-INTERFACE lan_routed]
# (lan_routed: the setup does route the LAN's traffic through the guest)
not_in_effect() {
	label="$1"
	ip rule del iif br-guest lookup 100 priority 20000
	refuse "$label: control, without steering the guest does not reach the WAN" pings guest 198.51.100.10
	nsx wan nft add table inet probe_g
	nsx wan nft add chain inet probe_g in '{ type filter hook input priority -300; policy accept; }'
	nsx wan nft add rule inet probe_g in ip saddr 192.168.3.2 icmp type echo-request counter
	cp "$W/uci.json" "$W/uci.saved"
	cp "$W/dump.json" "$W/dump.saved"
	cp "$W/tunnel/pubstate.json" "$W/pub.saved"
	sed -i "s/  \"guest\": { \".type\": \"interface\", \"proto\": \"static\", \"device\": \"br-guest\" },/&\n$2/" "$W/uci.json"
	[ -n "${5:-}" ] && sed -i "s/^] }\$/ ,$5\n] }/" "$W/dump.json"
	[ -n "${3:-}" ] && eval "$3"
	via=$(ip route get 1.1.1.1 from 192.168.1.2 iif br-lan 2>&1)
	if [ "${6:-}" = lan_routed ]; then
		case "$via" in *'dev br-guest'*) ok "$label: the kernel routes the LAN through the guest ($(echo $via | head -c 60))" ;;
			*) fail "$label: the kernel routes the LAN through the guest" "$via" ;; esac
	else
		case "$via" in *'dev br-guest'*) fail "$label: the kernel does not route the LAN through the guest" "$via" ;;
			*) ok "$label: the kernel does not route the LAN through the guest ($(echo $via | head -c 60))" ;; esac
	fi
	case "$(ip route get 1.1.1.1 2>&1)" in *'dev br-guest'*) fail "$label: the router's own traffic does not go through the guest" ;;
		*) ok "$label: the router's own traffic does not go through the guest" ;; esac
	R=$(pub update)
	check "$label: the guest's guards stay" table_has '"br-guest"'
	refuse "$label: the guest without steering still does not reach the WAN" pings guest 198.51.100.10
	n=$(nsx wan nft list chain inet probe_g in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
	if [ "${n:-1}" = 0 ]; then ok "$label: no echo request of the guest reached the WAN"
	else fail "$label: no echo request of the guest reached the WAN" "$n arrived; publish: $R"; fi
	[ -n "${4:-}" ] && eval "$4"
	cp "$W/uci.saved" "$W/uci.json"
	cp "$W/dump.saved" "$W/dump.json"
	cp "$W/pub.saved" "$W/tunnel/pubstate.json"
	nsx wan nft delete table inet probe_g
	ip rule add iif br-guest lookup 100 priority 20000
	pub update >/dev/null
}
not_in_effect 'a disabled saved default route of the guest' \
	'  "disabled_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "disabled": "1" },'
# A default of the guest in table 1234, looked up for the LAN by a rule that
# comes after main: the kernel routes the LAN through main and never gets
# there.
ip route add default via 192.168.3.254 dev br-guest table 1234 onlink
ip rule add iif br-lan lookup 1234 priority 40000
via=$(ip route get 198.51.100.10 from 192.168.1.2 iif br-lan 2>&1)
case "$via" in *'dev ds-wan'*) ok "a rule after main: the kernel routes the LAN through main ($via)" ;;
	*) fail 'a rule after main: the kernel routes the LAN through main' "$via" ;; esac
not_in_effect 'a default of the guest in a table looked up only after main' \
	'  "policy_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "table": "1234" },\n  "late_rule": { ".type": "rule", "in": "lan", "lookup": "1234", "priority": "40000" },'
ip rule del iif br-lan lookup 1234 priority 40000
ip route flush table 1234
# Earlier rules intercept the LAN before a rule that would reach the guest's
# table: a steering lookup and a kill-switch prohibit of another instance.
not_in_effect 'a default of the guest in a table whose rule earlier rules shadow' \
	'  "policy_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "table": "1234" },\n  "later": { ".type": "rule", "in": "lan", "lookup": "1234", "priority": "22000" },\n  "earlier": { ".type": "rule", "in": "lan", "lookup": "100", "priority": "20000", "burrow_managed": "1", "burrow_role": "steer_lookup", "burrow_iface": "wg_other" },\n  "prohibit": { ".type": "rule", "in": "lan", "action": "prohibit", "priority": "21000", "burrow_managed": "1", "burrow_role": "steer_prohibit", "burrow_iface": "wg_other" },' \
	'ip route add default via 192.168.3.254 dev br-guest table 1234; ip rule add iif br-lan lookup 100 priority 20000; ip rule add iif br-lan prohibit priority 21000; ip rule add iif br-lan lookup 1234 priority 22000' \
	'ip rule del iif br-lan lookup 100 priority 20000; ip rule del iif br-lan prohibit priority 21000; ip rule del iif br-lan lookup 1234 priority 22000; ip route flush table 1234'
not_in_effect 'a default of the guest in the kernel'"'"'s default table (consulted after main)' \
	'  "policy_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "table": "default" },' \
	'ip route add default via 192.168.3.254 dev br-guest table 253' 'ip route flush table 253'
not_in_effect 'a static alias on the guest'"'"'s bridge that is not up, with a default of its own' \
	'  "standby": { ".type": "interface", "proto": "static", "device": "br-guest", "auto": "0", "ipaddr": "192.168.4.1\/24" },\n  "standby_default": { ".type": "route", "interface": "standby", "target": "0.0.0.0\/0", "gateway": "192.168.4.254" },' \
	'' '' '{ "interface": "standby", "up": false, "proto": "static", "device": "br-guest", "route": [] }'
not_in_effect 'a default of the guest committed but not applied' \
	'  "pending_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254" },'
not_in_effect 'a default of the guest in main whose metric loses to the WAN'"'"'s' \
	'  "standby_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "metric": "999" },' \
	'ip route add default via 192.168.3.254 dev br-guest metric 999' 'ip route del default via 192.168.3.254 dev br-guest metric 999'

# ── the guest that does become the way out ──────────────────────────────
# The guest is made the household's IPv4 way out: a gateway on it in the
# configuration, its default in main, the old WAN default gone. Until a
# publication sees the kernel's route, the guards stay and cut the LAN's
# traffic routed there (the accepted window); the next publication
# withdraws the claim and the LAN's traffic flows through the guest.
echo "── [$(date +%s)] the guest becomes the way out"
nsx guest ip addr add 192.168.3.254/24 dev c0
nsx guest nft add table inet probe_w
nsx guest nft add chain inet probe_w pre '{ type filter hook prerouting priority -300; policy accept; }'
nsx guest nft add rule inet probe_w pre ip saddr 192.168.1.2 ip daddr 198.51.100.10 icmp type echo-request counter
cp "$W/uci.json" "$W/uci.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
sed -i 's/  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },/  "guest": { ".type": "interface", "proto": "static", "device": "br-guest", "gateway": "192.168.3.254" },/' "$W/uci.json"
ip route del default dev ds-wan
ip route add default via 192.168.3.254 dev br-guest
via=$(ip route get 1.1.1.1 from 192.168.1.2 iif br-lan 2>&1)
case "$via" in *'dev br-guest'*) ok "the kernel routes the LAN through the guest ($via)" ;;
	*) fail 'the kernel routes the LAN through the guest' "$via" ;; esac
check 'before a publication sees the route, the guest'"'"'s guards stay' table_has '"br-guest"'
nsx lan ping -c 1 -W 1 198.51.100.10 >/dev/null 2>&1
n=$(nsx guest nft list chain inet probe_w pre | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'and the LAN'"'"'s traffic routed there is cut (the accepted window)'
else fail 'and the LAN'"'"'s traffic routed there is cut' "$n arrived"; fi
R=$(pub update)
refuse "the next publication withdraws the guest's claim ($R)" table_has '"br-guest"'
for i in 1 2; do nsx lan ping -c 1 -W 1 198.51.100.10 >/dev/null 2>&1; done
n=$(nsx guest nft list chain inet probe_w pre | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-0}" -ge 1 ]; then ok "the LAN's traffic now flows through the guest ($n echo requests arrived)"
else fail "the LAN's traffic now flows through the guest" "$n arrived; publish: $R"; fi
ip route del default via 192.168.3.254 dev br-guest
ip route add default dev ds-wan
cp "$W/uci.saved" "$W/uci.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
nsx guest nft delete table inet probe_w
nsx guest ip addr del 192.168.3.254/24 dev c0
R=$(pub update)
check "with the guest no way out again, its claim is published again ($R)" table_has '"br-guest" . "pv_main"'
# Only the LAN's forwarded traffic is sent out through the guest (a policy
# rule of its own); the router's own traffic still leaves through the WAN.
# Only the router's own lookups are evidence, so the claim is kept and the
# LAN's traffic routed there is cut: an outage in that configuration, never
# a leak.
cp "$W/uci.json" "$W/uci.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
sed -i 's/  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },/  "guest": { ".type": "interface", "proto": "static", "device": "br-guest", "gateway": "192.168.3.254" },/' "$W/uci.json"
nsx guest ip addr add 192.168.3.254/24 dev c0
nsx guest nft add table inet probe_w
nsx guest nft add chain inet probe_w pre '{ type filter hook prerouting priority -300; policy accept; }'
nsx guest nft add rule inet probe_w pre ip saddr 192.168.1.2 ip daddr 198.51.100.10 icmp type echo-request counter
ip route add default via 192.168.3.254 dev br-guest table 1234
ip rule add iif br-lan lookup 1234 priority 15000
via=$(ip route get 1.1.1.1 from 192.168.1.2 iif br-lan 2>&1)
case "$via" in *'dev br-guest'*) ok "only the LAN routed out through the guest: the kernel routes the LAN there ($via)" ;;
	*) fail 'only the LAN routed out through the guest: the kernel routes the LAN there' "$via" ;; esac
R=$(pub update 2>&1)
check "only the LAN routed out through the guest: the claim is kept ($R)" table_has '"br-guest" . "pv_main"'
case "$(cat "$W/tunnel/pubstate.json")" in *'"claim_refused"'*'"guest"'*) ok 'and the refusal is recorded for status' ;;
	*) fail 'and the refusal is recorded for status' "$(cat "$W/tunnel/pubstate.json")" ;; esac
for i in 1 2; do nsx lan ping -c 1 -W 1 198.51.100.10 >/dev/null 2>&1; done
n=$(nsx guest nft list chain inet probe_w pre | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'and the LAN'"'"'s traffic routed there is not forwarded into the guest (an outage, not a leak)'
else fail 'and the LAN'"'"'s traffic routed there is not forwarded into the guest' "$n arrived"; fi
ip rule del iif br-lan lookup 1234 priority 15000
ip route flush table 1234
nsx guest nft delete table inet probe_w
nsx guest ip addr del 192.168.3.254/24 dev c0
cp "$W/uci.saved" "$W/uci.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
R=$(pub update)
check "and is published as admitted again once the rule is gone ($R)" table_has '"br-guest" . "pv_main"'
# A source policy for one LAN host no client uses sends that host out
# through the guest; the real clients and the router keep the WAN.
not_in_effect 'a default of the guest for one LAN source address' \
	'  "policy_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "table": "1234" },\n  "one_host": { ".type": "rule", "src": "192.168.1.77\/32", "in": "lan", "lookup": "1234", "priority": "100" },' \
	'ip route add default via 192.168.3.254 dev br-guest table 1234; ip rule add from 192.168.1.77 iif br-lan lookup 1234 priority 100' \
	'ip rule del from 192.168.1.77 iif br-lan lookup 1234 priority 100; ip route flush table 1234'
# The LAN protected by a second process instance, and routed by a rule
# through the guest: the LAN's own guard confines it, so it is no way out
# for anyone. The guest keeps its guard.
cp "$W/uci.json" "$W/uci.saved0"
sed -i 's/  "wgo": { ".type": "instance", "interface": "wg0", "enabled": "1", "source_network": \[ "lan" \] }/  "two": { ".type": "instance", "interface": "pv_two", "enabled": "1", "tunnel": "process", "source_network": [ "lan" ], "routing_table": "200" }/' "$W/uci.json"
sed -i 's/  "wg0": { ".type": "interface", "proto": "wireguard", "vpn_type": "burrow" }/  "pv_two": { ".type": "interface", "proto": "none", "device": "pv_two", "burrow_tunnel": "process", "ipv6": "0", "vpn_type": "burrow" }/' "$W/uci.json"
R=$(pub update)
check "the LAN claimed by a second process instance ($R)" table_has '"br-lan"'
not_in_effect 'a default of the guest the LAN, protected by another instance, is routed to' \
	'  "policy_default": { ".type": "route", "interface": "guest", "target": "0.0.0.0\/0", "gateway": "192.168.3.254", "table": "1234" },\n  "lan_rule": { ".type": "rule", "in": "lan", "lookup": "1234", "priority": "15000" },' \
	'ip route add default via 192.168.3.254 dev br-guest table 1234; ip rule add iif br-lan lookup 1234 priority 15000' \
	'ip rule del iif br-lan lookup 1234 priority 15000; ip route flush table 1234' '' lan_routed
check 'and the LAN keeps its own guard' table_has '"br-lan"'
cp "$W/uci.saved0" "$W/uci.json"
R=$(pub update)
refuse "the LAN unclaimed again ($R)" table_has '"br-lan"'

# ── a claimed network moved to another device ───────────────────────────
# The configuration moves the guest to a new device before netifd applies
# it: the guest is still up on its old bridge. Both stay protected until
# netifd shows the guest on the new device.
echo "── [$(date +%s)] a claimed network moved to another device"
ip link add fresh0 type dummy
ip link set fresh0 up
ip rule del iif br-guest lookup 100 priority 20000
refuse 'moved: control, without steering the guest does not reach the WAN' pings guest 198.51.100.10
nsx wan nft add table inet probe_m
nsx wan nft add chain inet probe_m in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe_m in ip saddr 192.168.3.2 icmp type echo-request counter
cp "$W/uci.json" "$W/uci.saved"
cp "$W/dump.json" "$W/dump.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
sed -i 's/  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },/  "guest": { ".type": "interface", "proto": "static", "device": "fresh0" },/' "$W/uci.json"
R=$(pub update)
check "moved, not applied: the new device is protected ($R)" guards fresh0 pv_main
check 'moved, not applied: the old bridge the guest is still on stays protected' guards br-guest pv_main
refuse 'moved, not applied: the guest on the old bridge still does not reach the WAN' pings guest 198.51.100.10
n=$(nsx wan nft list chain inet probe_m in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'moved, not applied: no echo request of the guest reached the WAN'
else fail 'moved, not applied: no echo request of the guest reached the WAN' "$n arrived; publish: $R"; fi
sed -i 's/{ "interface": "guest", "up": true, "proto": "static", "l3_device": "br-guest", "device": "br-guest",/{ "interface": "guest", "up": true, "proto": "static", "l3_device": "fresh0", "device": "fresh0",/' "$W/dump.json"
R=$(pub update)
refuse "moved and applied (netifd shows the guest on the new device): the old bridge is released ($R)" \
	table_has '"br-guest"'
check 'moved and applied: the new device stays protected' guards fresh0 pv_main
cp "$W/uci.saved" "$W/uci.json"
cp "$W/dump.saved" "$W/dump.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
nsx wan nft delete table inet probe_m
ip rule add iif br-guest lookup 100 priority 20000
ip link del fresh0
R=$(pub update)
check "the guest back on its bridge ($R)" table_has '"br-guest" . "pv_main"'

# ── a network handed from one instance to another ───────────────────────
# One commit disables the instance that protects the guest and enables a
# second one that claims it. Released in full, the first one stops
# blocking at once: the guest is guarded by the second in the same
# publication. Still draining (its engine not gone), the first keeps
# guarding it until it drains.
echo "── [$(date +%s)] a network handed from one instance to another"
ip rule del iif br-guest lookup 100 priority 20000
refuse 'handover: control, without steering the guest does not reach the WAN' pings guest 198.51.100.10
nsx wan nft add table inet probe_h
nsx wan nft add chain inet probe_h in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe_h in ip saddr 192.168.3.2 icmp type echo-request counter
cp "$W/uci.json" "$W/uci.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
handover_uci() {
	sed -i 's/  "main": { ".type": "instance", "interface": "pv_main", "enabled": "1", "tunnel": "process",/  "main": { ".type": "instance", "interface": "pv_main", "enabled": "0", "tunnel": "process",/' "$W/uci.json"
	sed -i 's/^   "source_network": \[ "guest" \], "routing_table": "100" },$/&\n  "two": { ".type": "instance", "interface": "pv_two", "enabled": "1", "tunnel": "process", "source_network": [ "guest" ], "routing_table": "200" },/' "$W/uci.json"
	sed -i 's/^  "wg0": { ".type": "interface", "proto": "wireguard", "vpn_type": "burrow" }$/&,\n  "pv_two": { ".type": "interface", "proto": "none", "device": "pv_two", "burrow_tunnel": "process", "ipv6": "0", "vpn_type": "burrow" }/' "$W/uci.json"
}
handover_uci
R=$(pub update)
check "handover, the first instance released in full: the second guards the guest in the same publication ($R)" \
	guards br-guest pv_two
refuse 'handover: the first instance no longer guards it' table_has '"pv_main"'
refuse 'handover: the guest without steering still does not reach the WAN' pings guest 198.51.100.10
n=$(nsx wan nft list chain inet probe_h in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'handover: no echo request of the guest reached the WAN'
else fail 'handover: no echo request of the guest reached the WAN' "$n arrived; publish: $R"; fi
# The same while the first instance's engine is still there.
cp "$W/uci.saved" "$W/uci.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
pub update >/dev/null
printf '{ "pv_main": { "iface": "pv_main", "kind": "process", "state": "active" } }\n' > "$W/state/tunnels.json"
handover_uci
R=$(pub update)
check "handover, the first instance still draining: it keeps guarding the guest ($R)" guards br-guest pv_main
case "$(cat "$W/tunnel/pubstate.json")" in *'claimed by instance main'*) ok 'and the second is refused, saying by whom' ;;
	*) fail 'and the second is refused, saying by whom' "$(cat "$W/tunnel/pubstate.json")" ;; esac
refuse 'handover while draining: the guest without steering still does not reach the WAN' pings guest 198.51.100.10
rm -f "$W/state/tunnels.json"
R=$(pub update)
check "once it has drained, the next publication hands the guest over ($R)" guards br-guest pv_two
refuse 'handover after draining: the guest without steering still does not reach the WAN' pings guest 198.51.100.10
n=$(nsx wan nft list chain inet probe_h in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'handover, all of it: no echo request of the guest reached the WAN'
else fail 'handover, all of it: no echo request of the guest reached the WAN' "$n arrived"; fi
cp "$W/uci.saved" "$W/uci.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
nsx wan nft delete table inet probe_h
ip rule add iif br-guest lookup 100 priority 20000
R=$(pub update)
check "the guest back with the first instance ($R)" table_has '"br-guest" . "pv_main"'
# A move not yet applied, then the network handed to the second instance
# in one commit: both the new device and the old bridge the guest is still
# on stay guarded, by the second instance; once netifd shows the guest on
# the new device, the old bridge is released.
echo "── [$(date +%s)] a move not applied, then a handover"
ip link add fresh0 type dummy
ip link set fresh0 up
ip rule del iif br-guest lookup 100 priority 20000
refuse 'move and handover: control, without steering the guest does not reach the WAN' pings guest 198.51.100.10
nsx wan nft add table inet probe_mh
nsx wan nft add chain inet probe_mh in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe_mh in ip saddr 192.168.3.2 icmp type echo-request counter
cp "$W/uci.json" "$W/uci.saved"
cp "$W/dump.json" "$W/dump.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
sed -i 's/  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },/  "guest": { ".type": "interface", "proto": "static", "device": "fresh0" },/' "$W/uci.json"
R=$(pub update)
check "move and handover: the move pending, both devices guarded ($R)" eval \
	'guards fresh0 pv_main && guards br-guest pv_main'
handover_uci
R=$(pub update)
check "move and handover: the second instance guards the new device ($R)" guards fresh0 pv_two
check 'move and handover: and the old bridge the guest is still on' guards br-guest pv_two
refuse 'move and handover: the guest on the old bridge still does not reach the WAN' pings guest 198.51.100.10
n=$(nsx wan nft list chain inet probe_mh in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'move and handover: no echo request of the guest reached the WAN'
else fail 'move and handover: no echo request of the guest reached the WAN' "$n arrived; publish: $R"; fi
sed -i 's/{ "interface": "guest", "up": true, "proto": "static", "l3_device": "br-guest", "device": "br-guest",/{ "interface": "guest", "up": true, "proto": "static", "l3_device": "fresh0", "device": "fresh0",/' "$W/dump.json"
R=$(pub update)
refuse "move and handover, the move applied: the old bridge is released ($R)" table_has '"br-guest"'
check 'move and handover, the move applied: the new device stays guarded by the second instance' \
	guards fresh0 pv_two
cp "$W/uci.saved" "$W/uci.json"
cp "$W/dump.saved" "$W/dump.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
nsx wan nft delete table inet probe_mh
ip rule add iif br-guest lookup 100 priority 20000
ip link del fresh0
R=$(pub update)
check "the guest back with the first instance on its bridge ($R)" table_has '"br-guest" . "pv_main"'
# The guest deleted from the configuration while netifd still has it (not
# applied): its clients may still be on the bridge, so it stays guarded;
# once netifd no longer has it, it is released.
echo "── [$(date +%s)] a protected network deleted"
ip rule del iif br-guest lookup 100 priority 20000
refuse 'deleted: control, without steering the guest does not reach the WAN' pings guest 198.51.100.10
nsx wan nft add table inet probe_d
nsx wan nft add chain inet probe_d in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe_d in ip saddr 192.168.3.2 icmp type echo-request counter
cp "$W/uci.json" "$W/uci.saved"
cp "$W/dump.json" "$W/dump.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
sed -i '/^  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },$/d' "$W/uci.json"
R=$(pub update)
check "deleted, not applied: the bridge stays guarded ($R)" table_has '"br-guest" . "pv_main"'
refuse 'deleted, not applied: the guest still does not reach the WAN' pings guest 198.51.100.10
n=$(nsx wan nft list chain inet probe_d in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok 'deleted, not applied: no echo request of the guest reached the WAN'
else fail 'deleted, not applied: no echo request of the guest reached the WAN' "$n arrived; publish: $R"; fi
sed -i '/{ "interface": "guest", "up": true, "proto": "static", "l3_device": "br-guest", "device": "br-guest",$/,+1d' "$W/dump.json"
R=$(pub update)
refuse "deleted and applied (netifd no longer has it): the bridge is released ($R)" table_has '"br-guest"'
cp "$W/uci.saved" "$W/uci.json"
cp "$W/dump.saved" "$W/dump.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"
nsx wan nft delete table inet probe_d
ip rule add iif br-guest lookup 100 priority 20000
R=$(pub update)
check "the guest configured again ($R)" table_has '"br-guest" . "pv_main"'

echo "── [$(date +%s)] the protected guest"
need_table 'protect_dns4'
check '(d) the guest reaches the internet through its tunnel' pings guest 198.51.100.10
ip rule del iif br-guest lookup 100 priority 20000
refuse '(d) the guest without its steering does not reach the WAN' pings guest 198.51.100.10
ip rule add iif br-guest lookup 100 priority 20000
# The router's local networks: the guest forwards to them and they to it,
# as a WireGuard instance's network does; fw4 decides what may pass (below).
check '(d) the local networks are published: the LAN, the guest itself, the modem on the uplink' sh -c \
	"nft list set inet burrow protect_local4 | grep -q '\"br-lan\" . 192.168.1.0/24' &&
	 nft list set inet burrow protect_local4 | grep -q '\"br-guest\" . 192.168.3.0/24' &&
	 nft list set inet burrow protect_local4 | grep -q '\"eth1\" . 192.168.100.0/24'"
refuse '(d) and nothing through the DS-Lite uplink' sh -c "nft list set inet burrow protect_local4 | grep -q ds-wan"
a=$(tcp_from guest 192.168.1.2 8888)
[ "$a" = lan-svc ] && ok '(d) the guest reaches a service on the LAN' || fail '(d) the guest reaches a service on the LAN' "answer: $a"
a=$(tcp_from lan 192.168.3.2 8888)
[ "$a" = guest-svc ] && ok '(d) and a client on the LAN reaches a service on the guest network' || \
	fail '(d) a client on the LAN reaches a service on the guest network' "answer: $a"
check '(d) the guest pings the LAN' pings guest 192.168.1.2
# The modem's management network: the uplink's own link, local as on
# WireGuard. Its answer comes back through eth1 for the test's sake.
nsx wan ip route add 192.168.3.0/24 via 192.168.100.5 dev w0
a=$(tcp_from guest 192.168.100.1 80)
[ "$a" = modem ] && ok '(d) the guest reaches the modem on the uplink'"'"'s own link network, as on WireGuard' || \
	fail '(d) the guest reaches the modem on the uplink'"'"'s link network' "answer: $a"
nsx wan ip route del 192.168.3.0/24 via 192.168.100.5 dev w0
# An address that looks local but leaves through the uplink: the guest's
# table sends one LAN address out through DS-Lite. Keyed on the device, it
# is no local network: refused, and nothing of it reaches the WAN.
nsx wan ip addr add 192.168.1.77/32 dev inet0
ip route add 192.168.1.77/32 dev ds-wan table 100
nsx wan nft add table inet probe_l
nsx wan nft add chain inet probe_l in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe_l in ip saddr 192.168.3.2 icmp type echo-request counter
refuse '(d) a LAN-looking address routed out through the uplink is refused' pings guest 192.168.1.77
n=$(nsx wan nft list chain inet probe_l in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
if [ "${n:-1}" = 0 ]; then ok '(d) and none of its packets reached the WAN'
else fail '(d) none of its packets reached the WAN' "$n arrived"; fi
nsx wan nft delete table inet probe_l
# The guard's answer to what it refuses is the router's own ICMP, routed by
# the rules with the refused packet's TOS, and it quotes that packet. An
# owner's rule by TOS with no ingress sends the router's packets of that TOS
# out through DS-Lite: the answer is dropped where it would leave, nothing
# of it reaches the WAN; one with no TOS is still answered at once.
ip route add default dev ds-wan table 1236
ip rule add tos 0x10 lookup 1236 priority 100
nsx wan nft add table inet probe_i
nsx wan nft add chain inet probe_i pre '{ type filter hook prerouting priority -300; policy accept; }'
nsx wan nft add rule inet probe_i pre ip daddr 192.168.3.0/24 icmp type destination-unreachable counter
out=$(nsx guest ping -c 3 -i 0.3 -W 1 -Q 0x10 192.168.1.77 2>&1)
n=$(nsx wan nft list chain inet probe_i pre | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
case "$out" in *' 0 received'*)
	if [ "${n:-1}" = 0 ]; then ok '(d) a refused packet whose answer an owner'"'"'s rule by TOS would send out through the uplink: dropped, nothing of it reaches the WAN'
	else fail '(d) a refused packet whose answer leaves through the uplink: nothing of it reaches the WAN' "$n answers arrived"; fi ;;
	*) fail '(d) a refused packet of the TOS the owner routes out through the uplink: refused' "$out" ;; esac
out=$(nsx guest ping -c 1 -W 1 192.168.1.77 2>&1)
case "$out" in *'Packet filtered'*) ok '(d) and one with no TOS is answered at once (administratively prohibited)' ;;
	*) fail '(d) a refused packet with no TOS is answered at once' "$out" ;; esac
ip rule del tos 0x10 lookup 1236 priority 100
# A rule by protocol sends every answer of the router's (an ICMP error
# whatever it refuses, a ping's reply) out through DS-Lite: dropped there.
ip rule add ipproto icmp lookup 1236 priority 100
nsx wan nft add rule inet probe_i pre ip daddr 192.168.3.0/24 icmp type echo-reply counter
nsx wan nft reset counters table inet probe_i >/dev/null
out=$(nsx guest ping -c 3 -i 0.3 -W 1 192.168.1.77 2>&1)
out2=$(nsx guest ping -c 2 -i 0.3 -W 1 192.168.3.1 2>&1)
n=$(nsx wan nft list chain inet probe_i pre | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | awk '{ s += $1 } END { print s + 0 }')
case "$out" in *' 0 received'*)
	if [ "${n:-1}" = 0 ]; then ok '(d) an owner'"'"'s rule that sends the router'"'"'s ICMP out through the uplink: its errors and its ping replies to the guest are dropped, nothing reaches the WAN'
	else fail '(d) with a rule that sends the router'"'"'s ICMP out: nothing of the answers reaches the WAN' "$n answers arrived"; fi ;;
	*) fail '(d) with a rule that sends the router'"'"'s ICMP out: refused' "$out" ;; esac
case "$out2" in *' 0 received'*) ok '(d) and the guest'"'"'s ping of the router gets no reply (it would leave by the uplink)' ;;
	*) fail '(d) the router'"'"'s replies to a ping routed out through the uplink are dropped' "$out2" ;; esac
ip rule del ipproto icmp lookup 1236 priority 100
check '(d) the router itself still reaches the guest' ping -c 1 -W 1 192.168.3.2
check '(d) and the guest the router' nsx guest ping -c 1 -W 1 192.168.3.1
# A source the guest's network does not hold: its answer would be routed
# out through the uplink. Not answered, and nothing reaches the WAN.
nsx guest ip addr add 10.77.0.9/32 dev c0
nsx wan nft add rule inet probe_i pre ip daddr 10.77.0.9 icmp type destination-unreachable counter
nsx wan nft reset counters table inet probe_i >/dev/null
out=$(nsx guest ping -c 2 -i 0.3 -W 1 -I 10.77.0.9 192.168.1.77 2>&1)
n=$(nsx wan nft list chain inet probe_i pre | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | awk '{ s += $1 } END { print s + 0 }')
case "$out" in *'Packet filtered'*) fail '(d) a source the guest'"'"'s network does not hold is not answered' "$out" ;;
	*' 0 received'*) if [ "$n" = 0 ]; then ok '(d) a source the guest'"'"'s network does not hold: refused, not answered, nothing reaches the WAN'
		else fail '(d) a foreign source: nothing reaches the WAN' "$n answers arrived"; fi ;;
	*) fail '(d) a source the guest'"'"'s network does not hold is refused' "$out" ;; esac
nsx guest ip addr del 10.77.0.9/32 dev c0
nsx wan nft delete table inet probe_i
ip route del default dev ds-wan table 1236
ip route del 192.168.1.77/32 dev ds-wan table 100
nsx wan ip addr del 192.168.1.77/32 dev inet0
a=$(udp_from guest 1.1.1.1)
if [ "$a" = tunnel-dns ]; then ok '(d) the guest'"'"'s DNS to anywhere goes to the resolver through the tunnel'
else fail '(d) the guest'"'"'s DNS goes to the resolver through the tunnel' "answer: $a"; fi
a=$(udp_from guest 192.168.3.1)
if [ "$a" = tunnel-dns ]; then ok '(d) the guest'"'"'s DNS to the router is sent to the resolver too'
else fail '(d) the guest'"'"'s DNS to the router is sent to the resolver' "answer: $a"; fi
a=$(udp_from lan 192.168.1.1)
if [ "$a" = router-dns ]; then ok '(a) the LAN'"'"'s DNS to the router is answered by the router'
else fail '(a) the LAN'"'"'s DNS to the router is answered by the router' "answer: $a"; fi

echo "── [$(date +%s)] DNS: the owner's redirect first, then burrow's, or nothing"
# No redirect of the owner's: every query of the guest goes to the
# provider's resolver through the tunnel, and none reaches the uplink.
probe53_on wan
a=$(udp_from guest 8.8.8.8 example.com)
[ "$a" = tunnel-dns ] && ok 'no redirect of the owner'"'"'s: an internet name goes to the provider through the tunnel' || \
	fail 'no redirect of the owner'"'"'s: to the provider through the tunnel' "answer: $a"
[ "$(udp53_seen wan)" = 0 ] && ok 'and nothing reaches the uplink on port 53' || \
	fail 'nothing reaches the uplink on port 53' "$(udp53_seen wan) seen"
# A redirect of the owner's (what fw4 renders for one: a DNAT in a chain at
# priority dstnat) to a resolver on the LAN: it comes first, for a local
# name and an internet name alike; nothing reaches the provider or the
# uplink.
nft add table inet owner
nft add chain inet owner dstnat '{ type nat hook prerouting priority dstnat; policy accept; }'
nft add rule inet owner dstnat iifname br-guest meta l4proto '{ tcp, udp }' th dport 53 dnat ip to 192.168.1.2:53
probe53_on tun
a=$(udp_from guest 192.168.3.1 iptv.home.lan)
[ "$a" = lan-dns ] && ok 'the owner'"'"'s redirect to a resolver on the LAN wins: a local name is answered there' || \
	fail 'the owner'"'"'s redirect wins for a local name' "answer: $a"
a=$(udp_from guest 8.8.8.8 example.com)
[ "$a" = lan-dns ] && ok 'and so is an internet name' || fail 'the owner'"'"'s redirect wins for an internet name' "answer: $a"
[ "$(udp53_seen tun)" = 0 ] && ok 'nothing of it reaches the provider' || fail 'nothing reaches the provider' "$(udp53_seen tun) seen"
[ "$(udp53_seen wan)" = 0 ] && ok 'nor the uplink' || fail 'nothing reaches the uplink' "$(udp53_seen wan) seen"
# The same to the router's own resolver (dnsmasq on the LAN address): the
# router's input takes it, because the owner's rule sent it there.
nft flush chain inet owner dstnat
nft add rule inet owner dstnat iifname br-guest meta l4proto '{ tcp, udp }' th dport 53 dnat ip to 192.168.1.1:53
a=$(udp_from guest 8.8.8.8 example.com)
[ "$a" = router-dns ] && ok 'the owner'"'"'s redirect to the router'"'"'s own resolver is answered by it' || \
	fail 'the owner'"'"'s redirect to the router'"'"'s resolver' "answer: $a"
nft delete table inet owner
[ "$(udp53_seen tun)" = 0 ] && ok 'and nothing reaches the provider' || fail 'nothing reaches the provider' "$(udp53_seen tun) seen"
probe53_off tun
a=$(udp_from guest 192.168.3.1)
[ "$a" = tunnel-dns ] && ok 'the owner'"'"'s redirect gone: burrow'"'"'s is back' || fail 'burrow'"'"'s redirect back' "answer: $a"
# A redirect of the owner's to the router that leaves a query already for
# the router as it was: fw4's `redirect`, `redirect to :53` and a dnat to
# the router's own address on that network. The kernel sets no dnat status
# for such a flow, and burrow's NAT chain never sees it: the client that
# asks the router's address DHCP gave it must be answered by the router,
# over UDP and TCP, as must one asking any other address.
probe53_on tun
for shape in 'redirect' 'redirect to :53' 'dnat ip to 192.168.3.1:53'; do
	nft add table inet owner
	nft add chain inet owner dstnat '{ type nat hook prerouting priority dstnat; policy accept; }'
	nft add rule inet owner dstnat iifname br-guest meta l4proto '{ tcp, udp }' th dport 53 $shape
	a=$(udp_from guest 192.168.3.1)
	[ "$a" = router-dns ] && ok "the owner's $shape: a query to the router's own address is answered by it" || \
		fail "the owner's $shape: a query to the router's own address is answered by it" "answer: $a"
	a=$(tcp_dns guest 192.168.3.1)
	[ "$a" = router-tcp ] && ok "the owner's $shape: and over TCP" || fail "the owner's $shape: over TCP" "answer: $a"
	a=$(udp_from guest 8.8.8.8)
	[ "$a" = router-dns ] && ok "the owner's $shape: a query to another address is answered by the router" || \
		fail "the owner's $shape: a query to another address is answered by the router" "answer: $a"
	nft delete table inet owner
done
# The owner's Force-DNS as it is on the house's router: from the zone of the
# protected network to the router's address on the LAN. Clients that ask
# their own network's router address (DHCP's) are changed; clients that ask
# the LAN address are not.
nft add table inet owner
nft add chain inet owner dstnat '{ type nat hook prerouting priority dstnat; policy accept; }'
nft add rule inet owner dstnat iifname br-guest meta l4proto '{ tcp, udp }' th dport 53 dnat ip to 192.168.1.1:53
for to in 192.168.3.1 192.168.1.1; do
	a=$(udp_from guest $to)
	[ "$a" = router-dns ] && ok "Force-DNS to the router's LAN address: a client asking $to is answered by the router" || \
		fail "Force-DNS to the router's LAN address: a client asking $to is answered by the router" "answer: $a"
	a=$(tcp_dns guest $to)
	[ "$a" = router-tcp ] && ok "Force-DNS: and over TCP ($to)" || fail "Force-DNS: over TCP ($to)" "answer: $a"
done
# The same flow again (one source port, one conntrack entry): its later
# packets pass by the mark its first one got.
a1=$(udp_port guest 192.168.1.1 40053)
a2=$(udp_port guest 192.168.1.1 40053)
[ "$a1" = router-dns ] && [ "$a2" = router-dns ] && ok 'Force-DNS: the second query of one flow is answered too' || \
	fail 'Force-DNS: the second query of one flow is answered too' "answers: $a1 $a2"
nft delete table inet owner
[ "$(udp53_seen tun)" = 0 ] && ok 'none of the owner'"'"'s redirected queries reached the provider' || \
	fail 'none of the owner'"'"'s redirected queries reached the provider' "$(udp53_seen tun) seen"
probe53_off tun
a=$(udp_from guest 192.168.1.1)
[ "$a" = tunnel-dns ] && ok 'no rule of the owner'"'"'s: a query to the router'"'"'s LAN address goes to the provider' || \
	fail 'no rule of the owner'"'"'s: to the provider' "answer: $a"
a=$(tcp_dns guest 192.168.3.1)
[ "$a" != router-tcp ] && ok 'and no TCP query reaches the router'"'"'s resolver' || \
	fail 'no TCP query reaches the router'"'"'s resolver' "answer: $a"
# A flow to the router's resolver that began while burrow guarded nothing of
# the guest's DNS is not one a rule of the owner's handled: once the guard
# is there, its next packet is refused.
sed -i 's/"dns4": "94.140.14.14"/"dns": "off"/' "$W/tunnel/pv_main/intent.json"
sed -i 's/"vpn_dns": "filtering"/"vpn_dns": "off"/' "$W/uci.json"
pub update >/dev/null
a1=$(udp_port guest 192.168.3.1 40054)
sed -i 's/"dns": "off"/"dns4": "94.140.14.14"/' "$W/tunnel/pv_main/intent.json"
sed -i 's/"vpn_dns": "off"/"vpn_dns": "filtering"/' "$W/uci.json"
pub update >/dev/null
a2=$(udp_port guest 192.168.3.1 40054)
[ "$a1" = router-dns ] && [ "$a2" != router-dns ] && \
	ok 'a flow to the router older than the guard: answered before it, not after' || \
	fail 'a flow to the router older than the guard: answered before it, not after' "answers: '$a1' '$a2'"
# VPN DNS off: burrow touches nothing. The router's resolver answers the
# guest, and a query to the provider's address goes where the routing
# sends it, through the tunnel.
sed -i 's/"dns4": "94.140.14.14"/"dns": "off"/' "$W/tunnel/pv_main/intent.json"
sed -i 's/"vpn_dns": "filtering"/"vpn_dns": "off"/' "$W/uci.json"
pub update >/dev/null
check 'VPN DNS off: the guest is still guarded' table_has '"br-guest" . "pv_main"'
refuse 'and its DNS is not' sh -c "nft list set inet burrow protect_dns_devs | grep -q br-guest"
a=$(udp_from guest 192.168.3.1)
[ "$a" = router-dns ] && ok 'VPN DNS off: the router'"'"'s own resolver answers the guest, nothing redirected or refused' || \
	fail 'VPN DNS off: the router'"'"'s resolver answers' "answer: $a"
a=$(udp_from guest 94.140.14.14)
[ "$a" = tunnel-dns ] && ok 'VPN DNS off: a query to an address on the internet goes through the tunnel, as routed' || \
	fail 'VPN DNS off: through the tunnel, as routed' "answer: $a"
sed -i 's/"dns": "off"/"dns4": "94.140.14.14"/' "$W/tunnel/pv_main/intent.json"
sed -i 's/"vpn_dns": "off"/"vpn_dns": "filtering"/' "$W/uci.json"
pub update >/dev/null
check 'a variant again: the guest'"'"'s DNS is guarded' sh -c "nft list set inet burrow protect_dns_devs | grep -q br-guest"
# The provider's resolver down (it answers nothing): the query fails
# closed, and still nothing reaches the uplink.
nsx tun nft add table inet resolver_down
nsx tun nft add chain inet resolver_down in '{ type filter hook input priority 0; policy accept; }'
nsx tun nft add rule inet resolver_down in meta l4proto '{ tcp, udp }' th dport 53 drop
a=$(udp_from guest 192.168.3.1)
[ -z "$a" ] && ok 'the provider'"'"'s resolver down: the guest'"'"'s query gets no answer' || \
	fail 'the provider'"'"'s resolver down: no answer' "answer: $a"
a=$(udp_from guest 8.8.8.8)
[ -z "$a" ] && ok 'to any address' || fail 'no answer to any address' "answer: $a"
[ "$(udp53_seen wan)" = 0 ] && ok 'and nothing reaches the uplink on port 53' || \
	fail 'resolver down: nothing reaches the uplink' "$(udp53_seen wan) seen"
nsx tun nft delete table inet resolver_down
probe53_off wan
a=$(udp_from guest 192.168.3.1)
[ "$a" = tunnel-dns ] && ok 'the resolver back: answered again' || fail 'the resolver back: answered again' "answer: $a"

echo "── [$(date +%s)] the engine uid"
need_table '185.199.0.10 . 443'
d0=$(drops)
check '(e) the engine reaches its endpoint on 443 through its bound device, inside the envelope' \
	tcp_as $ENGINE_UID ds-wan 185.199.0.10 443
refuse '(e) the engine does not reach anything else on 443' tcp_as $ENGINE_UID ds-wan 198.51.100.10 443
refuse '(e) the engine does not reach its endpoint on another port' tcp_as $ENGINE_UID ds-wan 185.199.0.10 80
refuse '(e) the engine does not reach the endpoint through another device' tcp_as $ENGINE_UID eth1 185.199.0.10 443
refuse '(e) the engine gets no loopback exemption' tcp_as $ENGINE_UID lo 127.0.0.1 7
refuse '(e) the engine reaches nothing over IPv6 outside its envelope' tcp6_as $ENGINE_UID eth1 2001:db8:9::10 443
check "(f) root's own service on loopback is not filtered" tcp_as 0 lo 127.0.0.1 7
refuse '(e) the engine does not reach the router'"'"'s own resolver' sh -c \
	"echo q | timeout 4 setpriv --reuid $ENGINE_UID --regid $ENGINE_UID --clear-groups socat -T 2 - UDP4:192.168.1.1:53 | grep -q dns"
if [ "$(drops)" -gt "$d0" ]; then ok "(e) the engine's refused packets are counted ($d0 -> $(drops))"
else fail '(e) the engine'"'"'s refused packets are counted' "$d0 -> $(drops)"; fi

# ── the engine on another uplink than the house's DS-Lite ───────────────
# With the engine bound to the DS-Lite uplink, its envelope (eth1 · AFTR ·
# protocol 4) also admits the LAN's encapsulated packets, so the house
# measurements above cannot tell a filter that drops socket-less packets
# from one that does not. Here the engine rides a second uplink, eth2: no
# envelope covers the house's DS-Lite, and the LAN must still flow.
echo "── [$(date +%s)] the engine on a second uplink"
veth eth2 wan w2
ip addr add 203.0.113.5/24 dev eth2
nsx wan ip addr add 203.0.113.1/24 dev w2
ip route add 185.199.0.10/32 via 203.0.113.1 dev eth2
printf '{ "run": true, "gen": "2222222222222222222222222222222222222222222222222222222222222222", "argv": [ "/opt/trusttunnel_client/trusttunnel_client", "-c", "/tmp/burrow-tunnel/pv_main/engine.toml" ], "config_sha": "3333333333333333333333333333333333333333333333333333333333333333", "bound_if": "eth2", "endpoint": { "addr": "185.199.0.10", "port": 443 }, "envelope": [ ], "dns4": "94.140.14.14" }\n' \
	> "$W/tunnel/pv_main/intent.json"
pub update >/dev/null
need_table '"eth2"'
if table_has '"eth1" . 2001:db8:1::1 . 4'; then
	fail 'no envelope element covers the house'"'"'s DS-Lite: the measurements below would be masked' \
		"$(nft list set inet burrow engine_env6 2>&1)"
else
	ok 'no envelope element covers the house'"'"'s DS-Lite'
	check 'second uplink: the engine reaches its endpoint through eth2' tcp_as $ENGINE_UID eth2 185.199.0.10 443
	refuse 'second uplink: the engine does not reach it through the DS-Lite' tcp_as $ENGINE_UID ds-wan 185.199.0.10 443
	d0=$(drops)
	check '(a) second uplink: forwarded LAN IPv4 still flows through the DS-Lite' pings lan 198.51.100.10
	check '(a) second uplink: forwarded LAN IPv6 still flows' pings6 lan 2001:db8:9::10
	if [ "$(drops)" = "$d0" ]; then ok '(b) second uplink: none of the LAN'"'"'s encapsulated packets is counted as the engine'"'"'s'
	else fail '(b) second uplink: no LAN packet counted as the engine'"'"'s' "$d0 -> $(drops)"; fi
	check "(c) second uplink: the router's kernel WireGuard still works" sh -c \
		"[ -z '$WGBIN' ] || ping -c 1 -W 2 10.77.0.2 || ping -c 1 -W 2 10.77.0.2"
fi
# The drop count survives a new table: the publisher keeps the total.
before=$(drops)
printf '{ "run": true, "gen": "1111111111111111111111111111111111111111111111111111111111111111", "argv": [ "/opt/trusttunnel_client/trusttunnel_client", "-c", "/tmp/burrow-tunnel/pv_main/engine.toml" ], "config_sha": "3333333333333333333333333333333333333333333333333333333333333333", "bound_if": "ds-wan", "endpoint": { "addr": "185.199.0.10", "port": 443 }, "envelope": %s, "dns4": "94.140.14.14" }\n' \
	"$ELEMENTS" > "$W/tunnel/pv_main/intent.json"
pub update >/dev/null
total=$(sed -n 's/.*"drops_total": \([0-9]*\).*/\1/p' "$W/tunnel/pubstate.json" | head -1)
if [ "${before:-0}" -gt 0 ] && [ "${total:-0}" -ge "$before" ]; then
	ok "the engine's drop count is kept across a new table ($before counted, $total in total)"
else
	fail "the engine's drop count is kept across a new table" "before=$before total=$total"
fi
ip route del 185.199.0.10/32 via 203.0.113.1 dev eth2
ip link del eth2

# ── DNS with no resolver known: the router refuses it ───────────────────
printf '{ "run": true, "gen": "1111111111111111111111111111111111111111111111111111111111111111", "argv": [ "/opt/trusttunnel_client/trusttunnel_client", "-c", "/tmp/burrow-tunnel/pv_main/engine.toml" ], "config_sha": "3333333333333333333333333333333333333333333333333333333333333333", "bound_if": "ds-wan", "endpoint": { "addr": "185.199.0.10", "port": 443 }, "envelope": %s }\n' \
	"$ELEMENTS" > "$W/tunnel/pv_main/intent.json"
pub update >/dev/null
a=$(udp_from guest 192.168.3.1)
if [ -z "$a" ]; then ok 'no resolver known: the guest'"'"'s DNS to the router is refused'
else fail 'no resolver known: the guest'"'"'s DNS to the router is refused' "answer: $a"; fi
a=$(tcp_dns guest 192.168.3.1)
[ -z "$a" ] && ok 'no resolver known: over TCP too' || fail 'no resolver known: over TCP too' "answer: $a"
a=$(udp_from guest 192.168.1.1)
[ -z "$a" ] && ok 'no resolver known: and to the router'"'"'s LAN address' || \
	fail 'no resolver known: to the router'"'"'s LAN address' "answer: $a"
# The owner's rule still wins with no resolver known.
nft add table inet owner
nft add chain inet owner dstnat '{ type nat hook prerouting priority dstnat; policy accept; }'
nft add rule inet owner dstnat iifname br-guest meta l4proto '{ tcp, udp }' th dport 53 redirect
a=$(udp_from guest 192.168.3.1)
[ "$a" = router-dns ] && ok 'no resolver known: the owner'"'"'s redirect to the router is answered by it' || \
	fail 'no resolver known: the owner'"'"'s redirect answered' "answer: $a"
nft delete table inet owner
a=$(udp_from lan 192.168.1.1)
[ "$a" = router-dns ] && ok 'no resolver known: the LAN'"'"'s DNS to the router is still answered' || \
	fail 'no resolver known: the LAN'"'"'s DNS still answered' "answer: $a"
printf '{ "run": true, "gen": "1111111111111111111111111111111111111111111111111111111111111111", "argv": [ "/opt/trusttunnel_client/trusttunnel_client", "-c", "/tmp/burrow-tunnel/pv_main/engine.toml" ], "config_sha": "3333333333333333333333333333333333333333333333333333333333333333", "bound_if": "ds-wan", "endpoint": { "addr": "185.199.0.10", "port": 443 }, "envelope": %s, "dns4": "94.140.14.14" }\n' \
	"$ELEMENTS" > "$W/tunnel/pv_main/intent.json"
pub update >/dev/null

# ── real fw4 rules beside the table ─────────────────────────────────────
echo "── [$(date +%s)] fw4"
need_table 'protect_pairs'
if nft -f "$FW4" 2>"$W/fw4.err"; then
	ok 'the fw4 fixture loads beside the table'
	before=$(nft list table inet burrow)
	nft -f "$FW4"
	after=$(nft list table inet burrow)
	if [ "$before" = "$after" ]; then ok 'a fw4 reload leaves the table exactly as it was'
	else fail 'a fw4 reload leaves the table as it was'; fi
	check 'with fw4: the LAN still reaches the internet (fw4 verdicts unchanged)' pings lan 198.51.100.10
	ip rule del iif br-guest lookup 100 priority 20000
	refuse 'with fw4: the guest without its steering still does not reach the WAN' pings guest 198.51.100.10
	ip rule add iif br-guest lookup 100 priority 20000
	refuse 'with fw4: the guest still does not reach the LAN' pings guest 192.168.1.2
	a=$(tcp_from guest 192.168.1.2 8888)
	[ -z "$a" ] && ok 'with fw4: a zone that rejects forwarding to the LAN still rejects it (fw4 decides among local networks)' || \
		fail 'with fw4: the zone'"'"'s reject still rejects' "answer: $a"
	a=$(tcp_from lan 192.168.3.2 8888)
	[ -z "$a" ] && ok 'with fw4: and the LAN zone'"'"'s reject toward the guest still rejects' || \
		fail 'with fw4: the LAN zone'"'"'s reject still rejects' "answer: $a"
	# A rule of the owner's, as fw4 renders one: the guest may reach one LAN
	# server, and nothing else of the LAN.
	nft insert rule inet fw4 forward_guest oifname br-lan ip daddr 192.168.1.2 tcp dport 8888 counter accept
	a=$(tcp_from guest 192.168.1.2 8888)
	[ "$a" = lan-svc ] && ok 'with fw4: a rule of the owner'"'"'s lets the guest reach the LAN server' || \
		fail 'with fw4: the owner'"'"'s rule lets the guest reach the LAN server' "answer: $a"
	refuse 'with fw4: and nothing else of the LAN' pings guest 192.168.1.2
	nft -f "$FW4"
	# An ICMP flow the guest opened to the WAN before it was protected keeps
	# being answered until the table is loaded; then it is cut off at once,
	# established or not.
	nft delete table inet burrow
	ip rule del iif br-guest lookup 100 priority 20000
	nsx wan nft add table inet probe
	nsx wan nft add chain inet probe in '{ type filter hook input priority -300; policy accept; }'
	nsx wan nft add rule inet probe in icmp type echo-request counter
	PINGPID=$(nsx guest sh -c "ping -i 0.2 -W 1 198.51.100.10 > $W/ping.out 2>&1 & echo \$!")
	sleep 1
	pre=$(grep -c "bytes from" "$W/ping.out")
	rm -f "$W/tunnel/pubstate.json"
	pub update >/dev/null
	sleep 0.4
	mid=$(grep -c "bytes from" "$W/ping.out")
	sleep 1.5
	post=$(grep -c "bytes from" "$W/ping.out")
	reqs() {
		nsx wan nft list chain inet probe in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'
	}
	r1=$(reqs)
	sleep 1
	r2=$(reqs)
	kill "$PINGPID" 2>/dev/null
	nsx wan nft delete table inet probe
	if [ "$pre" -ge 2 ] && [ "$post" = "$mid" ]; then
		ok "an ICMP flow established before protection is cut off once the table loads ($pre replies before, none after)"
	else
		fail 'an ICMP flow established before protection is cut off' "pre=$pre mid=$mid post=$post"
	fi
	if [ "$r1" = "$r2" ]; then
		ok "and its requests no longer leave for the WAN, established or not ($r1 -> $r2 at the WAN)"
	else
		fail 'its requests no longer leave for the WAN' "$r1 -> $r2 at the WAN"
	fi
	ip rule add iif br-guest lookup 100 priority 20000

	# ── the activation commit, in this kernel ───────────────────────────
	# The guards checked in the kernel (the publication's epoch counter, the
	# guarded device, netifd's prohibit rules); whether a drain is needed
	# read from conntrack, never from the firewall's configuration (which
	# says offloading is off here); the drain, when an entry of the guest is
	# offloaded: fw4 reloaded, its flowtable re-created, no offloaded entry
	# of the guest left. Every fw4 reload leaves a mark, so that a refusal
	# that must not reload can be told apart.
	echo "── [$(date +%s)] activation"
	cp "$W/uci.json" "$W/uci.act"
	cp "$W/tunnel/pubstate.json" "$W/pub.act"
	sed -i 's/ "firewall": {/ "firewall": {\n  "fwdef": { ".type": "defaults", "flow_offloading": "0" },/' "$W/uci.json"
	CT=0
	cat /proc/net/nf_conntrack >/dev/null 2>&1 && CT=1
	handle() { nft -a list flowtables | sed -n '/^table inet fw4 {/,/^}/s/.*flowtable ft { # handle \([0-9]*\).*/\1/p'; }
	# fw4's reload as fw4 renders it on a router whose flowtable exists
	# (its ruleset template: `flush table inet fw4`, then, when
	# check_flowtable() finds one, `delete flowtable inet fw4 ft`), in one
	# transaction with the ruleset; and a reload that only flushes (the
	# flowtable kept as the same object, offloaded flows and all).
	reloader() {
		printf '#!/bin/sh\ntouch "%s/reloaded"\n{ echo "flush table inet fw4"; echo "delete flowtable inet fw4 ft"; cat "%s"; } | nft -f -\n' \
			"$W" "$2" > "$1"
		chmod 0755 "$1"
	}
	flusher() {
		printf '#!/bin/sh\ntouch "%s/reloaded"\nnft -f "%s"\n' "$W" "$2" > "$1"
		chmod 0755 "$1"
	}
	reloader "$W/fw4-reload" "$FW4"
	# The claims not committed (the pair gone from the table), no backoff,
	# no mark.
	deact() {
		rm -f "$W/tunnel/activation-main.json" "$W/reloaded"
		pub_env -D cmd=deactivate -D inst=main >/dev/null
		pub update >/dev/null
	}
	act() {
		pub_env -D cmd=activate_real -D inst=main -D barrier=3000
	}
	ip rule add iif br-guest prohibit priority 21000
	ip -6 rule add iif br-guest prohibit priority 21000
	deact
	check 'not committed (with fw4): the guest is guarded, and has no pair' eval \
		'guards br-guest pv_main && ! table_has "\"br-guest\" . \"pv_main\""'
	ip rule del iif br-guest prohibit priority 21000
	R=$(FWINIT="$W/fw4-reload" act)
	case "$R" in *'"activated": false'*'IPv4 prohibit rule of br-guest'*)
		[ ! -e "$W/reloaded" ] && ok 'without the IPv4 prohibit rule: not activated, and fw4 not reloaded' ||
			fail 'without the IPv4 prohibit rule: fw4 not reloaded' "$R" ;;
		*) fail 'without the IPv4 prohibit rule: not activated' "$R" ;; esac
	ip rule add iif br-guest prohibit priority 21000
	# The drain's route lookups, all in one `ip -batch`, against this
	# kernel: the guest looked up through its steering table, by mark and
	# by port as rules say; a lookup the kernel refuses read as refused (by
	# its line), the ones after it still read.
	ip route add default via 192.168.100.1 dev eth1 table 1235
	ip rule add iif br-guest fwmark 0x77 lookup 1235 priority 100
	ip rule add iif br-guest ipproto tcp dport 5009 lookup 1235 priority 101
	cat > "$W/lookups.json" <<'EOF'
[ { "dst": "192.168.1.2", "from": "192.168.3.2", "iif": "br-guest", "mark": 0, "proto": "tcp", "sport": 40000, "dport": 5008 },
  { "dst": "192.168.1.2", "from": "192.168.3.2", "iif": "br-guest", "mark": 0, "proto": "tcp", "sport": 40000, "dport": 5009 },
  { "dst": "192.168.1.2", "from": "192.168.3.2", "iif": "nosuchdev", "mark": 0 },
  { "dst": "192.168.1.2", "from": "192.168.3.2", "iif": "br-guest", "mark": 119, "proto": "udp", "sport": 40000, "dport": 53 },
  { "dst": "192.168.3.2", "from": "192.168.1.2", "iif": "br-lan", "mark": 0, "proto": "tcp", "sport": 5008, "dport": 40000 } ]
EOF
	# Files a look killed while `ip` ran left behind: a pair two minutes
	# old, one half a minute old and two of now (looks that may still be
	# running; the first of them under the name a look of this second tries
	# first, for this second and the next three): the old pair is removed,
	# the others kept, and the look leaves nothing of its own.
	now=$(date +%s); old=$((now - 120)); mid=$((now - 30))
	: > "$W/tunnel/activation-routes.$old.0"; : > "$W/tunnel/activation-routes.$old.0.err"
	: > "$W/tunnel/activation-routes.$mid.0"; : > "$W/tunnel/activation-routes.$now.7"
	kept="activation-routes.$mid.0 activation-routes.$now.7"
	for t in $now $((now + 1)) $((now + 2)) $((now + 3)); do
		echo "planted $t" > "$W/tunnel/activation-routes.$t.0"
		kept="$kept activation-routes.$t.0"
	done
	kept=$(printf '%s\n' $kept | sort | tr '\n' ' ')
	R=$(pub_env -D cmd=routes -D file="$W/lookups.json")
	one=$(ip -j route get 192.168.1.2 from 192.168.3.2 iif br-guest ipproto tcp sport 40000 dport 5009 | sed -n 's/.*"dev":"\([^"]*\)".*/\1/p')
	[ "$R" = '[ "br-lan", "eth1", null, "eth1", "br-guest" ]' ] && [ "$one" = eth1 ] &&
		ok "the drain's route lookups in one batch: the kernel's answers, by rule, mark and port, a refused one read as refused ($R)" ||
		fail "the drain's route lookups in one batch read as the kernel answers" "$R (alone: $one)"
	left=$(cd "$W/tunnel" && ls | grep '^activation-routes\.' | sort | tr '\n' ' ')
	[ "$left" = "$kept" ] && [ "$(cat "$W/tunnel/activation-routes.$now.0")" = "planted $now" ] &&
		ok 'the batch files of a killed look a minute old removed by the next look, newer ones kept untouched, none of its own left' ||
		fail 'the batch files of a killed look removed, newer ones kept untouched, none of its own left' "left: $left, kept: $kept"
	# The error file's name taken (a look still running, for this second and
	# the next three): the look refuses, the taken file untouched and no
	# batch file of its own left.
	now=$(date +%s)
	for t in $now $((now + 1)) $((now + 2)) $((now + 3)); do
		[ -e "$W/tunnel/activation-routes.$t.0" ] || : > "$W/tunnel/activation-routes.$t.0"
		echo "planted $t" > "$W/tunnel/activation-routes.$t.1.err"
		kept="$kept activation-routes.$t.0 activation-routes.$t.1.err"
	done
	kept=$(printf '%s\n' $kept | sort -u | tr '\n' ' ')
	R=$(pub_env -D cmd=routes -D file="$W/lookups.json")
	left=$(cd "$W/tunnel" && ls | grep '^activation-routes\.' | sort | tr '\n' ' ')
	case "$R" in *"routes for the offloaded flows cannot be read"*)
		[ "$left" = "$kept" ] && [ "$(cat "$W/tunnel/activation-routes.$now.1.err")" = "planted $now" ] &&
			ok 'the error file of a look running now in the way: refused, that file untouched, no batch file left' ||
			fail 'the error file in the way: that file untouched, no batch file left' "left: $left, kept: $kept" ;;
		*) fail 'the error file of a look running now in the way: refused' "$R" ;; esac
	rm -f "$W"/tunnel/activation-routes.*
	ip rule del iif br-guest fwmark 0x77 lookup 1235 priority 100
	ip rule del iif br-guest ipproto tcp dport 5009 lookup 1235 priority 101
	ip route del default via 192.168.100.1 dev eth1 table 1235
	if [ $CT = 0 ]; then
		# Conntrack this user cannot read: refused before anything is
		# reloaded, and the next attempt is backed off.
		deact
		R=$(FWINIT="$W/fw4-reload" act)
		case "$R" in *'"activated": false'*'conntrack cannot be read'*)
			[ ! -e "$W/reloaded" ] && ok 'conntrack not readable here: not activated, and fw4 not reloaded' ||
				fail 'conntrack not readable: fw4 not reloaded' "$R" ;;
			*) fail 'conntrack not readable here: not activated' "$R" ;; esac
		R=$(FWINIT="$W/fw4-reload" act)
		case "$R" in *'"activated": false'*'backed off'*)
			[ ! -e "$W/reloaded" ] && ok 'and the attempt right after is backed off, nothing reloaded' ||
				fail 'the attempt right after: nothing reloaded' "$R" ;;
			*) fail 'the attempt right after is backed off' "$R" ;; esac
	else
		# As at every boot: nothing of the guest offloaded, so no reload.
		deact
		R=$(FWINIT="$W/fw4-reload" act)
		case "$R" in *'"activated": true'*)
			[ ! -e "$W/reloaded" ] && ok "nothing of the guest offloaded: committed with no reload of fw4 ($R)" ||
				fail 'nothing of the guest offloaded: no reload of fw4' "$R" ;;
			*) fail 'nothing of the guest offloaded: committed' "$R" ;; esac
		check 'and the commit published the guest'"'"'s pair' table_has '"br-guest" . "pv_main"'
	fi
	# With conntrack readable (as root): a real TCP flow of the LAN, in
	# fw4's fast path, is what the barrier reads as offloaded, for the LAN's
	# prefix and not another; fw4's reload takes it out of the fast path.
	# Over IPv6, which leaves on eth1 itself (IPv4 leaves through the
	# DS-Lite tunnel, whose flows this kernel does not offload). fw4 puts
	# the zones' physical devices in its flowtable, the bridge's ports among
	# them; the fixture names br-lan, so lan0 is added as fw4 would list it.
	# The flow goes quiet before the reload, so no packet of it puts it
	# back before it is looked at.
	if [ $CT = 1 ]; then
		nft add flowtable inet fw4 ft '{ hook ingress priority 0; devices = { "lan0" }; }'
		bg_in wan socat TCP6-LISTEN:5001,bind=[2001:db8:9::10],reuseaddr,fork EXEC:cat
		sleep 0.3
		( i=0; while [ $i -lt 8 ]; do echo $i; i=$((i+1)); sleep 0.2; done; sleep 5 ) |
			nsx lan timeout 10 socat - TCP6:[2001:db8:9::10]:5001 >/dev/null 2>&1 &
		FLOW=$!
		sleep 2
		ct=$(grep 'dport=5001 ' /proc/net/nf_conntrack | head -1)
		lan=$(pub_env -D cmd=offloaded -D net=2001:db8:2:: -D len=64)
		guest=$(pub_env -D cmd=offloaded -D net=2001:db8:3:: -D len=64)
		case "$ct" in *'[OFFLOAD]'*)
			[ "$lan" = true ] && [ "$guest" = false ] &&
				ok 'a real offloaded flow of the LAN: the barrier sees it for the LAN, not for the guest network' ||
				fail 'a real offloaded flow: the barrier sees it for the LAN only' "lan=$lan guest=$guest: $ct" ;;
			*) fail 'a TCP flow of the LAN is offloaded by fw4' "$ct" ;; esac
		deact
		R=$(FWINIT="$W/fw4-reload" act)
		case "$R" in *'"activated": true'*)
			[ ! -e "$W/reloaded" ] && ok 'an offloaded flow of the LAN only: the guest committed with no reload' ||
				fail 'an offloaded flow of the LAN only: no reload' "$R" ;;
			*) fail 'an offloaded flow of the LAN only: the guest committed' "$R" ;; esac
		"$W/fw4-reload"
		lan=$(pub_env -D cmd=offloaded -D net=2001:db8:2:: -D len=64)
		ct=$(grep 'dport=5001 ' /proc/net/nf_conntrack | head -1)
		[ "$lan" = false ] && ok "fw4's reload takes the flow out of the fast path" ||
			fail "fw4's reload takes the flow out of the fast path" "$lan: $ct"
		wait $FLOW 2>/dev/null

		# A flow of the guest to a host of the LAN, which the guard lets the
		# guest forward to (protect_local4): offloaded before the commit, and
		# put back in the fast path right after any reload while it sends.
		# It is not waited for, nor drained: committed at once. The flow
		# streams without a pause, as a set-top box's does: back in the fast
		# path within microseconds of a reload, so a barrier that waited for
		# it would never see it leave. fw4 lists the bridges' ports in its
		# flowtable and, for the test, lets the guest forward to the LAN.
		sed -e 's/devices = { "br-guest", "br-lan", "ds-wan", "eth1" };/devices = { "guest0", "lan0", "ds-wan", "eth1" };/' \
			-e 's/^\t\tct state vmap { established : accept, related : accept } comment "!fw4: Handle forwarded flows"$/&\n\t\tiifname "br-guest" oifname "br-lan" accept/' \
			"$FW4" > "$W/fw4-lan.nft"
		reloader "$W/fw4-lan-reload" "$W/fw4-lan.nft"
		"$W/fw4-lan-reload"
		bg_in lan socat -u TCP4-LISTEN:5003,bind=192.168.1.2,reuseaddr,fork /dev/null
		sleep 0.3
		nsenter -t "$NS_guest" -n -- socat -u /dev/zero TCP4:192.168.1.2:5003 >/dev/null 2>&1 &
		LANFLOW=$!
		sleep 2
		ct=$(grep 'dport=5003 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'src=192.168.3.2 '*'[OFFLOAD]'*) ok 'a TCP flow of the guest to a LAN host is offloaded' ;;
			*) fail 'a TCP flow of the guest to a LAN host is offloaded' "$ct" ;; esac
		"$W/fw4-lan-reload"
		sleep 1
		ct=$(grep 'dport=5003 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'[OFFLOAD]'*) ok 'fw4 offloads it again within a second of its reload' ;;
			*) fail 'fw4 offloads it again within a second of its reload' "$ct" ;; esac
		deact
		R=$(FWINIT="$W/fw4-lan-reload" act)
		if kill -0 "$LANFLOW" 2>/dev/null; then alive=sending; else alive=stopped; fi
		case "$R" in *'"activated": true'*)
			[ ! -e "$W/reloaded" ] && [ "$alive" = sending ] &&
				ok 'the guest sending to the LAN host, offloaded: committed with no reload, the flow kept' ||
				fail 'the guest sending to the LAN host: committed with no reload' "reloaded=$([ -e "$W/reloaded" ] && echo yes || echo no) sender $alive: $R" ;;
			*) fail 'the guest sending to the LAN host, offloaded: committed' "$R" ;; esac
		kill "$LANFLOW" 2>/dev/null
		wait "$LANFLOW" 2>/dev/null

		# The guard admits by device and address together. An address
		# inside the LAN's prefix that a more specific route sends out of
		# the uplink (192.168.1.128/25 via the uplink's gateway) is not
		# admitted: the guest's flow to it, offloaded before the guard was
		# loaded, would keep leaving by eth1 past the guard, so it is
		# drained before the commit, and stops.
		sed -e 's/^\t\tiifname "br-guest" oifname "br-lan" accept$/&\n\t\tiifname "br-guest" oifname "eth1" accept/' \
			"$W/fw4-lan.nft" > "$W/fw4-up.nft"
		reloader "$W/fw4-up-reload" "$W/fw4-up.nft"
		ip route add 192.168.1.128/25 via 192.168.100.1 dev eth1
		ip route add 192.168.1.128/25 via 192.168.100.1 dev eth1 table 100
		nsx wan ip addr add 192.168.1.200/32 dev w0
		nsx wan ip route add 192.168.3.0/24 via 192.168.100.5
		: > "$W/up.bin"
		bg_in wan socat -u TCP4-LISTEN:5004,bind=192.168.1.200,reuseaddr OPEN:"$W/up.bin",append
		"$W/fw4-up-reload"
		nft delete table inet burrow
		sleep 0.3
		nsenter -t "$NS_guest" -n -- socat -u /dev/zero TCP4:192.168.1.200:5004 >/dev/null 2>&1 &
		UPFLOW=$!
		sleep 2
		ct=$(grep 'dport=5004 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'src=192.168.3.2 '*'[OFFLOAD]'*) ok 'a TCP flow of the guest out of the uplink to a LAN-range address is offloaded' ;;
			*) fail 'a TCP flow of the guest out of the uplink to a LAN-range address is offloaded' "$ct" ;; esac
		deact
		ct=$(grep 'dport=5004 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'[OFFLOAD]'*) ok 'the guard loaded: the flow stays offloaded, past it' ;;
			*) fail 'the guard loaded: the flow stays offloaded' "$ct" ;; esac
		R=$(FWINIT="$W/fw4-up-reload" act)
		case "$R" in *'"activated": true'*)
			[ -e "$W/reloaded" ] &&
				ok 'the flow to an address of the LAN'"'"'s prefix routed out of the uplink: drained (fw4 reloaded), then committed' ||
				fail 'the flow routed out of the uplink: drained before the commit' "reloaded=no: $R" ;;
			*) fail 'the flow routed out of the uplink: committed after the drain' "$R" ;; esac
		s1=$(wc -c < "$W/up.bin"); sleep 2; s2=$(wc -c < "$W/up.bin")
		[ "$s1" = "$s2" ] && ok "and nothing more of it reaches the far end ($s1 bytes, then $s2)" ||
			fail 'nothing more of it reaches the far end' "$s1 -> $s2 bytes"
		kill "$UPFLOW" 2>/dev/null
		wait "$UPFLOW" 2>/dev/null
		ip route del 192.168.1.128/25 via 192.168.100.1 dev eth1
		ip route del 192.168.1.128/25 via 192.168.100.1 dev eth1 table 100
		nsx wan ip route del 192.168.3.0/24 via 192.168.100.5
		nsx wan ip addr del 192.168.1.200/32 dev w0
		"$W/fw4-lan-reload"

		# A rule of the owner's sends the guest into a table of its own,
		# holding only a default through the uplink; behind the uplink an
		# address of the LAN's own prefix answers. The guard refuses the
		# guest's packets to it (eth1 . 192.168.1.77 is not in its set), and
		# the kernel routes them there whatever the main table says: drained
		# before the commit, and nothing more of the flow leaves.
		ip route add default via 192.168.100.1 dev eth1 table 1235
		ip rule add iif br-guest lookup 1235 priority 100
		nsx wan ip addr add 192.168.1.77/32 dev w0
		nsx wan ip route add 192.168.3.0/24 via 192.168.100.5
		: > "$W/up.bin"
		bg_in wan socat -u TCP4-LISTEN:5005,bind=192.168.1.77,reuseaddr OPEN:"$W/up.bin",append
		"$W/fw4-up-reload"
		nft delete table inet burrow
		sleep 0.3
		nsenter -t "$NS_guest" -n -- socat -u /dev/zero TCP4:192.168.1.77:5005 >/dev/null 2>&1 &
		RULEFLOW=$!
		sleep 2
		ct=$(grep 'dport=5005 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'src=192.168.3.2 '*'[OFFLOAD]'*) ok 'a TCP flow of the guest that a rule of the owner'"'"'s sends out of the uplink, to a LAN-range address, is offloaded' ;;
			*) fail 'a TCP flow of the guest sent out of the uplink by a rule is offloaded' "$ct" ;; esac
		deact
		R=$(FWINIT="$W/fw4-up-reload" act)
		case "$R" in *'"activated": true'*)
			[ -e "$W/reloaded" ] &&
				ok 'the flow a rule of the owner'"'"'s sends out of the uplink: drained (fw4 reloaded), then committed' ||
				fail 'the flow a rule sends out of the uplink: drained before the commit' "reloaded=no: $R" ;;
			*) fail 'the flow a rule sends out of the uplink: committed after the drain' "$R" ;; esac
		s1=$(wc -c < "$W/up.bin"); sleep 2; s2=$(wc -c < "$W/up.bin")
		[ "$s1" = "$s2" ] && ok "and nothing more of it reaches the far end ($s1 bytes, then $s2)" ||
			fail 'nothing more of the flow a rule sends out reaches the far end' "$s1 -> $s2 bytes"
		kill "$RULEFLOW" 2>/dev/null
		wait "$RULEFLOW" 2>/dev/null
		ip rule del iif br-guest lookup 1235 priority 100
		ip route del default via 192.168.100.1 dev eth1 table 1235
		nsx wan ip route del 192.168.3.0/24 via 192.168.100.5
		nsx wan ip addr del 192.168.1.77/32 dev w0
		"$W/fw4-lan-reload"

		# The LAN's connected route in a table of its own (ip4table), with
		# the rule netifd writes for it, and none in the main table: the
		# guest's stream to a LAN host is one the guard admits, and the
		# kernel's answer says so. The main table has no route of the LAN,
		# so the path the flow was given before the guard cannot be told:
		# one reload, then the flow, offloaded again through the guard, is
		# not waited for. Committed, the flow kept.
		ip route del 192.168.1.0/24 dev br-lan
		ip route add 192.168.1.0/24 dev br-lan table 10
		ip rule add to 192.168.1.0/24 lookup 10 priority 10000
		bg_in lan socat -u TCP4-LISTEN:5006,bind=192.168.1.2,reuseaddr,fork /dev/null
		sleep 0.3
		nsenter -t "$NS_guest" -n -- socat -u /dev/zero TCP4:192.168.1.2:5006 >/dev/null 2>&1 &
		LANFLOW=$!
		sleep 2
		ct=$(grep 'dport=5006 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'src=192.168.3.2 '*'[OFFLOAD]'*) ok 'the LAN routed by a table of its own: the guest'"'"'s TCP flow to a LAN host is offloaded' ;;
			*) fail 'the LAN routed by a table of its own: the guest'"'"'s flow is offloaded' "$ct" ;; esac
		deact
		R=$(FWINIT="$W/fw4-lan-reload" act)
		if kill -0 "$LANFLOW" 2>/dev/null; then alive=sending; else alive=stopped; fi
		case "$R" in *'"activated": true'*)
			[ -e "$W/reloaded" ] && [ "$alive" = sending ] &&
				ok 'the guest sending to a host of a LAN routed by its own table: committed after the one reload, the flow kept' ||
				fail 'the guest sending to a LAN of its own table: committed after the one reload' "reloaded=$([ -e "$W/reloaded" ] && echo yes || echo no) sender $alive: $R" ;;
			*) fail 'the guest sending to a LAN of its own table: committed' "$R" ;; esac
		kill "$LANFLOW" 2>/dev/null
		wait "$LANFLOW" 2>/dev/null
		ip rule del to 192.168.1.0/24 lookup 10 priority 10000
		ip route del 192.168.1.0/24 dev br-lan table 10
		ip route add 192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1

		# A flow of the guest into its own tunnel, offloaded while its claims
		# were committed, then the claims not committed any more (as after a
		# reboot, or a changed claim set): the entry stays in the fast path,
		# which the guards do not see. fw4 lists the tunnel among its
		# flowtable's devices (resolve_offload_devices takes every zone's
		# devices) and, for the test, lets the guest forward into it.
		sed -e 's/devices = { "br-guest", "br-lan", "ds-wan", "eth1" };/devices = { "guest0", "pv_main", "br-lan", "ds-wan", "eth1" };/' \
			-e 's/^\t\tct state vmap { established : accept, related : accept } comment "!fw4: Handle forwarded flows"$/&\n\t\tiifname "br-guest" oifname "pv_main" accept/' \
			"$FW4" > "$W/fw4-tun.nft"
		reloader "$W/fw4-tun-reload" "$W/fw4-tun.nft"
		flusher "$W/fw4-tun-flush" "$W/fw4-tun.nft"
		"$W/fw4-tun-reload"
		pub_env -D cmd=activate -D inst=main >/dev/null
		pub update >/dev/null
		# A host of a subnet routed behind the guest (10.9.0.0/24 via the
		# guest's 192.168.3.2): in neither the guest's own prefix nor
		# netifd's dump, a host of the guarded device by the kernel's route
		# only. Its flow into the tunnel, offloaded while the claims were
		# committed, is drained before they are committed again. Nothing
		# else of the guest is in the fast path at that moment.
		nsx guest ip addr add 10.9.0.5/32 dev lo
		ip route add 10.9.0.0/24 via 192.168.3.2 dev br-guest
		bg_in tun socat -u UDP4-RECV:9998,bind=198.51.100.10 /dev/null
		sleep 0.3
		# The senders below run as nsenter itself (it execs socat), not
		# through nsx: $! is then the sender, which kill stops, and the
		# writer before it ends on the closed pipe. Through nsx, $! is the
		# function's subshell; socat outlives it and wait never returns.
		( while :; do echo x; sleep 0.25; done ) |
			nsenter -t "$NS_guest" -n -- socat -u - UDP4-SENDTO:198.51.100.10:9998,bind=10.9.0.5:40001 >/dev/null 2>&1 &
		SUBNET=$!
		sleep 2
		ct=$(grep 'dport=9998 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'src=10.9.0.5 '*'[OFFLOAD]'*) ok 'committed: a flow of a host routed behind the guest is offloaded' ;;
			*) fail 'committed: a flow of a host routed behind the guest is offloaded' "$ct" ;; esac
		others=$(grep '\[OFFLOAD\]' /proc/net/nf_conntrack | grep -v 'dport=9998 ' | grep -c 'src=192\.168\.3\.')
		deact
		R=$(FWINIT="$W/fw4-tun-reload" act)
		case "$R" in *'"activated": true'*)
			[ -e "$W/reloaded" ] && [ "$others" = 0 ] &&
				ok "an offloaded flow of a host routed behind the guest, by the kernel's route only: drained (fw4 reloaded), then committed" ||
				fail 'a flow routed behind the guest: drained before the commit' "reloaded=$([ -e "$W/reloaded" ] && echo yes || echo no) others=$others: $R" ;;
			*) fail 'a flow routed behind the guest: committed after the drain' "$R" ;; esac
		kill "$SUBNET" 2>/dev/null
		wait "$SUBNET" 2>/dev/null
		ip route del 10.9.0.0/24 via 192.168.3.2 dev br-guest
		nsx guest ip addr del 10.9.0.5/32 dev lo
		bg_in tun socat -u UDP4-RECV:9999,bind=198.51.100.10 /dev/null
		( while :; do echo x; sleep 0.25; done ) |
			nsenter -t "$NS_guest" -n -- socat -u - UDP4-SENDTO:198.51.100.10:9999,sourceport=40000 >/dev/null 2>&1 &
		SENDER=$!
		sleep 2
		ct=$(grep 'dport=9999 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'[OFFLOAD]'*) ok 'committed: a UDP flow of the guest into its tunnel is offloaded' ;;
			*) fail 'committed: a UDP flow of the guest into its tunnel is offloaded' "$ct" ;; esac
		deact
		ct=$(grep 'dport=9999 ' /proc/net/nf_conntrack | head -1)
		case "$ct" in *'[OFFLOAD]'*) ok 'not committed any more: the flow stays offloaded, past the guards' ;;
			*) fail 'not committed any more: the flow stays offloaded' "$ct" ;; esac
		# The configuration says offloading is off; the kernel decides.
		R=$(FWINIT="$W/fw4-tun-flush" act)
		h1=$(handle)
		case "$R" in *'"activated": false'*'was not re-created'*)
			[ -e "$W/reloaded" ] &&
				ok "the flow offloaded, offloading off in the configuration: drained first; a reload that keeps the flowtable (handle $h1) is not a drain, not activated" ||
				fail 'the flow offloaded, offloading off in the configuration: fw4 reloaded' "$R" ;;
			*) fail 'the flow offloaded, offloading off in the configuration: not activated without a drain' "$R" ;; esac
		rm -f "$W/tunnel/activation-main.json" "$W/reloaded"
		R=$(FWINIT="$W/fw4-tun-reload" act)
		h2=$(handle)
		if kill -0 "$SENDER" 2>/dev/null; then alive=sending; else alive=stopped; fi
		case "$R" in *'"activated": true'*)
			[ "$h1" != "$h2" ] && [ "$alive" = sending ] &&
				ok "the flow still sending: fw4's reload drains it (handle $h1 -> $h2), the guards keep it out of the fast path, the barrier passes, committed" ||
				fail 'the flow still sending: committed after the drain' "handle $h1 -> $h2, sender $alive: $R" ;;
			*) fail 'the flow still sending: committed after the drain' "handle $h1 -> $h2, sender $alive: $R" ;; esac
		check 'and the commit published the guest'"'"'s pair' table_has '"br-guest" . "pv_main"'
		kill "$SENDER" 2>/dev/null
		wait "$SENDER" 2>/dev/null
	fi
	ip rule del iif br-guest prohibit priority 21000
	ip -6 rule del iif br-guest prohibit priority 21000
	cp "$W/uci.act" "$W/uci.json"
	cp "$W/pub.act" "$W/tunnel/pubstate.json"
	rm -f "$W/tunnel/activation-main.json" "$W/reloaded"
	pub update >/dev/null
	nft delete table inet fw4
else
	fail 'the fw4 fixture loads' "$(cat "$W/fw4.err")"
fi

# ── the publisher against the real kernel ───────────────────────────────
# ── a protected network turned into a WAN ───────────────────────────────
# The guest's bridge becomes a DHCP uplink in the WAN zone, and the kernel's
# default goes through it. Its old claim must go at the next publication:
# kept, protect_back would drop the LAN's traffic out through that bridge.
echo "── [$(date +%s)] a protected network turned into a WAN"
cp "$W/uci.json" "$W/uci.saved"
cp "$W/dump.json" "$W/dump.saved"
cp "$W/tunnel/pubstate.json" "$W/pub.saved"
sed -i 's/"guest": { ".type": "interface", "proto": "static", "device": "br-guest" }/"guest": { ".type": "interface", "proto": "dhcp", "device": "br-guest" }/' "$W/uci.json"
sed -i 's/"network": \[ "wan", "wan6" \]/"network": [ "wan", "wan6", "guest" ]/' "$W/uci.json"
sed -i 's/{ "interface": "guest", "up": true, "proto": "static"/{ "interface": "guest", "up": true, "proto": "dhcp"/' "$W/dump.json"
nsx guest ip addr add 198.51.100.77/32 dev lo
ip route add 198.51.100.77/32 via 192.168.3.2 dev br-guest
R=$(pub update)
check 'a route to one destination through the repurposed bridge withdraws nothing' table_has '"br-guest"'
ip route del 198.51.100.77/32 via 192.168.3.2 dev br-guest
ip route del default dev ds-wan
ip route add default via 192.168.3.2 dev br-guest
R=$(pub update)
refuse 'with the default through it, the repurposed bridge is no longer protected' table_has '"br-guest"'
check 'the LAN reaches the internet through the repurposed bridge' pings lan 198.51.100.77
ip route del default via 192.168.3.2 dev br-guest
ip route add default dev ds-wan
nsx guest ip addr del 198.51.100.77/32 dev lo
cp "$W/uci.saved" "$W/uci.json"
cp "$W/dump.saved" "$W/dump.json"
cp "$W/pub.saved" "$W/tunnel/pubstate.json"

echo "── [$(date +%s)] the publisher"
ip link add br-kids type bridge
ip link add kids0 type dummy
ip link set kids0 master br-kids
ip link set br-kids up
ip link add br-iot type bridge
ip link add iot0 type dummy
ip link set iot0 master br-iot
ip link set br-iot up
ip link add pv_two type dummy
# uci2 CLAIMS: the house's configuration with a second process instance,
# `two`, claiming the networks given.
uci2() {
	cat > "$W/uci.json" <<EOF
{
 "burrow": {
  "main": { ".type": "instance", "interface": "pv_main", "enabled": "1", "tunnel": "process", "vpn_dns": "filtering",
   "source_network": [ "guest" ], "routing_table": "100" },
  "two": { ".type": "instance", "interface": "pv_two", "enabled": "1", "tunnel": "process", "vpn_dns": "filtering",
   "source_network": [ $1 ], "routing_table": "101" }
 },
 "network": {
  "lan": { ".type": "interface", "proto": "static", "device": "br-lan" },
  "guest": { ".type": "interface", "proto": "static", "device": "br-guest" },
  "kids": { ".type": "interface", "proto": "static", "device": "br-kids" },
  "iot": { ".type": "interface", "proto": "static", "device": "br-iot" },
  "wan6": { ".type": "interface", "proto": "dhcpv6", "device": "eth1" },
  "wan": { ".type": "interface", "proto": "dslite", "tunlink": "wan6" }
 },
 "firewall": {
  "zl": { ".type": "zone", "name": "lan", "network": [ "lan" ] },
  "zg": { ".type": "zone", "name": "guest", "network": [ "guest", "kids", "iot" ] },
  "zw": { ".type": "zone", "name": "wan", "masq": "1", "network": [ "wan", "wan6" ] }
 },
 "dhcp": {}
}
EOF
}
uci2 '"kids"'
reset_state
i=0
while [ $i -lt 8 ]; do
	pub_env -D cmd=publish -D mode=update -D caller=main >/dev/null &
	p1=$!
	pub_env -D cmd=publish -D mode=update -D caller=two >/dev/null &
	p2=$!
	wait $p1 $p2
	i=$((i + 1))
	if ! guards br-guest pv_main || ! guards br-kids pv_two; then
		fail "concurrent publications: round $i left an instance's claims out" "$(nft list table inet burrow 2>&1 | head -20)"
		break
	fi
done
[ $i = 8 ] && ok 'eight rounds of two concurrent publications, each asked for by one instance: every instance'"'"'s claims always in the kernel'

e=$(sed -n 's/.*"epoch": \([0-9]*\).*/\1/p' "$W/tunnel/pubstate.json" | head -1)
uci2 '"kids", "iot"'
pub update crash >/dev/null 2>&1
k=$(nft list table inet burrow | sed -n 's/.*counter burrow_epoch_\([0-9]*\).*/\1/p')
p=$(sed -n 's/.*"epoch": \([0-9]*\).*/\1/p' "$W/tunnel/pubstate.json" | head -1)
if [ "$k" = $((e + 1)) ] && [ "$p" = "$e" ]; then ok "a publication stopped after its load: the kernel has epoch $k, pubstate still $p"
else fail 'a publication stopped after its load leaves the kernel ahead' "kernel=$k pubstate=$p e=$e"; fi
pub update >/dev/null
k=$(nft list table inet burrow | sed -n 's/.*counter burrow_epoch_\([0-9]*\).*/\1/p')
p=$(sed -n 's/.*"epoch": \([0-9]*\).*/\1/p' "$W/tunnel/pubstate.json" | head -1)
if [ "$k" = $((e + 2)) ] && [ "$p" = "$k" ]; then ok "the next publication completes past both: epoch $k in the kernel and in pubstate"
else fail 'the next publication completes past both' "kernel=$k pubstate=$p"; fi

# The table was flushed by hand, and the full batch then fails to load.
nft delete table inet burrow
R=$(pub update fail_full)
case "$R" in *'"loaded": "fallback"'*) ok 'a full batch that fails: the minimal one is in the kernel' ;;
	*) fail 'a full batch that fails: the minimal one is loaded' "$R" ;; esac
refuse 'minimal table: the guest is cut off, its tunnel included' pings guest 198.51.100.10
check 'minimal table: the LAN still flows' pings lan 198.51.100.10
refuse 'minimal table: the engine uid reaches nothing (not anything else on 443)' \
	tcp_as $ENGINE_UID ds-wan 198.51.100.10 443
refuse 'minimal table: the engine uid reaches nothing (not even its endpoint)' \
	tcp_as $ENGINE_UID ds-wan 185.199.0.10 443
check 'minimal table: root is not filtered' tcp_as 0 ds-wan 198.51.100.10 443
pub update >/dev/null
check 'the next publication loads the full table again' table_has 'protect_pairs'

# A cold boot: before netifd, so no answer from it; no table, no tmpfs
# state; and a claim on a bridge that does not exist yet. The committed
# claims are cut off from the configuration alone, then admitted in full
# once netifd answers.
nft delete table inet burrow
rm -rf "$W/tunnel"
mkdir -p "$W/tunnel"
uci2 '"kids", "later"'
sed -i 's/"iot": { ".type": "interface", "proto": "static", "device": "br-iot" },/&\n  "later": { ".type": "interface", "proto": "static", "device": "br-later" },/' "$W/uci.json"
sed -i 's/"network": \[ "guest", "kids", "iot" \]/"network": [ "guest", "kids", "iot", "later" ]/' "$W/uci.json"
mv "$W/dump.json" "$W/dump.later"
R=$(pub boot)
case "$R" in *'"loaded": "boot"'*) ok "cold boot without netifd: published in the boot form: $R" ;;
	*) fail 'cold boot without netifd: published in the boot form' "$R" ;; esac
check 'cold boot: the claim on a bridge that does not exist yet is in the table' table_has '"br-later"'
refuse 'cold boot: the guest is cut off, its tunnel included' pings guest 198.51.100.10
check 'cold boot: the LAN flows' pings lan 198.51.100.10
refuse 'cold boot: the engine uid is confined' tcp_as $ENGINE_UID ds-wan 198.51.100.10 443
mv "$W/dump.later" "$W/dump.json"
R=$(pub update)
check 'once netifd answers: the claims are admitted in full' guards br-guest pv_main
refuse 'once netifd answers, not committed: the guest still reaches nothing, its tunnel included' pings guest 198.51.100.10
activate main
pub update >/dev/null
check 'committed: the guest reaches its tunnel again' pings guest 198.51.100.10
uci2 '"kids", "iot"'

# A cold boot beside a native automatic WWAN: the WAN names a USB bus, not a
# device, and its data device wwan0 also carries a static management
# network that an instance claims. Before netifd the bus cannot be resolved
# here (no modem in sysfs), so the WAN is an unresolved modem: wwan0 is not
# claimed, and the LAN's traffic out through it keeps flowing.
veth wwan0 wan w3
ip addr add 203.0.114.5/24 dev wwan0
nsx wan ip addr add 203.0.114.1/24 dev w3
nsx wan ip addr add 198.51.100.88/32 dev inet0
ip route add 198.51.100.88/32 via 203.0.114.1 dev wwan0
nsx wan ip route add 192.168.1.2/32 via 203.0.114.5 dev w3
nsx wan nft add table inet probe
nsx wan nft add chain inet probe in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe in ip daddr 198.51.100.88 icmp type echo-request counter
wwan_seen() {
	nsx wan nft list chain inet probe in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'
}
check 'auto-WWAN control: the LAN reaches the internet through wwan0 before boot' pings lan 198.51.100.88
uci2 '"kids", "admin"'
sed -i 's/"iot": { ".type": "interface", "proto": "static", "device": "br-iot" },/&\n  "admin": { ".type": "interface", "proto": "static", "device": "wwan0", "ipaddr": "192.168.100.2\/24" },\n  "wwan": { ".type": "interface", "proto": "wwan", "bus": "1-1" },/' "$W/uci.json"
sed -i 's/"zl": { ".type": "zone", "name": "lan", "network": \[ "lan" \] }/"zl": { ".type": "zone", "name": "lan", "network": [ "lan", "admin" ] }/' "$W/uci.json"
sed -i 's/"network": \[ "wan", "wan6" \]/"network": [ "wan", "wan6", "wwan" ]/' "$W/uci.json"
nft delete table inet burrow 2>/dev/null
rm -rf "$W/tunnel"
mkdir -p "$W/tunnel"
mv "$W/dump.json" "$W/dump.later"
R=$(pub boot)
mv "$W/dump.later" "$W/dump.json"
check 'cold boot beside an automatic WWAN: the guest is still protected' table_has '"br-guest"'
refuse 'cold boot beside an automatic WWAN: its data device wwan0 is not claimed' table_has '"wwan0"'
n0=$(wwan_seen)
check 'cold boot beside an automatic WWAN: the LAN still reaches the internet through wwan0' pings lan 198.51.100.88
n1=$(wwan_seen)
if [ "${n1:-0}" -gt "${n0:-0}" ]; then ok "and its echo requests arrive at the receiver ($n0 -> $n1)"
else fail 'the LAN'"'"'s echo requests through wwan0 arrive at the receiver' "$n0 -> $n1"; fi
nsx wan nft delete table inet probe
ip route del 198.51.100.88/32 via 203.0.114.1 dev wwan0
ip link del wwan0
uci2 '"kids", "iot"'
pub update >/dev/null

# A cold boot beside a static IPv6 uplink: eth1 carries the house's IPv6
# with an inline IPv6 gateway, in a zone that neither masquerades nor is
# named wan, and an instance (mistakenly) claims that network. It is an
# uplink all the same: eth1 is not claimed, and the LAN's IPv6 keeps flowing.
nsx wan nft add table inet probe6
nsx wan nft add chain inet probe6 in '{ type filter hook input priority -300; policy accept; }'
nsx wan nft add rule inet probe6 in ip6 daddr 2001:db8:9::10 icmpv6 type echo-request counter
v6_seen() {
	nsx wan nft list chain inet probe6 in | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'
}
check 'IPv6 uplink control: the LAN reaches the internet over IPv6 before boot' pings6 lan 2001:db8:9::10
uci2 '"kids", "uplink6"'
sed -i 's/"iot": { ".type": "interface", "proto": "static", "device": "br-iot" },/&\n  "uplink6": { ".type": "interface", "proto": "static", "device": "eth1", "ip6addr": "2001:db8:1::5\/64", "ip6gw": "2001:db8:1::1" },/' "$W/uci.json"
sed -i 's/"zl": { ".type": "zone", "name": "lan", "network": \[ "lan" \] }/&,\n  "zi": { ".type": "zone", "name": "inside", "network": [ "uplink6" ] }/' "$W/uci.json"
# Only the inline IPv6 gateway says eth1 is an uplink here: the DHCPv6
# network that also sits on it is moved away.
sed -i 's/"wan6": { ".type": "interface", "proto": "dhcpv6", "device": "eth1" }/"wan6": { ".type": "interface", "proto": "dhcpv6", "device": "eth9" }/' "$W/uci.json"
nft delete table inet burrow 2>/dev/null
rm -rf "$W/tunnel"
mkdir -p "$W/tunnel"
mv "$W/dump.json" "$W/dump.later"
R=$(pub boot)
mv "$W/dump.later" "$W/dump.json"
check 'cold boot beside a static IPv6 uplink: the guest is still protected' table_has '"br-guest"'
refuse 'cold boot beside a static IPv6 uplink: eth1 is not claimed' table_has '"eth1"'
n0=$(v6_seen)
check 'cold boot beside a static IPv6 uplink: the LAN still reaches the internet over IPv6' pings6 lan 2001:db8:9::10
n1=$(v6_seen)
if [ "${n1:-0}" -gt "${n0:-0}" ]; then ok "and its IPv6 echo requests arrive at the receiver ($n0 -> $n1)"
else fail 'the LAN'"'"'s IPv6 echo requests arrive at the receiver' "$n0 -> $n1"; fi
nsx wan nft delete table inet probe6
uci2 '"kids", "iot"'
pub update >/dev/null

# A reboot: no table, no pubstate, no ownership or allocation records, a
# stale copy of an old batch on flash. Boot renders from the configuration.
nft delete table inet burrow
rm -rf "$W/tunnel" "$W/state/tunnels.json" "$W/state/registrations.json"
mkdir -p "$W/tunnel" "$W/state/nft"
printf 'table inet burrow {}\ndelete table inet burrow\ntable inet burrow {\n\tset protected_devs {\n\t\ttype ifname\n\t\telements = { "STALE" }\n\t}\n}\n' \
	> "$W/state/nft/burrow.nft"
pub boot >/dev/null
check 'boot: the configured claim is protected again' guards br-guest pv_main
refuse 'boot: before its commit the guest does not reach its tunnel either' pings guest 198.51.100.10
refuse 'boot: the stale stored batch is not what is loaded' table_has 'STALE'
refuse 'boot: the guest is cut off from the WAN before anything else runs' sh -c \
	"ip rule del iif br-guest lookup 100 priority 20000; nsenter -t $NS_guest -n ping -c 1 -W 1 198.51.100.10; r=\$?; ip rule add iif br-guest lookup 100 priority 20000; exit \$r"

R=$(pub uninstall)
refuse 'uninstall: the table is gone' nft list table inet burrow
check 'uninstall: the guest is unprotected again (the user removed the package)' pings guest 198.51.100.10

# A router without process tunnels.
cat > "$W/uci-wg.json" <<'EOF'
{ "burrow": { "wgo": { ".type": "instance", "interface": "wg0", "enabled": "1", "source_network": [ "lan" ] } },
  "network": { "lan": { ".type": "interface", "proto": "static", "device": "br-lan" },
   "wg0": { ".type": "interface", "proto": "wireguard", "vpn_type": "burrow" } },
  "firewall": {}, "dhcp": {} }
EOF
cp "$W/uci-wg.json" "$W/uci.json"
reset_state
pub boot >/dev/null
pub update >/dev/null
pub uninstall >/dev/null
if [ ! -s "$W/nft.log" ]; then ok 'a WireGuard-only router: boot, update and uninstall run no nft command'
else fail 'a WireGuard-only router runs no nft command' "$(cat "$W/nft.log")"; fi
refuse 'a WireGuard-only router: no burrow table' nft list table inet burrow

# ════════════════════════════════════════════════════════════════════════
# The uplink matrix: one router, the WAN rebuilt for each shape. The engine
# must reach its endpoint through the bound device, with the envelope the
# real stack yields, and reach nothing else.
# ════════════════════════════════════════════════════════════════════════
echo "── [$(date +%s)] uplink matrix"
ip rule del iif br-guest lookup 100 priority 20000
ip route del default 2>/dev/null
ip link del ds-wan
ip link del eth1
nsx wan ip link del ds-aftr 2>/dev/null
cat > "$W/uci.json" <<'EOF'
{ "burrow": { "main": { ".type": "instance", "interface": "pv_main", "enabled": "1", "tunnel": "process",
   "source_network": [ "guest" ], "routing_table": "100" } },
  "network": { "guest": { ".type": "interface", "proto": "static", "device": "br-guest" } },
  "firewall": { "zg": { ".type": "zone", "name": "guest", "network": [ "guest" ] } }, "dhcp": {} }
EOF
echo '{ "interface": [] }' > "$W/dump.json"

# matrix NAME PROTO BOUND: build_<shape> has set up the uplink.
matrix() {
	name="$1"
	proto="$2"
	bound="$3"
	ENV=$(envelope "$bound" "$proto")
	case "$ENV" in
		*'"elements"'*) ;;
		*) fail "$name: an envelope is derived" "$ENV"; return ;;
	esac
	ELEMENTS=$(echo "$ENV" | sed -n 's/^{ "elements": \(.*\) }$/\1/p')
	reset_state
	mkdir -p "$W/tunnel/pv_main"
	printf '{ "run": true, "gen": "1111111111111111111111111111111111111111111111111111111111111111", "argv": [ "/opt/trusttunnel_client/trusttunnel_client", "-c", "/tmp/burrow-tunnel/pv_main/engine.toml" ], "config_sha": "3333333333333333333333333333333333333333333333333333333333333333", "bound_if": "%s", "endpoint": { "addr": "185.199.0.10", "port": 443 }, "envelope": %s }\n' \
		"$bound" "$ELEMENTS" > "$W/tunnel/pv_main/intent.json"
	pub update >/dev/null
	activate main
	pub update >/dev/null
	need_table "\"$bound\"" || return
	check "$name: the engine reaches its endpoint (envelope $ELEMENTS)" tcp_as $ENGINE_UID "$bound" 185.199.0.10 443
	refuse "$name: and nothing else" tcp_as $ENGINE_UID "$bound" 198.51.100.10 443
	check "$name: root is not filtered" tcp_as 0 "$bound" 198.51.100.10 443
}
# A plain uplink device DEV (already in the router), with its peer w0 in the
# WAN namespace.
plain() {
	ip addr add 203.0.113.5/24 dev "$1"
	nsx wan ip addr add 203.0.113.1/24 dev w0
	ip route add default via 203.0.113.1 dev "$1"
	nsx wan ip route add 203.0.113.0/24 dev w0 2>/dev/null
}
teardown() {
	ip route del default 2>/dev/null
	for d in "$@"; do ip link del "$d" 2>/dev/null; done
	nsx wan sh -c 'ip link del w0 2>/dev/null; ip link del aftr 2>/dev/null; ip link del ipipw 2>/dev/null'
}

veth eth1 wan w0
plain eth1
matrix 'Ethernet (DHCP)' dhcp eth1
teardown eth1

veth eth1 wan w0
ip link add link eth1 name eth1.7 type vlan id 7
ip link set eth1.7 up
nsx wan ip link add link w0 name w0.7 type vlan id 7
nsx wan ip link set w0.7 up
ip addr add 203.0.113.5/24 dev eth1.7
nsx wan ip addr add 203.0.113.1/24 dev w0.7
ip route add default via 203.0.113.1 dev eth1.7
matrix 'VLAN' dhcp eth1.7
teardown eth1.7 eth1

veth pppoe-wan wan w0
plain pppoe-wan
matrix 'PPPoE (a device named like the PPP one)' pppoe pppoe-wan
teardown pppoe-wan

veth wwan0 wan w0
plain wwan0
matrix 'WWAN (a device named like a modem'"'"'s data device)' qmi wwan0
teardown wwan0

# shape6 NAME PROTO REMOTE: an ip6tnl ipip6 uplink to REMOTE on eth1.
shape6() {
	veth eth1 wan w0
	ip addr add 2001:db8:1::5/64 dev eth1 nodad
	nsx wan ip addr add "$3/64" dev w0 nodad
	ip link add ds-wan type ip6tnl mode ipip6 local 2001:db8:1::5 remote "$3" dev eth1
	ip link set ds-wan up
	ip addr add 192.0.0.2/32 dev ds-wan
	ip route add default dev ds-wan
	nsx wan ip link add aftr type ip6tnl mode ipip6 local "$3" remote 2001:db8:1::5 dev w0
	nsx wan ip link set aftr up
	nsx wan ip route replace 192.0.0.2/32 dev aftr
	sleep 0.2
	matrix "$1" "$2" ds-wan
	teardown ds-wan eth1
}
shape6 'DS-Lite' dslite 2001:db8:1::1
shape6 'MAP-E (another remote: the border relay)' map 2001:db8:1::b4

veth eth1 wan w0
plain eth1
ip route del default
nsx wan ip addr add 198.51.100.99/32 dev inet0
ip route add 198.51.100.99/32 via 203.0.113.1 dev eth1
ip link add ipip-wan type ipip local 203.0.113.5 remote 198.51.100.99
ip link set ipip-wan up
ip addr add 192.0.0.6/32 dev ipip-wan
ip route add default dev ipip-wan
nsx wan ip link add ipipw type ipip local 198.51.100.99 remote 203.0.113.5
nsx wan ip link set ipipw up
nsx wan ip route replace 192.0.0.6/32 dev ipipw
sleep 0.2
matrix 'IPIP' ipip ipip-wan
teardown ipip-wan eth1

# ════════════════════════════════════════════════════════════════════════
# Claim admission over Wi-Fi and a VLAN-filtering bridge, as on a router
# whose guest bridge holds a VLAN of the LAN bridge and an access point:
# br-wl filters VLANs over lan7 and two access points, br-wl.40 is its VLAN
# 40, and the guest bridge br-wg holds br-wl.40 and a third access point.
# The bridges, the VLAN and the kernel's answers about them are real. The
# Wi-Fi devices are veths named like them (see the ip wrapper above), sysfs
# says they are wireless (phy80211, under BURROW_TEST_ROOT), and their modes
# come from the nl80211 stand-in: the kernel here has no Wi-Fi to ask.
# A travel setup's way out, the station phy0-sta0, sits in a relay bridge.
# ════════════════════════════════════════════════════════════════════════
echo "── [$(date +%s)] claim admission over Wi-Fi and a VLAN-filtering bridge"
ip link add br-wl type bridge vlan_filtering 1
ip link add br-wg type bridge
ip link add br-ws type bridge
for d in lan7 phy0-ap0 phy1-ap0 phy0-ap1 phy0-sta0; do
	ip link add "$d" type veth peer name "x-$d"
	mkdir -p "$W/root/sys/class/net/$d"
done
for d in phy0-ap0 phy1-ap0 phy0-ap1 phy0-sta0; do mkdir -p "$W/root/sys/class/net/$d/phy80211"; done
for d in lan7 phy0-ap0 phy1-ap0; do ip link set "$d" master br-wl; done
ip link add link br-wl name br-wl.40 type vlan id 40
ip link set br-wl.40 master br-wg
ip link set phy0-ap1 master br-wg
ip link set phy0-sta0 master br-ws
for d in br-wl br-wl.40 br-wg br-ws lan7 phy0-ap0 phy1-ap0 phy0-ap1 phy0-sta0; do ip link set "$d" up; done
printf '{ "phy0-ap0": 3, "phy1-ap0": 3, "phy0-ap1": 3, "phy0-sta0": 2 }\n' > "$W/nl80211.json"
cat > "$W/uci.json" <<'EOF'
{ "burrow": { "main": { ".type": "instance", "interface": "pv_main", "enabled": "1", "tunnel": "process",
   "source_network": [ "wlguest" ], "routing_table": "100" } },
  "network": {
   "wlguest": { ".type": "interface", "proto": "static", "device": "br-wg", "ipaddr": "192.168.40.1/24" },
   "relay": { ".type": "interface", "proto": "static", "device": "br-ws", "ipaddr": "10.60.0.1/24" },
   "wwan": { ".type": "interface", "proto": "dhcp" } },
  "firewall": { "zg": { ".type": "zone", "name": "guest", "network": [ "wlguest", "relay" ] },
   "zw": { ".type": "zone", "name": "wan", "masq": "1", "network": [ "wwan" ] } }, "dhcp": {} }
EOF
# admit DUMP: claim admission of wlguest and relay, netifd answering DUMP.
admit() {
	echo "$1" > "$W/dump.json"
	NL80211_MODES="$W/nl80211.json" pub_env -D cmd=admit -D inst=main -D nets=wlguest,relay
}
WLG='{ "interface": "wlguest", "up": true, "proto": "static", "l3_device": "br-wg", "device": "br-wg" }'
A=$(admit "{ \"interface\": [ $WLG ] }")
case "$A" in
	*'"admitted": [ { "net": "wlguest", "device": "br-wg" } ]'*) ok 'Wi-Fi: the guest bridge over br-wl.40 and an access point is admitted' ;;
	*) fail 'Wi-Fi: the guest bridge over br-wl.40 and an access point is admitted' "$A" ;;
esac
case "$A" in
	*'br-ws is built on phy0-sta0, which is a Wi-Fi station'*) ok 'Wi-Fi: a bridge over a station whose network is down is refused, as a station' ;;
	*) fail 'Wi-Fi: a bridge over a station whose network is down is refused, as a station' "$A" ;;
esac
A=$(admit "{ \"interface\": [ $WLG, { \"interface\": \"wwan\", \"up\": true, \"proto\": \"dhcp\", \"l3_device\": \"phy0-sta0\", \"device\": \"phy0-sta0\" } ] }")
case "$A" in
	*'"admitted": [ { "net": "wlguest", "device": "br-wg" } ]'*'phy0-sta0, the device of uplink wwan'*)
		ok 'Wi-Fi: with the station up as the way out, the guest is admitted and the relay bridge refused, naming the uplink' ;;
	*) fail 'Wi-Fi: with the station up as the way out, the guest is admitted and the relay bridge refused, naming the uplink' "$A" ;;
esac
printf '{ "phy0-ap0": 3, "phy1-ap0": 7, "phy0-ap1": 3, "phy0-sta0": 2 }\n' > "$W/nl80211.json"
A=$(admit '{ "interface": [] }')
case "$A" in
	*'br-wg is built on phy1-ap0, which is a Wi-Fi device in mesh point mode'*)
		ok 'Wi-Fi: a mesh point among the ports of the VLAN-filtering bridge refuses the guest above it' ;;
	*) fail 'Wi-Fi: a mesh point among the ports of the VLAN-filtering bridge refuses the guest above it' "$A" ;;
esac
for d in br-wg br-ws br-wl.40 br-wl lan7 phy0-ap0 phy1-ap0 phy0-ap1 phy0-sta0; do ip link del "$d" 2>/dev/null; done
rm -rf "$W/root/sys"

# ── a process tunnel end to end ─────────────────────────────────────────
# From its draft to the package's removal, through rpcd and the daemon's
# tick, in a namespace of its own inside a fresh root (tests/netns/e2e.sh);
# its rows are counted with these.
e2e_out=$(UCODE="$UCODE" UCODE_EXTRA_L="${UCODE_EXTRA_L:-}" sh "$here/e2e.sh" 2>&1)
e2e_rc=$?
printf '%s\n' "$e2e_out" | grep -E '^(ok   |FAIL |       )'
e2e_p=$(printf '%s\n' "$e2e_out" | grep -c '^ok   ')
e2e_f=$(printf '%s\n' "$e2e_out" | grep -c '^FAIL ')
passes=$((passes + e2e_p))
fails=$((fails + e2e_f))
if [ $e2e_rc -ne 0 ] && [ $e2e_f -eq 0 ]; then
	fail 'the end-to-end run of a process tunnel ended' "rc $e2e_rc: $(printf '%s\n' "$e2e_out" | tail -5)"
fi

# A provider's API through the provider's tunnel when the uplink cannot
# reach it (tests/netns/api-tunnel.sh, which says what it measures), in
# namespaces of its own.
apit_out=$(UCODE="$UCODE" UCODE_EXTRA_L="${UCODE_EXTRA_L:-}" WG="$WGBIN" sh "$here/api-tunnel.sh" 2>&1)
apit_rc=$?
printf '%s\n' "$apit_out" | grep -E '^(ok   |FAIL |       )'
apit_p=$(printf '%s\n' "$apit_out" | grep -c '^ok   ')
apit_f=$(printf '%s\n' "$apit_out" | grep -c '^FAIL ')
passes=$((passes + apit_p))
fails=$((fails + apit_f))
if [ $apit_rc -ne 0 ] && [ $apit_f -eq 0 ]; then
	fail 'the run of the API through a tunnel ended' "rc $apit_rc: $(printf '%s\n' "$apit_out" | tail -5)"
fi

# What leaves a WireGuard tunnel once flows from before it are routed into it
# (tests/netns/source.sh), and what passes one with the automatic MTU
# (tests/netns/mtu.sh), each in namespaces of its own. By way of a file and
# within a time of its own: what it said is shown when it is cut off, too.
for part in source mtu; do
	UCODE="$UCODE" UCODE_EXTRA_L="${UCODE_EXTRA_L:-}" TMPDIR="$W" \
		timeout -k 5 "${SOURCE_LIMIT:-180}" sh "$here/$part.sh" > "$W/$part.out" 2>&1 </dev/null
	src_rc=$?
	src_out=$(cat "$W/$part.out")
	printf '%s\n' "$src_out" | grep -E '^(ok   |FAIL |skip |       )'
	src_p=$(printf '%s\n' "$src_out" | grep -c '^ok   ')
	src_f=$(printf '%s\n' "$src_out" | grep -c '^FAIL ')
	passes=$((passes + src_p))
	fails=$((fails + src_f))
	if [ $src_rc -ne 0 ] && { [ $src_f -eq 0 ] || [ $src_rc -ge 124 ]; }; then
		fail "the run of $part.sh ended" "rc $src_rc: $(printf '%s\n' "$src_out" | tail -5)"
	fi
done

echo
echo "$passes passed, $fails failed"
if [ $fails -gt 0 ]; then
	echo "FAILURES: $fails"
	exit 1
fi
echo "ALL NETNS TESTS PASSED"
exit 0
