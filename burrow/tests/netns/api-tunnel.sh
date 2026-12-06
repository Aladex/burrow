#!/bin/sh
# SPDX-License-Identifier: MIT
# A provider's API reached through the provider's own tunnel when the uplink
# cannot reach it, measured in a real kernel.
#
# The router is this script's namespace, with burrow's policy routing as a
# router has it: per instance a routing table holding the tunnel's default
# route, netifd's `iif lo lookup <table>` rule at 90000 + ifindex, the
# endpoint guard (`to <endpoint> unreachable` at 89999), the steering of a
# household network into the table and the kill switch behind it
# (`iif <lan> lookup` at 20000, `iif <lan> prohibit` at 21000), and a
# process tunnel's table with its floor (a blackhole default at metric
# 4096). Around it, each in a namespace of its own: the operator (the
# uplink's far side) that refuses the API's address, the resolver's address
# and every DNS query from the router, and has a block page with a
# certificate of its own; the provider's server, the far side of a real
# WireGuard tunnel of this provider, of another provider's tunnel, and of a
# process tunnel whose engine is a socat relay (TUN to UDP over the uplink);
# and the internet with the API and a DNS-over-HTTPS resolver at 1.1.1.1.
# TLS is real (a test CA, CURL_CA_BUNDLE), and so is curl.
#
# What is measured:
#
#   * where a socket bound to a tunnel's device leaves, and from which
#     address, with the rules as they are, without netifd's rule, with the
#     table's route replaced by a blackhole, and bound to a tunnel that has
#     no peer (it must never leave through the uplink);
#   * that curl's own --doh-url does not follow --interface (its lookup
#     leaves through the uplink), which is why burrow asks a resolver itself;
#   * the production context (burrow.ctx, tests/netns/api.uc) making a call
#     the uplink cannot carry: through the provider's tunnel, the name
#     resolved through it, no DNS and no packet for the API through the
#     uplink once it goes the tunnel's way, never through the other
#     provider's tunnel, through a process tunnel too, and as before when no
#     tunnel of the provider is up.
#
# Needs ip, nft, socat (with OpenSSL), openssl, curl, wg (WG= names it;
# without it nothing is run, and that is said), unshare (util-linux 2.38 or later for --map-users=auto when not
# root) and nsenter.
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/netns/api-tunnel.sh

here="$(cd "$(dirname "$0")" && pwd)"

if [ "${BURROW_APIT_INNER:-}" != 1 ]; then
	export BURROW_APIT_INNER=1
	if [ "$(id -u)" = 0 ]; then
		exec unshare -m -n sh "$0" "$@"
	fi
	exec unshare -r --map-users=auto --map-groups=auto -m -n sh "$0" "$@"
fi

set -u
LIB="${BURROW_LIB:-$here/../../files/usr/share/ucode}"
MOCKS="$here/../mocks"
UCODE="${UCODE:-ucode}"
WGBIN="${WG:-$(command -v wg || true)}"

W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-apit.XXXXXX")" || exit 1
mkdir -p "$W/bin" "$W/run" "$W/state"
PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$W"' EXIT
trap 'exit 143' INT TERM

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
check() {
	l="$1"
	shift
	if "$@" >/dev/null 2>&1; then ok "$l"; else fail "$l" "$*"; fi
}

# Without wg there is no tunnel to measure: said, and nothing is run (as
# tests/netns/run.sh reports its WireGuard case).
if [ -z "$WGBIN" ] || [ ! -x "$WGBIN" ]; then
	echo "skip the API through a tunnel: no wg (WG= names it)"
	exit 0
fi
ln -s "$WGBIN" "$W/bin/wg"
PATH="$W/bin:$PATH"
export PATH

# ── namespaces ──────────────────────────────────────────────────────────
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
bg_in() {
	n="$1"
	shift
	eval "p=\$NS_$n"
	nsenter -t "$p" -n -- "$@" >/dev/null 2>&1 &
	PIDS="$PIDS $!"
}
# link A NSA B NSB: a veth pair between two namespaces ('router' is this one).
link() {
	ip link add "$1" type veth peer name "$3"
	for e in "$1:$2" "$3:$4"; do
		d="${e%%:*}"
		n="${e#*:}"
		if [ "$n" != router ]; then
			eval "p=\$NS_$n"
			ip link set "$d" netns "$p"
			nsx "$n" ip link set "$d" up
		else
			ip link set "$d" up
		fi
	done
}
fwd() {
	nsx "$1" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
}

# Reverse-path filtering as OpenWrt has it: its sysctl defaults
# (base-files 10-default.conf) do not set rp_filter, so the kernel's 0
# applies. A namespace starts with the host's values; a host with strict
# filtering would drop the tunnel's answers here as it would drop the
# household's own traffic coming back through a tunnel on a router.
rpf() {
	for d in all default; do
		"$@" sh -c "echo 0 > /proc/sys/net/ipv4/conf/$d/rp_filter"
	done
}
newns isp
newns vpn
newns inet
rpf env
for n in isp vpn inet; do
	rpf nsx "$n"
done
ip link set lo up
link wan0 router r0 isp
link v0 isp v1 vpn
link i0 isp i1 inet
fwd isp
fwd vpn

ip addr add 192.0.2.2/24 dev wan0
ip route add default via 192.0.2.1 dev wan0
nsx isp ip addr add 192.0.2.1/24 dev r0
nsx isp ip addr add 192.0.2.66/32 dev r0
nsx isp ip addr add 198.51.100.1/24 dev v0
nsx isp ip addr add 203.0.113.1/24 dev i0
nsx isp ip route add 1.1.1.1/32 via 203.0.113.10
nsx vpn ip addr add 198.51.100.2/24 dev v1
nsx vpn ip route add default via 198.51.100.1
nsx inet ip addr add 203.0.113.10/24 dev i1
nsx inet ip addr add 1.1.1.1/32 dev lo
nsx inet ip route add default via 203.0.113.1

# The operator: the API's address and the resolver's are refused from the
# router, and so is every DNS query the router sends.
nsx isp nft -f - <<'EOF'
table inet op {
	counter refused_api {
	}
	counter refused_doh {
	}
	counter refused_dns {
	}
	chain forward_f {
		type filter hook forward priority 0; policy accept;
		iifname "r0" ip daddr 203.0.113.10 counter name refused_api reject with tcp reset
		iifname "r0" ip daddr 1.1.1.1 counter name refused_doh reject with tcp reset
	}
	chain input_f {
		type filter hook input priority 0; policy accept;
		iifname "r0" udp dport 53 counter name refused_dns reject
		iifname "r0" tcp dport 53 counter name refused_dns reject with tcp reset
	}
}
EOF

# ── TLS: a test CA, the API's and the resolver's certificates, and the
# operator's block page with a certificate of its own ─────────────────────
(
	cd "$W" || exit 1
	openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=burrow-test-ca \
		-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
	for x in 'api DNS:api.example.test' 'doh IP:1.1.1.1'; do
		n="${x%% *}"
		openssl req -newkey rsa:2048 -nodes -keyout "$n.key" -out "$n.csr" -subj "/CN=$n"
		printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "${x#* }" > "$n.ext"
		openssl x509 -req -in "$n.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$n.crt" -days 2 -extfile "$n.ext"
		cat "$n.crt" "$n.key" > "$n.pem"
	done
	openssl req -x509 -newkey rsa:2048 -nodes -keyout block.key -out block.crt -days 2 -subj /CN=api.example.test \
		-addext subjectAltName=DNS:api.example.test
	cat block.crt block.key > block.pem
) >/dev/null 2>&1
[ -s "$W/api.pem" ] && [ -s "$W/doh.pem" ] && [ -s "$W/block.pem" ] || fail 'the test certificates are made'
export CURL_CA_BUNDLE="$W/ca.pem"

# One HTTP request on stdin, answered on stdout: the API, the resolver
# (application/dns-json, as 1.1.1.1 answers it), or the block page. A POST
# to the API's /v1/lost is read whole, logged with its body, and never
# answered: the connection closes before any header, as when an answer is
# lost on its way back.
cat > "$W/respond.sh" <<'EOF'
read -r line
line=$(printf '%s' "$line" | tr -d '\r')
len=0
while read -r h; do
	h=$(printf '%s' "$h" | tr -d '\r')
	[ -z "$h" ] && break
	case "$h" in [Cc]ontent-[Ll]ength:*) len=$(echo "${h#*:}" | tr -d ' ') ;; esac
done
body=''
[ "$len" -gt 0 ] && body=$(head -c "$len")
echo "$SOCAT_PEERADDR $line $body" >> "$LOG"
path=$(echo "$line" | cut -d' ' -f2)
case "$ROLE:$path" in
api:/v1/lost)
	exit 0 ;;
doh:/dns-query\?name=api.example.test\&type=A)
	body='{"Status":0,"Answer":[{"name":"api.example.test","type":1,"TTL":300,"data":"203.0.113.10"}]}' ;;
api:/v1/thing)
	body="{\"ok\":true,\"peer\":\"$SOCAT_PEERADDR\"}" ;;
block:*)
	body='{"blocked":true}' ;;
*)
	printf 'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
	exit 0 ;;
esac
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
	"${#body}" "$body"
EOF
serve() {
	bg_in "$1" env LOG="$W/$2.log" ROLE="$2" socat "OPENSSL-LISTEN:443,bind=$3,reuseaddr,fork,cert=$W/$2.pem,verify=0" \
		SYSTEM:"sh $W/respond.sh"
}
serve inet api 203.0.113.10
serve inet doh 1.1.1.1
serve isp block 192.0.2.66

# ── the tunnels ─────────────────────────────────────────────────────────
umask 077
for k in r_home r_aother r_dead s_home s_aother; do
	"$WGBIN" genkey > "$W/$k.key"
	"$WGBIN" pubkey < "$W/$k.key" > "$W/$k.pub"
done
# The other provider's tunnel is made first: its ifindex, and so its
# netifd rule, comes before this provider's.
nsx vpn ip link add wg1 type wireguard
nsx vpn "$WGBIN" set wg1 private-key "$W/s_aother.key" listen-port 51821 peer "$(cat "$W/r_aother.pub")" \
	allowed-ips 10.10.0.2/32
nsx vpn ip addr add 10.10.0.1/24 dev wg1
nsx vpn ip link set wg1 up
ip link add pv_aother type wireguard
"$WGBIN" set pv_aother private-key "$W/r_aother.key" peer "$(cat "$W/s_aother.pub")" endpoint 198.51.100.2:51821 \
	allowed-ips 0.0.0.0/0 persistent-keepalive 1
ip addr add 10.10.0.2/32 dev pv_aother
ip link set pv_aother up
ip route add default dev pv_aother table 101

nsx vpn ip link add wg0 type wireguard
nsx vpn "$WGBIN" set wg0 private-key "$W/s_home.key" listen-port 51820 peer "$(cat "$W/r_home.pub")" \
	allowed-ips 10.9.0.2/32
nsx vpn ip addr add 10.9.0.1/24 dev wg0
nsx vpn ip link set wg0 up
ip link add pv_home type wireguard
"$WGBIN" set pv_home private-key "$W/r_home.key" peer "$(cat "$W/s_home.pub")" endpoint 198.51.100.2:51820 \
	allowed-ips 0.0.0.0/0 persistent-keepalive 1
ip addr add 10.9.0.2/32 dev pv_home
ip link set pv_home up
ip route add default dev pv_home table 100

# A tunnel with no peer at all.
ip link add pv_dead type wireguard
"$WGBIN" set pv_dead private-key "$W/r_dead.key"
ip addr add 10.11.0.2/32 dev pv_dead
ip link set pv_dead up

# A process tunnel: the TUN made beforehand, as the core makes it, and an
# engine that relays it over UDP through the uplink, to its far side.
ip tuntap add dev pv_proc mode tun
ip addr add 10.8.0.2/32 dev pv_proc
ip link set pv_proc up
ip route add default dev pv_proc table 102
ip route add blackhole default metric 4096 table 102
bg_in vpn socat UDP4-LISTEN:5555,bind=198.51.100.2 TUN:10.8.0.1/24,tun-name=tun0,tun-type=tun,iff-no-pi,iff-up
sleep 0.3
socat TUN,tun-name=pv_proc,tun-type=tun,iff-no-pi,iff-up \
	UDP4:198.51.100.2:5555,bind=192.0.2.2,so-bindtodevice=wan0 >/dev/null 2>&1 &
PIDS="$PIDS $!"
nsx vpn ip route add 10.8.0.2/32 dev tun0 2>/dev/null

# The provider's side: the tunnels' traffic out to the internet, counted
# by its inner source address.
nsx vpn nft -f - <<'EOF'
table inet srv {
	counter from_home {
	}
	counter from_aother {
	}
	counter from_proc {
	}
	chain forward_f {
		type filter hook forward priority 0; policy accept;
		iifname "wg0" ip saddr 10.9.0.2 counter name from_home
		iifname "wg1" ip saddr 10.10.0.2 counter name from_aother
		iifname "tun0" ip saddr 10.8.0.2 counter name from_proc
	}
	chain postrouting_f {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "v1" masquerade
	}
}
EOF

# burrow's rules, as netifd and burrow put them on a router.
ifindex() {
	ip -o link show dev "$1" | cut -d: -f1
}
ip link add lan0 type dummy
ip link set lan0 up
for d in pv_aother:101 pv_home:100 pv_proc:102; do
	idx=$(ifindex "${d%%:*}")
	ip rule add iif lo lookup "${d#*:}" pref $((90000 + idx))
done
ip rule add to 198.51.100.2/32 unreachable pref 89999
ip rule add iif lan0 lookup 100 pref 20000
ip rule add iif lan0 prohibit pref 21000

# What leaves the router, and where.
nft -f - <<'EOF'
table inet apit {
	counter wan_api {
	}
	counter wan_dns {
	}
	counter wan_doh {
	}
	counter wan_block {
	}
	counter tun_api {
	}
	counter tun_doh {
	}
	counter proc_api {
	}
	counter other_any {
	}
	counter dead_any {
	}
	chain output_f {
		type filter hook output priority 0; policy accept;
		oifname "wan0" ip daddr 203.0.113.10 counter name wan_api
		oifname "wan0" udp dport 53 counter name wan_dns
		oifname "wan0" tcp dport 53 counter name wan_dns
		oifname "wan0" ip daddr 1.1.1.1 counter name wan_doh
		oifname "wan0" ip daddr 192.0.2.66 tcp dport 443 counter name wan_block
		oifname "pv_home" ip saddr 10.9.0.2 ip daddr 203.0.113.10 counter name tun_api
		oifname "pv_home" ip saddr 10.9.0.2 ip daddr 1.1.1.1 counter name tun_doh
		oifname "pv_proc" ip saddr 10.8.0.2 ip daddr 203.0.113.10 counter name proc_api
		oifname "pv_aother" counter name other_any
		oifname "pv_dead" counter name dead_any
	}
}
EOF
cnt() {
	nft list counter inet apit "$1" 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p'
}
srv() {
	nsx vpn nft list counter inet srv "$1" 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p'
}
op() {
	nsx isp nft list counter inet op "$1" 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p'
}

# The router's resolver is the operator's, which refuses it; names are
# looked up in files and DNS only (no resolver of the host behind a
# socket).
printf 'nameserver 192.0.2.1\noptions timeout:1 attempts:1\n' > "$W/resolv.conf"
printf '127.0.0.1 localhost\n' > "$W/hosts"
printf 'hosts: files dns\n' > "$W/nsswitch.conf"
mount --bind "$W/resolv.conf" /etc/resolv.conf
mount --bind "$W/hosts" /etc/hosts
mount --bind "$W/nsswitch.conf" /etc/nsswitch.conf

# Handshakes.
hs() {
	"$WGBIN" show "$1" latest-handshakes | awk '{ print $2 }'
}
n=0
while [ $n -lt 50 ]; do
	[ "$(hs pv_home)" != 0 ] && [ "$(hs pv_aother)" != 0 ] && break
	sleep 0.1
	n=$((n + 1))
done
check "this provider's tunnel is up (a handshake)" [ "$(hs pv_home)" != 0 ]
check "the other provider's tunnel is up too" [ "$(hs pv_aother)" != 0 ]
check 'the process tunnel carries packets (ping through its TUN)' ping -c 1 -W 2 -I pv_proc 10.8.0.1

# ── where a bound socket leaves ─────────────────────────────────────────
r=$(ip route get 203.0.113.10)
case "$r" in *"dev wan0"*) ok "unbound, the router's own traffic to the API leaves through the uplink" ;;
	*) fail "unbound, the router's own traffic to the API leaves through the uplink" "$r" ;; esac
r=$(ip route get 203.0.113.10 oif pv_home)
case "$r" in *"dev pv_home table 100 src 10.9.0.2"*)
	ok 'bound to the tunnel: its table (netifd'"'"'s iif lo rule), its device, the tunnel'"'"'s address as source' ;;
	*) fail 'bound to the tunnel: its table, its device, the tunnel'"'"'s address as source' "$r" ;; esac

curl_api() {
	curl -s -m 8 --connect-timeout 5 "$@" https://api.example.test/v1/thing
}
a0=$(cnt wan_api); t0=$(cnt tun_api); s0=$(srv from_home)
out=$(curl_api --interface pv_home --resolve api.example.test:443:203.0.113.10)
case "$out" in *'"ok":true'*) ok 'curl --interface pv_home reaches the API the uplink refuses' ;;
	*) fail 'curl --interface pv_home reaches the API the uplink refuses' "$out" ;; esac
check 'its packets leave through the tunnel, from the tunnel'"'"'s address' [ "$(cnt tun_api)" -gt "$t0" ]
check 'and arrive at the provider'"'"'s side from that address' [ "$(srv from_home)" -gt "$s0" ]
check 'none through the uplink' [ "$(cnt wan_api)" = "$a0" ]
check 'the API saw the provider'"'"'s server as the client' grep -q '^198\.51\.100\.2 GET /v1/thing' "$W/api.log"
r0=$(op refused_api)
out=$(curl_api --resolve api.example.test:443:203.0.113.10)
check 'unbound, the same call goes out the uplink, and the operator refuses it' \
	[ -z "$out" -a "$(cnt wan_api)" -gt "$a0" -a "$(op refused_api)" -gt "$r0" ]

# Without netifd's rule for the table: on the device all the same.
idx=$(ifindex pv_home)
ip rule del iif lo lookup 100 pref $((90000 + idx))
r=$(ip route get 203.0.113.10 oif pv_home)
a0=$(cnt wan_api)
out=$(curl_api --interface pv_home --resolve api.example.test:443:203.0.113.10)
case "$r:$out" in *"dev pv_home"*'"ok":true'*)
	ok 'without the iif lo rule, the bound socket still leaves through the tunnel (on link)' ;;
	*) fail 'without the iif lo rule, the bound socket still leaves through the tunnel (on link)' "$r $out" ;; esac
check 'and never through the uplink' [ "$(cnt wan_api)" = "$a0" ]
ip rule add iif lo lookup 100 pref $((90000 + idx))

# The table's route gone, a blackhole in its place (a process tunnel's
# floor): still the device, never the uplink.
ip route del default dev pv_home table 100
ip route add blackhole default metric 4096 table 100
r=$(ip route get 203.0.113.10 oif pv_home)
out=$(curl_api --interface pv_home --resolve api.example.test:443:203.0.113.10)
case "$r:$out" in *"dev pv_home"*'"ok":true'*)
	ok 'with a blackhole where the table'"'"'s route was, the bound socket still leaves through the tunnel' ;;
	*) fail 'with a blackhole where the table'"'"'s route was, the bound socket still leaves through the tunnel' \
		"$r $out" ;; esac
check 'and never through the uplink' [ "$(cnt wan_api)" = "$a0" ]
ip route del blackhole default metric 4096 table 100
ip route add default dev pv_home table 100

# Loose reverse-path filtering on the router (rp_filter 2) changes nothing.
for d in all default pv_home; do
	echo 2 > "/proc/sys/net/ipv4/conf/$d/rp_filter"
done
out=$(curl_api --interface pv_home --resolve api.example.test:443:203.0.113.10)
case "$out" in *'"ok":true'*) ok 'with loose reverse-path filtering the answer still comes back through the tunnel' ;;
	*) fail 'with loose reverse-path filtering the answer still comes back through the tunnel' "$out" ;; esac
for d in all default pv_home; do
	echo 0 > "/proc/sys/net/ipv4/conf/$d/rp_filter"
done

# A tunnel with no peer: the call fails, nothing leaves through the uplink.
out=$(curl_api --interface pv_dead --resolve api.example.test:443:203.0.113.10)
check 'bound to a tunnel with no peer, the call fails, and not through the uplink' \
	[ -z "$out" -a "$(cnt wan_api)" = "$a0" -a "$(cnt dead_any)" -gt 0 ]

# The process tunnel.
r=$(ip route get 203.0.113.10 oif pv_proc)
p0=$(cnt proc_api)
out=$(curl_api --interface pv_proc --resolve api.example.test:443:203.0.113.10)
case "$r:$out" in *"dev pv_proc table 102 src 10.8.0.2"*'"ok":true'*)
	ok 'bound to a process tunnel'"'"'s TUN: its table, its address, through its engine' ;;
	*) fail 'bound to a process tunnel'"'"'s TUN: its table, its address, through its engine' "$r $out" ;; esac
check 'its packets leave through the TUN' [ "$(cnt proc_api)" -gt "$p0" ]
check 'none through the uplink' [ "$(cnt wan_api)" = "$a0" ]

# curl's own DNS over HTTPS does not take --interface.
d0=$(cnt wan_doh); td0=$(cnt tun_doh)
out=$(curl -s -m 8 --connect-timeout 5 --doh-url https://1.1.1.1/dns-query --interface pv_home \
	https://api.example.test/v1/thing)
check 'curl --doh-url with --interface: the lookup leaves through the uplink, not the tunnel' \
	[ -z "$out" -a "$(cnt wan_doh)" -gt "$d0" -a "$(cnt tun_doh)" = "$td0" ]
out=$(curl -s -m 8 --connect-timeout 5 --interface pv_home -H 'Accept: application/dns-json' \
	'https://1.1.1.1/dns-query?name=api.example.test&type=A')
check 'bound, the same resolver answers through the tunnel, by its address' \
	[ "$(cnt tun_doh)" -gt "$td0" ]
case "$out" in *'"data":"203.0.113.10"'*) ok 'with the API'"'"'s address' ;;
	*) fail 'with the API'"'"'s address' "$out $(cat "$W/doh.log")" ;; esac

# ── the production context ──────────────────────────────────────────────
uci_conf() {
	cat > "$W/uci.json" <<EOF
{ "burrow": {
	"acc1": { ".type": "account", "provider": "fakeprov" },
	"acc2": { ".type": "account", "provider": "otherprov" },
	"acc3": { ".type": "account", "provider": "fakeprov" },
	"aother": { ".type": "instance", "enabled": "1", "account": "acc2" },
	"home": { ".type": "instance", "enabled": "$1", "account": "acc1" },
	"proc": { ".type": "instance", "enabled": "$2", "account": "acc3" } },
  "network": {
	"pv_aother": { ".type": "interface", "proto": "wireguard" },
	"pv_home": { ".type": "interface", "proto": "wireguard" },
	"pv_proc": { ".type": "interface", "proto": "none", "burrow_tunnel": "process" } } }
EOF
}
api() {
	set -- env BURROW_MOCK_UCI="$W/uci.json" BURROW_STATE_DIR="$W/state" BURROW_RUN_DIR="$W/run" \
		BURROW_TUNNEL_DIR="$W/tunnel" APIT_PROC_DEV="${PROC_DEV:-}" \
		timeout 120 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" ${UCODE_EXTRA_L:+-L "$UCODE_EXTRA_L"} \
		-D url="${API_URL:-https://api.example.test/v1/thing}" ${API_METHOD:+-D method="$API_METHOD"} \
		"$@" -S "$here/api.uc"
	"$@" 2>&1
}
forget() {
	rm -f "$W/run/burrow/burrow_api_fakeprov.json"
}
uci_conf 1 0
o0=$(cnt other_any); oa0=$(srv from_aother)
a0=$(cnt wan_api); t0=$(cnt tun_api); d0=$(cnt wan_doh); td0=$(cnt tun_doh)
out=$(api)
case "$out" in '{ "status": 200,'*'"ok": true'*)
	ok 'the API refused on the uplink, its name too: the call goes through the provider'"'"'s tunnel' ;;
	*) fail 'the API refused on the uplink, its name too: the call goes through the provider'"'"'s tunnel' "$out" ;; esac
case "$out" in *'api.example.test: the request went through the tunnel of home (pv_home): the uplink did not reach it (could not resolve the host)'*)
	ok 'one line says so, and why' ;;
	*) fail 'one line says so, and why' "$out" ;; esac
check 'its packets leave through the tunnel, from the tunnel'"'"'s address' [ "$(cnt tun_api)" -gt "$t0" ]
check 'the name was asked of the resolver through the tunnel' [ "$(cnt tun_doh)" -gt "$td0" ]
check 'and not through the uplink' [ "$(cnt wan_doh)" = "$d0" ]
check 'no packet for the API went out the uplink (the name never resolved there)' [ "$(cnt wan_api)" = "$a0" ]

# The next call goes the tunnel's way first: nothing at all through the
# uplink, no DNS either.
n0=$(cnt wan_dns); a0=$(cnt wan_api); t0=$(cnt tun_api)
out=$(api)
case "$out" in '{ "status": 200,'*) ok 'the next call goes through the tunnel first' ;;
	*) fail 'the next call goes through the tunnel first' "$out" ;; esac
check 'with no DNS query and no packet through the uplink' [ "$(cnt wan_dns)" = "$n0" -a "$(cnt wan_api)" = "$a0" ]
check 'and its packets through the tunnel' [ "$(cnt tun_api)" -gt "$t0" ]

# The tunnel's way first, the name not known any more: looked up through
# the tunnel, never through the uplink.
cat > "$W/expire.uc" <<'EOF'
const AP = require('burrow.apipath');
AP.expire('fakeprov', 'api.example.test');
EOF
env BURROW_MOCK_UCI="$W/uci.json" BURROW_STATE_DIR="$W/state" BURROW_RUN_DIR="$W/run" \
	"$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" ${UCODE_EXTRA_L:+-L "$UCODE_EXTRA_L"} "$W/expire.uc" >/dev/null 2>&1
n0=$(cnt wan_dns); d0=$(cnt wan_doh); td0=$(cnt tun_doh)
out=$(api)
case "$out" in '{ "status": 200,'*) ok 'a name looked up again on the tunnel'"'"'s way: the call goes through' ;;
	*) fail 'a name looked up again on the tunnel'"'"'s way: the call goes through' "$out" ;; esac
check 'the lookup went through the tunnel' [ "$(cnt tun_doh)" -gt "$td0" ]
check 'no DNS query and no resolver traffic through the uplink' [ "$(cnt wan_dns)" = "$n0" -a "$(cnt wan_doh)" = "$d0" ]

# An operator that answers the name with its block page: the certificate
# does not verify, and the call goes through the tunnel.
forget
printf '127.0.0.1 localhost\n192.0.2.66 api.example.test\n' > "$W/hosts"
t0=$(cnt tun_api); b0=$(cnt wan_block)
out=$(api)
case "$out" in '{ "status": 200,'*'"ok": true'*'the server certificate did not verify'*)
	ok 'the name answered with a block page: the call goes through the tunnel' ;;
	*) fail 'the name answered with a block page: the call goes through the tunnel' "$out" ;; esac
check 'the block page was reached through the uplink, the call through the tunnel' \
	[ "$(cnt wan_block)" -gt "$b0" -a "$(cnt tun_api)" -gt "$t0" ]
printf '127.0.0.1 localhost\n' > "$W/hosts"

check 'never through the other provider'"'"'s tunnel (its table comes first)' \
	[ "$(cnt other_any)" = "$o0" -a "$(srv from_aother)" = "$oa0" ]

# The process tunnel of the provider, the WireGuard one disabled.
forget
uci_conf 0 1
p0=$(cnt proc_api); t0=$(cnt tun_api)
out=$(PROC_DEV=pv_proc api)
case "$out" in '{ "status": 200,'*'through the tunnel of proc (pv_proc)'*)
	ok 'a process tunnel of the provider carries the call' ;;
	*) fail 'a process tunnel of the provider carries the call' "$out" ;; esac
check 'through its TUN, from its address' [ "$(cnt proc_api)" -gt "$p0" -a "$(cnt tun_api)" = "$t0" ]
check 'and out of its engine at the provider'"'"'s side' [ "$(srv from_proc)" -gt 0 ]

# A POST whose answer is lost on its way back through the tunnel (the
# server read it whole and closed the connection before any header) may
# have taken effect: it is made once, never again through the provider's
# other tunnel or the uplink.
forget
uci_conf 1 1
out=$(PROC_DEV=pv_proc api)
case "$out" in '{ "status": 200,'*'through the tunnel of home (pv_home)'*)
	ok 'both tunnels of the provider up, the call goes through the first, remembered' ;;
	*) fail 'both tunnels of the provider up, the call goes through the first, remembered' "$out" ;; esac
out=$(PROC_DEV=pv_proc API_URL=https://api.example.test/v1/lost API_METHOD=POST api)
posts=$(grep -c ' POST /v1/lost HTTP/1.1 { "op": "make" }$' "$W/api.log")
echo "complete POSTs the server received for one call whose answer was lost: $posts"
check 'a POST whose answer was lost through the tunnel reached the server once' [ "$posts" = 1 ]
case "$out" in *'{ "status": 0, "error": "the server sent nothing"'*'may have reached the server through the tunnel of home'*)
	ok 'and the call fails with that, saying it may have reached the server' ;;
	*) fail 'and the call fails with that, saying it may have reached the server' "$out" ;; esac

# No tunnel of the provider up: as before.
forget
uci_conf 1 0
"$WGBIN" set pv_home peer "$(cat "$W/s_home.pub")" remove
"$WGBIN" set pv_home peer "$(cat "$W/s_home.pub")" endpoint 198.51.100.9:51820 allowed-ips 0.0.0.0/0
t0=$(cnt tun_api); td0=$(cnt tun_doh)
out=$(api)
case "$out" in *'{ "status": 0, "error": "could not resolve the host after 3 attempts"'*)
	ok 'no tunnel of the provider up (no handshake): the call fails as before' ;;
	*) fail 'no tunnel of the provider up (no handshake): the call fails as before' "$out" ;; esac
check 'and nothing goes into the tunnel' [ "$(cnt tun_api)" = "$t0" -a "$(cnt tun_doh)" = "$td0" ]
check 'the other provider'"'"'s tunnel still carries none of it' [ "$(cnt other_any)" = "$o0" ]

# ── the device gone between its check and the call ──────────────────────
# The tunnel is up when the call picks it; its device is deleted just as
# curl starts. The name of a device that is not there must fail the bound
# attempt, never be looked up as a host: here the router's own hosts file
# answers that name with the uplink's address, which curl would bind to and
# send the call from, out of the uplink.
"$WGBIN" set pv_home peer "$(cat "$W/s_home.pub")" endpoint 198.51.100.2:51820 allowed-ips 0.0.0.0/0 \
	persistent-keepalive 1
n=0
while [ $n -lt 50 ]; do
	[ "$(hs pv_home)" != 0 ] && break
	sleep 0.1
	n=$((n + 1))
done
forget
out=$(api)
case "$out" in '{ "status": 200,'*'through the tunnel of home (pv_home)'*)
	ok 'the tunnel carries the call again, its path remembered' ;;
	*) fail 'the tunnel carries the call again, its path remembered' "$out" ;; esac
printf '127.0.0.1 localhost\n192.0.2.2 pv_home\n' > "$W/hosts"
real_curl=$(command -v curl)
mkdir -p "$W/race-bin"
cat > "$W/race-bin/curl" <<EOF
#!/bin/sh
# The first call bound to pv_home deletes the device just before curl
# starts, and counts what leaves the uplink while that curl runs.
bound=''
prev=''
for a in "\$@"; do
	[ "\$prev" = --interface ] && bound="\$a"
	prev="\$a"
done
case "\$bound" in pv_home|if!pv_home) ;; *) exec "$real_curl" "\$@" ;; esac
[ -e "$W/race-done" ] && exec "$real_curl" "\$@"
: > "$W/race-done"
ip link del pv_home
c() { nft list counter inet apit "\$1" | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
d0=\$(c wan_dns); a0=\$(c wan_api)
"$real_curl" "\$@"
rc=\$?
echo "\$rc \$((\$(c wan_dns) - d0)) \$((\$(c wan_api) - a0))" > "$W/race-result"
exit \$rc
EOF
chmod 755 "$W/race-bin/curl"
out=$(PATH="$W/race-bin:$PATH" api)
race=$(cat "$W/race-result" 2>/dev/null)
echo "the device gone as curl starts: curl status, uplink DNS packets, uplink API packets: ${race:-none}"
check 'a device gone as curl starts fails the bound attempt (curl 45)' [ "${race%% *}" = 45 ]
check 'and nothing of it leaves the uplink: no DNS query, no packet for the API' [ "${race#* }" = '0 0' ]
case "$out" in *'went through the tunnel of home'*)
	fail 'nothing says the call went through the tunnel that was gone' "$out" ;;
	*) ok 'nothing says the call went through the tunnel that was gone' ;; esac
printf '127.0.0.1 localhost\n' > "$W/hosts"

echo
echo "$passes passed, $fails failed"
[ $fails -eq 0 ] || exit 1
echo "ALL API TUNNEL NETNS TESTS PASSED"
