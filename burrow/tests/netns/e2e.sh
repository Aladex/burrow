#!/bin/sh
# SPDX-License-Identifier: MIT
# A process tunnel from its draft to its removal, as the page drives it:
# create → Connect → connected → rotate → Disable → Delete, a network the
# admission refuses, and the package's removal leaving nothing. rpcd's
# methods and the daemon's tick are the real ones (tests/netns/e2e.uc runs
# them in one interpreter), with the fake process provider answered by the
# curl stub.
#
# Real: the kernel of a network namespace of its own (nft and the guard
# table, policy rules and routes, forwarding, the TUN device and its
# owner), the engine user's processes and their uid, /proc, /sys, the run
# directory and its owners. Stand-ins, and only these: netifd (a model in
# e2e.uc applies the configuration's rules, the floor and the interface
# with the steps of the burrowtun protocol handler, with the real ip), procd
# (tests/engine/procd.uc starts and ends real processes), the engine
# (tests/netns/tunecho.c, at the engine binary's path: it attaches to the
# TUN and answers ICMP echo as the far side), the firewall's reload (true),
# and, when conntrack cannot be read (not root), an empty conntrack table.
# The guest is a client in a namespace of its own behind a veth.
#
# Everything runs in a mount, a PID and a network namespace of its own,
# inside a fresh root (as tests/engine/run.sh), so the run directory's
# ancestors are root's: as an unprivileged user through a user namespace, or
# as root directly, or from inside tests/netns/run.sh (already in one).
#
#   UCODE=/path/to/ucode UCODE_EXTRA_L='/path/*.so' sh burrow/tests/netns/e2e.sh
#
# Needs cc, ip, nft, ping, setpriv, nsenter, unshare (util-linux 2.38 or
# later for --map-users=auto when not root), chroot and mount.

here="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$here/../../.." && pwd)"
UCODE="${UCODE:-ucode}"

if [ -e /.burrow-e2e-root ]; then
	stage=test
elif [ "$$" = 1 ]; then
	stage=root
else
	stage=outer
fi

if [ "$stage" = outer ]; then
	W="$(mktemp -d "${TMPDIR:-/tmp}/burrow-e2e.XXXXXX")" || exit 1
	trap 'rm -rf "$W"' EXIT INT TERM
	cc -O2 -Wall -o "$W/tunecho" "$here/tunecho.c" || { echo "FAIL the engine stand-in does not build"; exit 1; }
	UCODE="$(command -v "$UCODE")"
	export W UCODE
	if [ "$(id -u)" = 0 ]; then
		unshare -m -p -n -f sh "$0"
	else
		unshare -r --map-users=auto --map-groups=auto -m -p -n -f sh "$0"
	fi
	exit $?
fi

if [ "$stage" = root ]; then
	[ -n "${W:-}" ] && [ -d "$W" ] || { echo "FAIL no work directory"; exit 1; }
	set -e
	NR="$W/root"
	mkdir -p "$NR"
	mount -t tmpfs -o mode=0755 tmpfs "$NR"
	: > "$NR/.burrow-e2e-root"
	mkdir -p "$NR/usr" "$NR/proc" "$NR/sys" "$NR/dev" "$NR/tmp" "$NR/etc/iproute2" "$NR/opt/trusttunnel_client" \
		"$NR/e2e"
	chmod 1777 "$NR/tmp"
	mount --rbind /usr "$NR/usr"
	mount -t proc proc "$NR/proc"
	# This namespace's network devices, as netifd and the core read them.
	mount -t sysfs sysfs "$NR/sys"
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
	cp "$W/tunecho" "$NR/opt/trusttunnel_client/trusttunnel_client"
	chmod 0755 "$NR/opt/trusttunnel_client" "$NR/opt/trusttunnel_client/trusttunnel_client"
	printf 'root:x:0:0:root:/root:/bin/sh\nburrowtun:x:427:427:burrowtun:/var:/bin/false\n' > "$NR/etc/passwd"
	printf 'root:x:0:\nburrowtun:x:427:\n' > "$NR/etc/group"
	printf '255\tlocal\n254\tmain\n253\tdefault\n0\tunspec\n' > "$NR/etc/iproute2/rt_tables"
	set +e
	chroot "$NR" /bin/sh "$REPO/burrow/tests/netns/e2e.sh"
	exit $?
fi

# ── inside the fresh root ───────────────────────────────────────────────
set -u
LIB="$REPO/burrow/files/usr/share/ucode"
MOCKS="$REPO/burrow/tests/mocks"
TESTS="$REPO/burrow/tests"
E=/e2e
REAL_IP="$(command -v ip)"
mkdir -p "$E/bin" "$E/state" "$E/run" "$E/plib/burrow/provider"

# ip as burrow sees it: veth and dummy devices are physical ports (as in
# tests/netns/run.sh).
cat > "$E/bin/ip" <<EOF
#!/bin/sh
if [ "\$1 \$2 \$3 \$4 \$5" = "-d -j link show dev" ]; then
	out=\$("$REAL_IP" "\$@") || exit \$?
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
# ubus: procd's service object is procd.uc; netifd's dump is the model's
# file; a reload asked of netifd is recorded for the model, which applies
# it (e2e.uc settle).
LARG=''
[ -n "${UCODE_EXTRA_L:-}" ] && LARG="-L '$UCODE_EXTRA_L'"
cat > "$E/bin/ubus" <<EOF
#!/bin/sh
[ "\$1" = -t ] && shift 2
echo "ubus \$*" >> "$E/ubus.log"
case "\$1 \$2" in
	"call service") exec "$UCODE" $LARG -S "$TESTS/engine/procd.uc" "\$@" ;;
	"call network.interface") [ "\$3" = dump ] && exec cat "$E/dump.json" ;;
	"call network") [ "\$3" = reload ] && { : > "$E/reload-asked"; exit 0; } ;;
esac
exit 0
EOF
cp "$TESTS/stubs/curl" "$E/bin/curl"
chmod 0755 "$E/bin/ip" "$E/bin/ubus" "$E/bin/curl"

# ── the network ─────────────────────────────────────────────────────────
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
# Loose reverse-path filtering for forwarded traffic, as on a router; the
# router's own probe is measured under the strict one (e2e.uc).
echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter
unshare -n sleep 3600 &
GUEST=$!
sleep 0.2
nsenter -t "$GUEST" -n -- ip link set lo up
ip link add br-guest type veth peer name g0
ip link set g0 netns "$GUEST"
ip link set br-guest up
ip addr add 192.168.2.1/24 dev br-guest
nsenter -t "$GUEST" -n -- ip link set g0 up
nsenter -t "$GUEST" -n -- ip addr add 192.168.2.2/24 dev g0
nsenter -t "$GUEST" -n -- ip route add default via 192.168.2.1
ip link add br-lan type dummy
ip link set br-lan up
ip addr add 192.168.1.1/24 dev br-lan
ip link add eth1 type dummy
ip link set eth1 up
ip addr add 203.0.113.5/24 dev eth1
ip route add default via 203.0.113.1 dev eth1

CT=/proc/net/nf_conntrack
cat "$CT" >/dev/null 2>&1 || { : > "$E/conntrack"; CT="$E/conntrack"; }

env BURROW_MOCK_UCI="$E/uci.json" BURROW_TUNNEL_DIR=/tmp/burrow-tunnel BURROW_STATE_DIR="$E/state" \
	BURROW_RUN_DIR="$E/run" BURROW_FIREWALL_INIT=/bin/true BURROW_ODHCPD_INIT=/bin/true BURROW_CONNTRACK="$CT" \
	EMU_STATE="$E/procd.json" E2E="$E" E2E_GUEST="$GUEST" E2E_TESTS="$TESTS" PATH="$E/bin:$PATH" \
	timeout 600 "$UCODE" -L "$MOCKS/*.uc" -L "$LIB/*.uc" ${UCODE_EXTRA_L:+-L "$UCODE_EXTRA_L"} \
	-D RPCD="$REPO/burrow/files/usr/share/rpcd/ucode/burrow.uc" -S "$here/e2e.uc"
rc=$?
kill "$GUEST" 2>/dev/null
exit $rc
