#!/bin/sh
# SPDX-License-Identifier: MIT
# netifd protocol handler of a burrow process tunnel: the interface of a
# userspace engine that reads and writes a TUN device the core owns.
#
# The interface is `proto burrowtun` (`addresses`, `mtu`, `tunlink`), and the
# far end is described by the `burrowtun_<iface>` section next to it
# (`endpoint_host`, `route_allowed_ips`), the way a WireGuard interface's peer
# is described by its `wireguard_<iface>` section.
#
# Setup, every step checked; a failed step reports a code to netifd, blocks
# the restart and stops:
#
#   1. the device: a persistent TUN named after the interface, created owned
#      by the engine user, or an existing one that is a persistent,
#      single-queue TUN owned by that user (anything else, a TAP included, is
#      not ours: FOREIGN_DEVICE). IPv6 is disabled on it (nothing to do on a
#      system without IPv6), and root sets its MTU and brings it up: the
#      unprivileged engine cannot, and its own attempt fails harmlessly;
#   2. the address: the core-allocated IPv4 address, as a /32;
#   3. the route: a default route into the interface's table when the far-end
#      section asks for it (no IPv6 route: IPv6 is blocked by the guards);
#   4. the host dependency on the endpoint, through `tunlink` when it is set,
#      so the interface follows the uplink the endpoint is reached through.
#
# Teardown removes nothing: netifd withdraws its own address and routes, and
# the device stays until the core deletes it when the instance is disabled or
# deleted. Deleting it here would hand the engine a missing device on every
# interface restart.
#
# BURROW_TEST_ROOT relocates /etc/passwd, /sys and /proc for the tests;
# nothing on a router sets it.

[ -n "$INCLUDE_ONLY" ] || {
	. /lib/functions.sh
	. ../netifd-proto.sh
	init_proto "$@"
}

BURROWTUN_USER=burrowtun

proto_burrowtun_init_config() {
	no_device=1
	available=1
	no_proto_task=1
	proto_config_add_array 'addresses:list(ipaddr)'
	proto_config_add_int 'mtu'
	proto_config_add_string 'tunlink'
}

# Fail the setup of interface $1 with code $2.
burrowtun_fail() {
	proto_notify_error "$1" "$2"
	proto_block_restart "$1"
}

# The numeric uid of the engine user, or nothing.
burrowtun_uid() {
	local line
	line=$(grep "^${BURROWTUN_USER}:" "${BURROW_TEST_ROOT}/etc/passwd" 2>/dev/null) || return 1
	echo "$line" | cut -d: -f3
}

# Whether the tun_flags of an existing device (the kernel's hex value) are
# those of the device this handler creates: a TUN (IFF_TUN 0x1; the kernel
# sets exactly one of IFF_TUN and IFF_TAP 0x2, so a TAP fails here),
# persistent (IFF_PERSIST 0x800) and single-queue (no IFF_MULTI_QUEUE
# 0x100), which is what a TUN-mode engine can attach to. Anything else,
# unreadable flags included, is not ours.
burrowtun_is_ours() {
	local flags="$1"
	case "$flags" in
		0x[0-9a-fA-F]*) ;;
		*) return 1 ;;
	esac
	case "${flags#0x}" in
		*[!0-9a-fA-F]*) return 1 ;;
	esac
	[ $(( flags & 0x1 )) -ne 0 ] && [ $(( flags & 0x800 )) -ne 0 ] && [ $(( flags & 0x100 )) -eq 0 ]
}

# The far-end section of the interface: sets endpoint_host and
# route_allowed_ips from the first `burrowtun_<iface>` section that names it.
burrowtun_far_end() {
	local section="$1" iface
	[ -n "$endpoint_host" ] && return 0
	config_get iface "$section" interface
	[ "$iface" = "$burrowtun_config" ] || return 0
	config_get endpoint_host "$section" endpoint_host
	config_get_bool route_allowed_ips "$section" route_allowed_ips 0
}

proto_burrowtun_setup() {
	local config="$1"
	local sysfs="${BURROW_TEST_ROOT}/sys/class/net"
	local sysctl="${BURROW_TEST_ROOT}/proc/sys/net/ipv6/conf"
	local addresses mtu tunlink uid owner addr
	local endpoint_host='' route_allowed_ips=0 burrowtun_config="$config"

	json_get_values addresses addresses
	json_get_vars mtu tunlink

	config_load network
	config_foreach burrowtun_far_end "burrowtun_${config}"

	uid=$(burrowtun_uid)
	if [ -z "$uid" ] || [ "$uid" = 0 ]; then
		burrowtun_fail "$config" NO_ENGINE_USER
		exit 1
	fi

	# 1. The device.
	if [ -e "$sysfs/$config" ]; then
		owner=$(cat "$sysfs/$config/owner" 2>/dev/null)
		if ! burrowtun_is_ours "$(cat "$sysfs/$config/tun_flags" 2>/dev/null)" || [ "$owner" != "$uid" ]; then
			burrowtun_fail "$config" FOREIGN_DEVICE
			exit 1
		fi
	elif ! ip tuntap add dev "$config" mode tun user "$BURROWTUN_USER"; then
		burrowtun_fail "$config" DEVICE_FAILED
		exit 1
	fi
	# A kernel without IPv6 (or booted with ipv6.disable=1) has no
	# /proc/sys/net/ipv6 at all: the device has no IPv6 to disable. Where
	# IPv6 exists, the device's control must take the write.
	if [ -d "${BURROW_TEST_ROOT}/proc/sys/net/ipv6" ] && ! echo 1 > "$sysctl/$config/disable_ipv6"; then
		burrowtun_fail "$config" IPV6_NOT_DISABLED
		exit 1
	fi
	if [ -n "$mtu" ]; then
		if ! ip link set dev "$config" mtu "$mtu"; then
			burrowtun_fail "$config" MTU_FAILED
			exit 1
		fi
	fi
	if ! ip link set dev "$config" up; then
		burrowtun_fail "$config" LINK_FAILED
		exit 1
	fi

	# 2. The address: the first one, an IPv4 /32 the core allocated.
	for addr in $addresses; do
		addr="${addr%/32}"
		break
	done
	case "$addr" in
		*[!0-9.]*|'')
			burrowtun_fail "$config" NO_ADDRESS
			exit 1
			;;
	esac
	if [ -z "$endpoint_host" ]; then
		burrowtun_fail "$config" NO_ENDPOINT
		exit 1
	fi

	proto_init_update "$config" 1
	proto_add_ipv4_address "$addr" 32

	# 3. The route.
	[ "$route_allowed_ips" = 1 ] && proto_add_ipv4_route 0.0.0.0 0

	# 4. The host dependency.
	proto_add_host_dependency "$config" "$endpoint_host" "$tunlink"

	proto_send_update "$config"
}

proto_burrowtun_teardown() {
	return 0
}

[ -n "$INCLUDE_ONLY" ] || {
	add_protocol burrowtun
}
