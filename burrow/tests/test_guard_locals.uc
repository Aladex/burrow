#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The local networks a protected network of a process tunnel may forward to
// and from (burrow.routing forward_locals): the destinations a WireGuard
// instance's table routes locally (local_subnets), each with the device it
// is reached through, less what lies beyond an uplink. Run via
// tests/run.sh; tests/netns/run.sh measures the same in a real kernel.

'use strict';

import { cursor } from 'uci';

const RT = require('burrow.routing');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}

// A house like the one this was found on: a LAN, a guest, a media and an IoT
// network on bridges, a WireGuard server of the owner's (wg0), the WAN on
// eth1 (native IPv6, IPv4 over DS-Lite) with the modem's management network
// on the same port, a WireGuard instance of burrow's and the media network
// on a process tunnel.
function house() {
	global.MOCK_UCI = {
		burrow: {
			media: { '.type': 'instance', interface: 'pv_media', enabled: '1', tunnel: 'process',
				source_network: [ 'media' ], routing_table: '101' },
			wgx: { '.type': 'instance', interface: 'wgx', enabled: '1', source_network: [ 'iot' ] }
		},
		network: {
			lan: { '.type': 'interface', proto: 'static', device: 'br-lan.1', ipaddr: '10.207.83.1/24' },
			guest: { '.type': 'interface', proto: 'static', device: 'br-guest', ipaddr: '10.207.90.1/24' },
			media: { '.type': 'interface', proto: 'static', device: 'br-media', ipaddr: '10.207.91.1/24' },
			iot: { '.type': 'interface', proto: 'static', device: 'br-iot', ipaddr: '10.207.92.1/24' },
			modem: { '.type': 'interface', proto: 'static', device: 'eth1', ipaddr: '192.168.100.2/24' },
			wan6: { '.type': 'interface', proto: 'dhcpv6', device: 'eth1' },
			wan: { '.type': 'interface', proto: 'dslite', tunlink: 'wan6' },
			wg0: { '.type': 'interface', proto: 'wireguard', addresses: [ '10.28.0.1/24' ] },
			wgx: { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', addresses: [ '10.66.0.2/32' ] },
			pv_media: { '.type': 'interface', proto: 'static', device: 'pv_media', ipaddr: '172.19.0.2/30',
				burrow_tunnel: 'process' },
			nas_route: { '.type': 'route', interface: 'lan', target: '10.50.0.0/16', gateway: '10.207.83.254' }
		},
		firewall: {}, dhcp: {}
	};
	return cursor();
}
const DATA = { interface: [
	{ interface: 'lan', up: true, l3_device: 'br-lan.1', 'ipv4-address': [ { address: '10.207.83.1', mask: 24 } ] },
	{ interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '10.207.90.1', mask: 24 } ] },
	{ interface: 'media', up: true, l3_device: 'br-media', 'ipv4-address': [ { address: '10.207.91.1', mask: 24 } ] },
	{ interface: 'iot', up: true, l3_device: 'br-iot', 'ipv4-address': [ { address: '10.207.92.1', mask: 24 } ] },
	{ interface: 'modem', up: true, l3_device: 'eth1', 'ipv4-address': [ { address: '192.168.100.2', mask: 24 } ] },
	{ interface: 'wan6', up: true, l3_device: 'eth1' },
	{ interface: 'wan', up: true, l3_device: 'ds-dslite', 'ipv4-address': [ { address: '192.0.0.2', mask: 29 } ] },
	{ interface: 'wg0', up: true, l3_device: 'wg0', 'ipv4-address': [ { address: '10.28.0.1', mask: 24 } ] },
	{ interface: 'wgx', up: true, l3_device: 'wgx', 'ipv4-address': [ { address: '10.66.0.2', mask: 32 } ] },
	{ interface: 'pv_media', up: true, l3_device: 'pv_media', 'ipv4-address': [ { address: '172.19.0.2', mask: 30 } ] }
] };
// The main table's static, boot and kernel routes, as `ip -4 route show
// table main proto X` prints them: without the protocol asked for.
const BY_PROTO = {
	static: [
		'185.199.0.10 dev ds-dslite scope link',
		'10.50.0.0/16 via 10.207.83.254 dev br-lan.1',
		'203.0.113.0/24 via 192.168.100.1 dev eth1' ],
	boot: [
		'10.40.0.0/16 dev ds-dslite scope link',
		'198.18.0.0/24 dev eth1 scope link' ],
	kernel: [
		'10.207.83.0/24 dev br-lan.1 scope link src 10.207.83.1 ',
		'172.31.0.0/16 dev docker0 scope link src 172.31.0.1',
		'192.168.200.0/24 dev eth1 scope link src 192.168.200.2',
		'10.41.0.0/16 dev ds-dslite scope link src 10.41.0.2',
		// Not one the kernel makes, but were one there: through a gateway
		// it is no link network of the uplink's.
		'203.0.114.0/24 via 192.168.100.1 dev eth1' ]
};
const K = {
	...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ],
		[ 'default from 2001:db8::/64 via fe80::1 dev eth1 proto static metric 512 pref medium' ], BY_PROTO),
	ether: (dev) => dev == 'eth1'
};
function nets(list) {
	return sort(map(list, (l) => l.dev + ' ' + l.net));
}

{
	let got = nets(RT.forward_locals(house(), DATA, K));
	check('the LAN, the guest, the media and the IoT networks are local, each on its own device',
		index(got, 'br-lan.1 10.207.83.0/24') >= 0 && index(got, 'br-guest 10.207.90.0/24') >= 0 &&
		index(got, 'br-media 10.207.91.0/24') >= 0 && index(got, 'br-iot 10.207.92.0/24') >= 0, got);
	check('the owner\'s own WireGuard server (wg0) is local, as a WireGuard instance\'s table routes it',
		index(got, 'wg0 10.28.0.0/24') >= 0, got);
	check('a network behind a router on the LAN (a route of the owner\'s) is local, through the LAN\'s device',
		index(got, 'br-lan.1 10.50.0.0/16') >= 0, got);
	check('the modem\'s management network, the uplink\'s own link on an Ethernet port, is local (as on WireGuard)',
		index(got, 'eth1 192.168.100.0/24') >= 0, got);
	check('nothing reached through the DS-Lite uplink: not its endpoint host routes, not its own /29, not a route ' +
		'of the owner\'s through it', length(filter(got, (x) => index(x, 'ds-dslite') == 0)) == 0, got);
	check('a route through the uplink\'s gateway is not local', index(got, 'eth1 203.0.113.0/24') < 0, got);
	check('burrow\'s own tunnels are not local: neither a WireGuard instance\'s nor a process tunnel\'s',
		length(filter(got, (x) => index(x, 'wgx') == 0 || index(x, 'pv_media') == 0)) == 0, got);
	check('a device netifd does not run (docker0) is not mapped, so it is left out', index(got, 'docker0 172.31.0.0/16') < 0,
		got);
	check('a link network of the uplink the kernel shows for an address of it (proto kernel) is local too',
		index(got, 'eth1 192.168.200.0/24') >= 0, got);
	check('but a route of the owner\'s on the uplink\'s device that is no address of it is not',
		index(got, 'eth1 198.18.0.0/24') < 0, got);
	check('nor a route through the uplink\'s gateway, whatever its protocol',
		index(got, 'eth1 203.0.114.0/24') < 0, got);
	check('and nothing else', length(got) == 8, got);
}
{
	let k = { ...K, ether: (dev) => false };
	let got = nets(RT.forward_locals(house(), DATA, k));
	check('an uplink that is not an Ethernet link: not even its own link network is local',
		index(got, 'eth1 192.168.100.0/24') < 0 && index(got, 'br-lan.1 10.207.83.0/24') >= 0, got);
	k = { ...K, uplinks: {} };
	got = nets(RT.forward_locals(house(), DATA, k));
	check('a device with no default route is no uplink: a route of the owner\'s through it is local',
		index(got, 'eth1 203.0.113.0/24') >= 0, got);
}
{
	check('netifd has not answered: no local network at all', length(RT.forward_locals(house(), null, K)) == 0);
	let data = json(sprintf('%J', DATA));
	data.interface[0].l3_device = 'br"lan';
	let got = nets(RT.forward_locals(house(), data, K));
	check('a device name that is not one is left out', length(filter(got, (x) => index(x, 'br"lan') == 0)) == 0 &&
		index(got, 'br-guest 10.207.90.0/24') >= 0, got);
	data = json(sprintf('%J', DATA));
	data.interface[1].l3_device = null;
	got = nets(RT.forward_locals(house(), data, K));
	check('a network netifd shows without a device is left out', index(got, 'br-guest 10.207.90.0/24') < 0, got);
}
{
	// Read from the kernel (forward_kernel): the default routes' devices, of
	// both families, are the uplinks.
	let k = RT.forward_kernel_from([ 'default via 10.0.0.1 dev eth9 proto static metric 10',
		'10.0.0.0/24 dev eth9 proto kernel scope link src 10.0.0.2' ],
		[ 'default from 2001:db8::/64 via fe80::1 dev wan6x proto static metric 512 pref medium',
		  'default dev ds-x proto static metric 1024 pref medium' ],
		{ kernel: [ '10.0.0.0/24 dev eth9 scope link src 10.0.0.2 ' ], static: [ '10.9.0.0/16 via 10.0.0.9 dev eth9' ] });
	check('the devices of the default routes, IPv4 and IPv6, source-specific ones too, are the uplinks',
		k.uplinks.eth9 === true && k.uplinks.wan6x === true && k.uplinks['ds-x'] === true && length(keys(k.uplinks)) == 3,
		k.uplinks);
	check('the kernel\'s routes are marked as the kernel\'s (ip leaves out the protocol asked for), the others not',
		length(k.pins) == 2 && index(k.pins, '10.0.0.0/24 dev eth9 scope link src 10.0.0.2 proto kernel') >= 0 &&
		index(k.pins, '10.9.0.0/16 via 10.0.0.9 dev eth9') >= 0, k.pins);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL GUARD LOCALS TESTS PASSED');
exit(fails ? 1 : 0);
