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
	check('a device with no default route is no uplink: still, a route through it into public space is not local',
		index(got, 'eth1 203.0.113.0/24') < 0 && index(got, 'eth1 198.18.0.0/24') < 0, got);
	check('while a route of the owner\'s through it into private space is',
		index(got, 'eth1 192.168.200.0/24') >= 0 && index(got, 'br-lan.1 10.50.0.0/16') >= 0, got);
}

// ── address space is not local because it is routed somewhere ──────────
// A second VPN client of the owner's (interface vpn on ovpn0, no default
// route through it) with half or all of the internet routed through it, as
// routes of the main table, as uci routes, as a user WireGuard's
// allowed_ips; a public host route through a router on the LAN. None of it
// is local, connected or in the kill-switch state (the engine stopped, its
// bound device no uplink any more), on any device.
{
	let halves = function(extra) {
		let u = house();
		let c = cursor();
		c.set('network', 'vpn', 'interface');
		c.set('network', 'vpn', 'proto', 'none');
		c.set('network', 'vpn', 'device', 'ovpn0');
		for (let k, v in (extra || {})) {
			c.set('network', k, v['.type']);
			for (let o, x in v)
				if (o != '.type')
					c.set('network', k, o, x);
		}
		c.commit('network');
		return cursor();
	};
	let data = json(sprintf('%J', DATA));
	push(data.interface, { interface: 'vpn', up: true, l3_device: 'ovpn0',
		'ipv4-address': [ { address: '10.8.0.6', mask: 24 } ] });
	let by = json(sprintf('%J', BY_PROTO));
	push(by.static, '0.0.0.0/1 via 10.8.0.1 dev ovpn0', '128.0.0.0/1 via 10.8.0.1 dev ovpn0',
		'8.8.8.8 via 10.207.83.2 dev br-lan.1');
	push(by.boot, '0.0.0.0/1 dev ovpn0 scope link');
	let k = { ...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ], [], by),
		ether: (dev) => dev == 'eth1' };
	let got = nets(RT.forward_locals(halves(), data, k));
	check('both halves of the internet through another VPN client (main table routes): not local on it',
		index(got, 'ovpn0 0.0.0.0/1') < 0 && index(got, 'ovpn0 128.0.0.0/1') < 0, got);
	check('a public host route through a router on the LAN: not local', index(got, 'br-lan.1 8.8.8.8/32') < 0, got);
	check('the client\'s own private link network is', index(got, 'ovpn0 10.8.0.0/24') >= 0, got);
	got = nets(RT.forward_locals(halves({
		h1: { '.type': 'route', interface: 'vpn', target: '0.0.0.0/1' },
		h2: { '.type': 'route', interface: 'vpn', target: '128.0.0.0', netmask: '128.0.0.0' },
		big: { '.type': 'route', interface: 'lan', target: '10.0.0.0/7', gateway: '10.207.83.2' },
		pub: { '.type': 'route', interface: 'lan', target: '198.51.100.0/24', gateway: '10.207.83.2' } }), DATA, K));
	check('the halves as uci routes: not local', length(filter(got, (x) => match(x, /\/1$/))) == 0, got);
	check('a route wider than /8, even from private space: not local', index(got, 'br-lan.1 10.0.0.0/7') < 0, got);
	check('a public network through a router on the LAN: not local', index(got, 'br-lan.1 198.51.100.0/24') < 0, got);
	let u = house();
	let c = cursor();
	c.set('network', 'peer', 'wireguard_wg0');
	c.set('network', 'peer', 'interface', 'wg0');
	c.set('network', 'peer', 'route_allowed_ips', '1');
	c.set('network', 'peer', 'allowed_ips', [ '0.0.0.0/1', '128.0.0.0/1', '192.168.77.0/24' ]);
	c.commit('network');
	got = nets(RT.forward_locals(cursor(), DATA, K));
	check('a user WireGuard\'s allowed_ips are not local, the halves nor a private site; its own network is',
		length(filter(got, (x) => match(x, /\/1$/))) == 0 && index(got, 'wg0 192.168.77.0/24') < 0 &&
		index(got, 'wg0 10.28.0.0/24') >= 0, got);
	// The shape OpenWrt and LuCI write: no `interface` option, the type names
	// the interface. With route_allowed_ips netifd puts the peer's networks in
	// the main table (proto static), so they come in by the kernel's side
	// too; neither way makes them local.
	house();
	c = cursor();
	c.set('network', 'peer2', 'wireguard_wg0');
	c.set('network', 'peer2', 'route_allowed_ips', '1');
	c.set('network', 'peer2', 'allowed_ips', [ '192.168.77.0/24', '198.51.100.128/25', '10.64.0.1/32', '10.65.0.9' ]);
	c.commit('network');
	let pby = json(sprintf('%J', BY_PROTO));
	push(pby.static, '192.168.77.0/24 dev wg0 scope link', '10.64.0.1 dev wg0 scope link', '10.65.0.9 dev wg0 scope link',
		'198.51.100.128/25 dev wg0 scope link');
	let kp = { ...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ],
		[ 'default from 2001:db8::/64 via fe80::1 dev eth1 proto static metric 512 pref medium' ], pby), ether: K.ether };
	got = nets(RT.forward_locals(cursor(), DATA, kp));
	check('a peer section as OpenWrt writes it (the interface by its type): its private allowed_ips are not local',
		index(got, 'wg0 192.168.77.0/24') < 0 && index(got, 'wg0 10.64.0.1/32') < 0 && index(got, 'wg0 10.65.0.9/32') < 0 &&
		index(got, 'wg0 198.51.100.128/25') < 0, got);
	check('and the WireGuard server\'s own network still is', index(got, 'wg0 10.28.0.0/24') >= 0, got);
	// A private route of the main table through wg0 that no peer lists is
	// another matter (a route of the owner's): local as before.
	push(pby.static, '192.168.78.0/24 dev wg0 scope link');
	kp = { ...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ],
		[ 'default from 2001:db8::/64 via fe80::1 dev eth1 proto static metric 512 pref medium' ], pby), ether: K.ether };
	got = nets(RT.forward_locals(cursor(), DATA, kp));
	check('a private route through wg0 that no peer lists stays local', index(got, 'wg0 192.168.78.0/24') >= 0, got);
}

// ── routes through a gateway: never a link network ───────────────────────
// A private network the provider routes through the Ethernet uplink's
// gateway (DHCP option 121, say) is no link network of the uplink's; a
// public network routed through a router on the LAN is not local either,
// with the LAN in a LAN-side zone as on a real router.
{
	house();
	let c = cursor();
	c.set('firewall', 'zl', 'zone');
	c.set('firewall', 'zl', 'name', 'lan');
	c.set('firewall', 'zl', 'network', [ 'lan' ]);
	c.commit('firewall');
	let gby = json(sprintf('%J', BY_PROTO));
	push(gby.static, '10.99.0.0/16 via 192.168.100.1 dev eth1', '198.51.100.0/24 via 10.207.83.2 dev br-lan.1',
		'203.0.113.64/26 via 10.207.83.2 dev br-lan.1');
	let gk = { ...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ],
		[ 'default from 2001:db8::/64 via fe80::1 dev eth1 proto static metric 512 pref medium' ], gby), ether: K.ether };
	let got = nets(RT.forward_locals(cursor(), DATA, gk));
	check('a private network through the Ethernet uplink\'s gateway: not local', index(got, 'eth1 10.99.0.0/16') < 0, got);
	check('a public network through a router on a LAN in the lan zone: not local',
		index(got, 'br-lan.1 198.51.100.0/24') < 0 && index(got, 'br-lan.1 203.0.113.64/26') < 0, got);
	check('the LAN\'s own link network in that zone: local', index(got, 'br-lan.1 10.207.83.0/24') >= 0, got);
	check('a private network through a router on the LAN: local, by its gateway', index(got, 'br-lan.1 10.50.0.0/16') >= 0, got);
}

// ── the uplink's own link network: local only in private space ──────────
// The modem's management network on the WAN port is local; a provider's
// access segment, public or shared (100.64/10), is not. Whether netifd
// alone knows the address (DHCP) or the configuration has it.
{
	let wan_link = function(addr, mask, dhcp) {
		let u = house();
		let c = cursor();
		if (dhcp) {
			c.set('network', 'modem', 'proto', 'dhcp');
			c.delete('network', 'modem', 'ipaddr');
			c.commit('network');
		}
		let data = json(sprintf('%J', DATA));
		data.interface[4]['ipv4-address'] = [ { address: addr, mask: mask } ];
		let by = json(sprintf('%J', BY_PROTO));
		by.kernel = filter(by.kernel, (l) => index(l, 'dev eth1') < 0);
		let k = { ...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ],
			[ 'default from 2001:db8::/64 via fe80::1 dev eth1 proto static metric 512 pref medium' ], by),
			ether: (dev) => dev == 'eth1' };
		if (!dhcp) {
			c = cursor();
			c.set('network', 'modem', 'ipaddr', addr + '/' + mask);
			c.commit('network');
		}
		return nets(RT.forward_locals(cursor(), data, k));
	};
	let got = wan_link('203.0.113.5', 24, false);
	check('a public link network of the uplink: not local', index(got, 'eth1 203.0.113.0/24') < 0, got);
	got = wan_link('100.64.0.5', 10, false);
	check('a shared (CGNAT, 100.64/10) link network of the uplink: not local', index(got, 'eth1 100.64.0.0/10') < 0, got);
	got = wan_link('192.168.100.2', 24, false);
	check('the owner\'s modem network, 192.168.100.0/24 on eth1: local', index(got, 'eth1 192.168.100.0/24') >= 0, got);
	got = wan_link('192.168.100.7', 24, true);
	check('the same taken by DHCP, known to netifd alone (its dump\'s address marks it connected): local',
		index(got, 'eth1 192.168.100.0/24') >= 0, got);
	got = wan_link('203.0.113.7', 24, true);
	check('a public one by DHCP: not local', index(got, 'eth1 203.0.113.0/24') < 0, got);
}

// ── public space on the LAN side ─────────────────────────────────────────
// The connected network of an interface in a LAN-side zone is local as it
// is, a public block of the owner's included; the same network in no zone,
// or in an uplink zone, only in private space.
{
	let with_zone = function(zone) {
		let u = house();
		let c = cursor();
		c.set('network', 'pub', 'interface');
		c.set('network', 'pub', 'proto', 'static');
		c.set('network', 'pub', 'device', 'br-pub');
		c.set('network', 'pub', 'ipaddr', '198.51.100.1/29');
		c.commit('network');
		if (zone != null) {
			c.set('firewall', 'zp', 'zone');
			c.set('firewall', 'zp', 'name', zone.name);
			c.set('firewall', 'zp', 'network', [ 'pub' ]);
			if (zone.masq)
				c.set('firewall', 'zp', 'masq', '1');
			c.commit('firewall');
		}
		let data = json(sprintf('%J', DATA));
		push(data.interface, { interface: 'pub', up: true, l3_device: 'br-pub',
			'ipv4-address': [ { address: '198.51.100.1', mask: 29 } ] });
		return nets(RT.forward_locals(cursor(), data, K));
	};
	check('a public block on an interface of a LAN-side zone: local',
		index(with_zone({ name: 'lan' }), 'br-pub 198.51.100.0/29') >= 0, with_zone({ name: 'lan' }));
	check('the same in no zone: not local', index(with_zone(null), 'br-pub 198.51.100.0/29') < 0, with_zone(null));
	let wide = function() {
		let u = house();
		let c = cursor();
		c.set('network', 'big', 'interface');
		c.set('network', 'big', 'proto', 'static');
		c.set('network', 'big', 'device', 'br-big');
		c.set('network', 'big', 'ipaddr', '64.0.0.1/2');
		c.commit('network');
		c.set('firewall', 'zb', 'zone');
		c.set('firewall', 'zb', 'name', 'lan');
		c.set('firewall', 'zb', 'network', [ 'big' ]);
		c.commit('firewall');
		let data = json(sprintf('%J', DATA));
		push(data.interface, { interface: 'big', up: true, l3_device: 'br-big',
			'ipv4-address': [ { address: '64.0.0.1', mask: 2 } ] });
		return nets(RT.forward_locals(cursor(), data, K));
	};
	check('a connected network wider than /8, even in a LAN-side zone: not local',
		index(wide(), 'br-big 64.0.0.0/2') < 0, wide());
	// The bound itself: a /8 is the widest that may be local, a /7 is not.
	let at = function(len) {
		house();
		let c = cursor();
		c.set('network', 'big', 'interface');
		c.set('network', 'big', 'proto', 'static');
		c.set('network', 'big', 'device', 'br-big');
		c.set('network', 'big', 'ipaddr', '64.0.0.1/' + len);
		c.commit('network');
		c.set('firewall', 'zb', 'zone');
		c.set('firewall', 'zb', 'name', 'lan');
		c.set('firewall', 'zb', 'network', [ 'big' ]);
		c.commit('firewall');
		let data = json(sprintf('%J', DATA));
		push(data.interface, { interface: 'big', up: true, l3_device: 'br-big',
			'ipv4-address': [ { address: '64.0.0.1', mask: len } ] });
		return nets(RT.forward_locals(cursor(), data, K));
	};
	check('the width bound: a connected /8 in a LAN-side zone is local, a /7 is not',
		index(at(8), 'br-big 64.0.0.0/8') >= 0 && index(at(7), 'br-big 64.0.0.0/7') < 0, [ at(8), at(7) ]);
	check('the same in a zone that masquerades (an uplink zone): not local',
		index(with_zone({ name: 'dmz', masq: true }), 'br-pub 198.51.100.0/29') < 0, with_zone({ name: 'dmz', masq: true }));
	// In a LAN-side zone and an uplink zone at once: not LAN-side.
	let both = function() {
		with_zone({ name: 'lan' });
		let c = cursor();
		c.set('firewall', 'zw', 'zone');
		c.set('firewall', 'zw', 'name', 'wan');
		c.set('firewall', 'zw', 'network', [ 'pub' ]);
		c.set('firewall', 'zw', 'masq', '1');
		c.commit('firewall');
		let data = json(sprintf('%J', DATA));
		push(data.interface, { interface: 'pub', up: true, l3_device: 'br-pub',
			'ipv4-address': [ { address: '198.51.100.1', mask: 29 } ] });
		return nets(RT.forward_locals(cursor(), data, K));
	};
	check('a public block on an interface in a LAN-side zone and an uplink zone at once: not local',
		index(both(), 'br-pub 198.51.100.0/29') < 0, both());
}

// ── the engines' devices are uplinks ─────────────────────────────────────
// The kernel view the publisher builds (forward_kernel) takes the engines'
// bound and envelope devices as uplinks, whether or not a default route of
// the main table leaves by them (the kill switch on, a dedicated uplink):
// on such a device not even a private network of its own is local unless
// it is an Ethernet link.
{
	house();
	let data = json(sprintf('%J', DATA));
	push(data.interface, { interface: 'lte', up: true, l3_device: 'wwan9',
		'ipv4-address': [ { address: '192.168.42.2', mask: 24 } ] });
	let c = cursor();
	c.set('network', 'lte', 'interface');
	c.set('network', 'lte', 'proto', 'dhcp');
	c.set('network', 'lte', 'device', 'wwan9');
	c.commit('network');
	let k = RT.forward_kernel([ 'wwan9', 'bad dev' ]);
	check('the engines\' devices given are uplinks (a name that is no device is not)',
		k.uplinks.wwan9 === true && k.uplinks['bad dev'] == null, k.uplinks);
	k.ether = K.ether;
	let got = nets(RT.forward_locals(cursor(), data, k));
	check('a private network on an engine\'s device that is no Ethernet link: not local', index(got, 'wwan9 192.168.42.0/24') < 0, got);
	got = nets(RT.forward_locals(cursor(), data, K));
	check('the same device when no engine uses it: its private network is local', index(got, 'wwan9 192.168.42.0/24') >= 0, got);
}

// ── private address space ─────────────────────────────────────────────────
{
	for (let c in [ [ '10.0.0.0', 8, true ], [ '10.255.0.0', 16, true ], [ '172.16.0.0', 12, true ],
	                [ '172.31.255.0', 24, true ], [ '172.32.0.0', 16, false ], [ '172.15.0.0', 16, false ],
	                [ '192.168.0.0', 16, true ], [ '192.169.0.0', 16, false ], [ '100.64.0.0', 10, false ],
	                [ '169.254.0.0', 16, false ], [ '172.16.0.0', 11, false ], [ '192.168.0.0', 15, false ],
	                [ '10.0.0.0', 7, false ], [ '8.8.8.8', 32, false ] ])
		check(sprintf('%s/%d is %s', c[0], c[1], c[2] ? 'private' : 'not private'), RT.private4(c[0], c[1]) === c[2]);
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

// ── the instance's table follows the local set ───────────────────────────
// A process tunnel's table routes around the tunnel exactly what its guard
// lets through (instance_locals, from forward_locals); follow_local_routes
// brings the table's stamped routes in step when the local networks change
// after Connect.
{
	const C = require('burrow.common');
	let routes = function(c) {
		let out = [];
		c.foreach('network', 'route', function(r) {
			if (r.burrow_iface == 'pv_media')
				push(out, r.target + ' ' + r.interface + ' ' + r.table);
		});
		return sort(out);
	};
	let u = house();
	let s = C.load_settings(u, 'media');
	let first = RT.follow_local_routes(u, s, K, DATA);
	let got = routes(u);
	check('the table of a process tunnel gets a route for each local network, in its own table',
		first === true && index(got, '10.207.83.0/24 lan 101') >= 0 && index(got, '10.207.90.0/24 guest 101') >= 0 &&
		index(got, '192.168.100.0/24 modem 101') >= 0 && index(got, '10.28.0.0/24 wg0 101') >= 0, got);
	check('and the same networks its guard admits, no more', length(got) == length(RT.forward_locals(u, DATA, K)),
		[ got, RT.forward_locals(u, DATA, K) ]);
	let gw_of = function(c, target) {
		let g = null;
		c.foreach('network', 'route', function(r) {
			if (r.burrow_iface == 'pv_media' && r.target == target)
				g = r.gateway;
		});
		return g;
	};
	check('a network behind a router on the LAN: its route in the table goes through that router',
		gw_of(u, '10.50.0.0/16') == '10.207.83.254' && gw_of(u, '10.207.83.0/24') == null,
		[ gw_of(u, '10.50.0.0/16'), gw_of(u, '10.207.83.0/24') ]);
	check('a second look with nothing changed changes nothing', RT.follow_local_routes(u, s, K, DATA) === false);
	// The route as an earlier version wrote it, without the gateway (on-link,
	// where nothing answers), and one through a gateway the owner has since
	// changed: each is written anew, through the owner's gateway.
	let set_gw = function(c, target, gw) {
		c.foreach('network', 'route', function(r) {
			if (r.burrow_iface == 'pv_media' && r.target == target) {
				if (gw == null)
					c.delete('network', r['.name'], 'gateway');
				else
					c.set('network', r['.name'], 'gateway', gw);
			}
		});
		c.commit('network');
	};
	set_gw(u, '10.50.0.0/16', null);
	u = cursor();
	let n_before = length(routes(u));
	check('a route an earlier version wrote without the gateway is written anew, through it',
		RT.follow_local_routes(u, s, K, DATA) === true && gw_of(u, '10.50.0.0/16') == '10.207.83.254' &&
		length(routes(u)) == n_before, [ gw_of(u, '10.50.0.0/16'), routes(u) ]);
	set_gw(u, '10.50.0.0/16', '10.207.83.253');
	u = cursor();
	check('one through another gateway than the owner\'s now: written anew, through the owner\'s',
		RT.follow_local_routes(u, s, K, DATA) === true && gw_of(u, '10.50.0.0/16') == '10.207.83.254' &&
		length(routes(u)) == n_before, [ gw_of(u, '10.50.0.0/16'), routes(u) ]);
	set_gw(u, '10.207.83.0/24', '10.207.83.254');
	u = cursor();
	check('a connected network given a gateway: written anew, on-link',
		RT.follow_local_routes(u, s, K, DATA) === true && gw_of(u, '10.207.83.0/24') == null, gw_of(u, '10.207.83.0/24'));
	check('and then nothing more to change', RT.follow_local_routes(u, s, K, DATA) === false);
	let data = json(sprintf('%J', DATA));
	push(data.interface, { interface: 'iot2', up: true, l3_device: 'br-iot2',
		'ipv4-address': [ { address: '192.168.9.1', mask: 24 } ] });
	let c = cursor();
	c.set('network', 'iot2', 'interface');
	c.set('network', 'iot2', 'proto', 'static');
	c.set('network', 'iot2', 'device', 'br-iot2');
	c.commit('network');
	u = cursor();
	check('a network that comes up after Connect: its route is added', RT.follow_local_routes(u, s, K, data) === true &&
		index(routes(u), '192.168.9.0/24 iot2 101') >= 0, routes(u));
	check('and one that goes: its route is taken out', RT.follow_local_routes(u, s, K, DATA) === true &&
		index(routes(u), '192.168.9.0/24 iot2 101') < 0, routes(u));
	check('netifd does not answer: nothing is changed', RT.instance_locals(u, s, K, 'none') == null &&
		RT.follow_local_routes(u, s, K, 'none') === false && length(routes(u)) == length(got), routes(u));
	let by = json(sprintf('%J', BY_PROTO));
	push(by.static, '0.0.0.0/1 via 10.207.83.2 dev br-lan.1', '128.0.0.0/1 via 10.207.83.2 dev br-lan.1');
	let k2 = { ...RT.forward_kernel_from([ 'default via 192.0.0.1 dev ds-dslite proto static' ],
		[ 'default from 2001:db8::/64 via fe80::1 dev eth1 proto static metric 512 pref medium' ], by),
		ether: (dev) => dev == 'eth1' };
	RT.follow_local_routes(u, s, k2, DATA);
	check('halves of the internet routed elsewhere are not routed around the tunnel',
		length(filter(routes(u), (x) => match(x, /\/1 /))) == 0, routes(u));
	// enforce itself (step 1c) takes the same list for a process tunnel.
	u = house();
	let en = null, why = null;
	try {
		en = RT.enforce(u, C.load_settings(u, 'media'));
	} catch (e) {
		why = e.message;
	}
	check('enforce runs for a steered process tunnel', type(en) == 'object' && why == null, why);
	// An Apply while netifd does not answer (the suite's ubus fails): the
	// local destinations cannot be told, and the table's routes stay as
	// they are, not taken out.
	u = house();
	RT.follow_local_routes(u, C.load_settings(u, 'media'), K, DATA);
	let kept = routes(u);
	RT.enforce(u, C.load_settings(u, 'media'));
	let no_floor = (l) => filter(l, (x) => index(x, '0.0.0.0/0 ') != 0);
	check('an Apply while netifd does not answer leaves the local routes as they are',
		length(kept) > 3 && join(',', no_floor(routes(u))) == join(',', no_floor(kept)), [ kept, routes(u) ]);
	// A WireGuard instance's table mirrors the owner's route the same way:
	// through its gateway.
	house();
	let wl = filter(RT.local_subnets(cursor(), {}, {}), (l) => l.target == '10.50.0.0/16');
	check('a WireGuard table\'s route for a network behind a router on the LAN keeps the router as its gateway',
		length(wl) == 1 && wl[0].gateway == '10.207.83.254' && wl[0].iface == 'lan', wl);
	c = cursor();
	c.set('burrow', 'media', 'enabled', '0');
	c.commit('burrow');
	u = cursor();
	check('an instance that is not steering now is left to enforce', RT.follow_local_routes(u,
		C.load_settings(u, 'media'), K, data) === false, routes(u));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL GUARD LOCALS TESTS PASSED');
exit(fails ? 1 : 0);
