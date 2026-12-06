#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// One answer to "does this network send traffic out of the router?"
// (routing.classify_net), used to admit process-tunnel claims:
//
//   uplink      positive evidence: an uplink zone, a gateway (IPv4 or IPv6),
//               a unicast default route in a table that other traffic uses
//               (configured, or live in netifd's answer), or a protocol that
//               brings a default route with it;
//   not_uplink  positively not: disabled, a static network without any of
//               the above, a layer-2 protocol without a device, a DHCPv6
//               client that only takes a prefix;
//   unknown     neither, and admission must not trust it.
//
// With the state come the devices the network carries traffic on (through
// its tunlink for a tunnel, its USB bus for a native modem) and, for an
// enabled modem whose data device cannot be found, that it is unresolved.
// Admission refuses on uplink and on unknown; a claim already safe is never
// withdrawn on this answer (routing.kernel_way_out decides that). Run via
// tests/run.sh.

'use strict';

import { cursor } from 'uci';
const RT = require('burrow.routing');

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}

// One configuration: the network `x` under test with `sec`, beside a LAN, a
// WAN and the zones; `extra` adds sections.
function config(sec, extra, zones) {
	let network = {
		lan: { '.type': 'interface', proto: 'static', device: 'br-lan' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
		wan6: { '.type': 'interface', proto: 'dhcpv6', device: 'eth1' },
		x: { '.type': 'interface', ...sec }
	};
	for (let k, v in (extra || {}))
		network[k] = v;
	global.MOCK_UCI = { network: network, dhcp: {}, firewall: zones || {
		zl: { '.type': 'zone', name: 'lan', network: [ 'lan', 'x' ] },
		zw: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan', 'wan6' ] }
	} };
	return cursor();
}
const NOZONE = { zl: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
	zw: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan', 'wan6' ] } };
const RULE_LAN = { '.type': 'rule', in: 'lan', lookup: '1234', priority: '100' };
const DEF1234 = { '.type': 'route', interface: 'x', target: '0.0.0.0/0', gateway: '192.168.3.254', table: '1234' };

// [ label, x, extra, zones, dump entry for x, state, words in why, devs, unresolved ]
for (let c in [
	// static
	[ 'a static LAN', { proto: 'static', device: 'br-guest' }, null, null, null, 'not_uplink', [], [ 'br-guest' ] ],
	[ 'a static network with an IPv6 gateway in a zone that does not masquerade',
		{ proto: 'static', device: 'eth1', ip6addr: '2001:db8:1::5/64', ip6gw: '2001:db8:1::1' }, null,
		{ zi: { '.type': 'zone', name: 'inside', network: [ 'x' ] } }, null, 'uplink', [ 'gateway' ], [ 'eth1' ] ],
	[ 'a static network with an IPv4 gateway', { proto: 'static', device: 'eth9', gateway: '10.0.0.1' }, null, null,
		null, 'uplink', [ 'gateway' ] ],
	[ 'a static network in a masquerading zone', { proto: 'static', device: 'eth9' }, null,
		{ zw: { '.type': 'zone', name: 'up', masq: '1', network: [ 'x' ] } }, null, 'uplink', [ 'uplink zone' ] ],
	[ 'a static network in a zone that masquerades IPv6 only', { proto: 'static', device: 'eth9' }, null,
		{ zw: { '.type': 'zone', name: 'up6', masq6: '1', network: [ 'x' ] } }, null, 'uplink', [ 'uplink zone' ] ],
	[ 'a static network in a zone named wan6', { proto: 'static', device: 'eth9' }, null,
		{ zw: { '.type': 'zone', name: 'wan6', network: [ 'x' ] } }, null, 'uplink', [ 'uplink zone' ] ],
	[ 'a disabled DHCP WAN', { proto: 'dhcp', device: 'eth9', disabled: '1' }, null, null, null, 'not_uplink',
		[ 'disabled' ] ],
	[ 'a DHCP WAN that does not start by itself (auto 0) is still a way out', { proto: 'dhcp', device: 'eth9', auto: '0' },
		null, null, null, 'uplink', [ 'dhcp' ] ],
	// protocols
	[ 'a DHCP client', { proto: 'dhcp', device: 'eth9' }, null, null, null, 'uplink', [ 'dhcp' ], [ 'eth9' ] ],
	[ 'a DHCP client told not to take a default route', { proto: 'dhcp', device: 'eth9', defaultroute: '0' }, null,
		null, null, 'unknown', [ 'dhcp' ] ],
	[ 'a DHCPv6 client', { proto: 'dhcpv6', device: 'eth9' }, null, null, null, 'uplink', [ 'dhcpv6' ] ],
	[ 'a prefix-only DHCPv6 alias of a LAN', { proto: 'dhcpv6', device: '@lan', defaultroute: '0', peerdns: '0',
		reqaddress: 'none', reqprefix: 'auto' }, null, null, null, 'not_uplink', [ 'prefix' ] ],
	[ 'PPPoE', { proto: 'pppoe', device: 'wan' }, null, null, null, 'uplink', [ 'pppoe' ], [ 'wan' ] ],
	[ 'a native wwan modem on a bus sysfs does not have', { proto: 'wwan', bus: '9-9' }, null, null, null, 'uplink',
		[ 'wwan' ], [], true ],
	[ 'a disabled native wwan modem', { proto: 'wwan', bus: '9-9', disabled: '1' }, null, null, null,
		'not_uplink', [ 'disabled' ], [], false ],
	[ 'a QMI modem whose control device does not resolve', { proto: 'qmi', device: '/dev/cdc-wdm1' }, null, null, null,
		'uplink', [ 'qmi' ], [], true ],
	[ 'a serial 3G modem: PPP over its tty, no data device, nothing unresolved', { proto: '3g', device: '/dev/ttyUSB7' },
		null, null, null, 'uplink', [ '3g' ], [], false ],
	[ 'a serial 3G modem naming no device: nothing unresolved', { proto: '3g' }, null, null, null, 'uplink', [ '3g' ],
		[], false ],
	[ 'DS-Lite: carried by its tunlink, never an unresolved modem', { proto: 'dslite', tunlink: 'wan6',
		peeraddr: '2001:db8::af7' }, null, null, null, 'uplink', [ 'dslite' ], [ 'eth1' ], false ],
	[ 'batman-adv without a device', { proto: 'batadv', gw_mode: 'off' }, null, null, null, 'not_uplink', [],
		[], false ],
	[ 'a relay of two networks', { proto: 'relay', network: [ 'lan', 'wifi' ] }, null, null, null, 'not_uplink',
		[], [], false ],
	[ 'an unmanaged network on a device', { proto: 'none', device: 'eth9' }, null, null, null, 'unknown', [ 'none' ] ],
	[ 'a protocol nothing here knows', { proto: 'frobnicate', device: 'eth9' }, null, null, null, 'unknown',
		[ 'frobnicate' ] ],
	// configured routes
	[ 'a blackhole default in table 1234', { proto: 'static', device: 'br-guest' },
		{ r: { '.type': 'route', interface: 'x', target: '0.0.0.0/0', type: 'blackhole', table: '1234' } }, null, null,
		'not_uplink' ],
	[ 'a unicast default in table 1234 that no rule selects', { proto: 'static', device: 'br-guest' }, { r: DEF1234 },
		null, null, 'not_uplink' ],
	[ 'a unicast default in table 1234 that a rule selects for the LAN', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: RULE_LAN }, null, null, 'uplink', [ 'default' ] ],
	[ 'the same, the rule disabled', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, disabled: '1' } }, null, null, 'not_uplink' ],
	[ 'the same, only an IPv6 rule for an IPv4 route', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, '.type': 'rule6' } }, null, null, 'not_uplink' ],
	[ 'the same, a rule that selects everything but the network\'s own traffic (invert)',
		{ proto: 'static', device: 'br-guest' }, { r: DEF1234, rl: { '.type': 'rule', in: 'x', invert: '1',
			lookup: '1234', priority: '100' } }, null, null, 'uplink', [ 'default' ] ],
	[ 'the same, a rule for the network\'s own traffic only (its steering)', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { '.type': 'rule', in: 'x', lookup: '1234', priority: '20000' } }, null, null, 'not_uplink' ],
	[ 'the same, a rule on a mark: a selector not evaluated here proves nothing', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { '.type': 'rule', mark: '0x100/0xff00', lookup: '1234', priority: '100' } }, null, null,
		'unknown', [ 'not shown' ] ],
	[ 'the same, a rule without a priority (netifd numbers it ahead of main)', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { '.type': 'rule', in: 'lan', lookup: '1234' } }, null, null, 'uplink', [ 'default' ] ],
	[ 'the same, a rule after main (priority 40000)', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, priority: '40000' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'the same, a rule at main\'s own priority (32766)', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, priority: '32766' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'the same, a rule just ahead of main (32765)', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, priority: '32765' } }, null, null, 'uplink', [ 'default' ] ],
	[ 'a default in the kernel\'s default table, consulted only after main', { proto: 'static', device: 'br-guest' },
		{ r: { ...DEF1234, table: 'default' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a default in table 253, consulted only after main', { proto: 'static', device: 'br-guest' },
		{ r: { ...DEF1234, table: '253' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a default in the kernel\'s default table that a rule ahead of main selects', { proto: 'static',
		device: 'br-guest' }, { r: { ...DEF1234, table: 'default' }, rl: { ...RULE_LAN, lookup: 'default' } }, null,
		null, 'uplink', [ 'default' ] ],
	[ 'a default in the local table', { proto: 'static', device: 'br-guest' },
		{ r: { ...DEF1234, table: 'local' } }, null, null, 'uplink', [ 'default' ] ],
	[ 'a default in a table rt_tables does not name, looked up by that same name', { proto: 'static',
		device: 'br-guest' }, { r: { ...DEF1234, table: 'nowhere_policy' }, rl: { ...RULE_LAN, lookup: 'nowhere_policy' } },
		null, null, 'unknown', [ 'not shown' ] ],
	[ 'a default for one source prefix, then one for every source', { proto: 'static', device: 'br-guest' },
		{ a: { '.type': 'route', interface: 'x', target: '0.0.0.0/0', gateway: '192.168.3.254',
			source: '192.168.3.0/24' }, b: { '.type': 'route', interface: 'x', target: '0.0.0.0/0',
			gateway: '192.168.3.254' } }, null, null, 'uplink', [ 'default' ] ],
	[ 'live: a default for one source prefix, then one for every source', { proto: 'static', device: 'br-guest' },
		null, null, { interface: 'x', up: true, proto: 'static', l3_device: 'br-guest', route: [
			{ target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254', source: '192.168.3.0/24' },
			{ target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254', source: '0.0.0.0/0' } ] }, 'uplink', [ 'default' ] ],
	[ 'a disabled saved default route', { proto: 'static', device: 'br-guest' },
		{ r: { '.type': 'route', interface: 'x', target: '0.0.0.0/0', gateway: '192.168.3.254', disabled: '1' } }, null,
		null, 'not_uplink' ],
	[ 'a disabled saved IPv6 default route', { proto: 'static', device: 'br-guest' },
		{ r: { '.type': 'route6', interface: 'x', target: '::/0', gateway: 'fe80::1', disabled: '1' } }, null,
		null, 'not_uplink' ],
	[ 'a default route that only applies to one source prefix', { proto: 'static', device: 'br-guest' },
		{ r: { '.type': 'route6', interface: 'x', target: '::/0', gateway: 'fe80::1', source: '2001:db8:7::/48' } },
		null, null, 'unknown', [ 'not shown' ] ],
	// rules whose selectors are not evaluated here: never proof
	[ 'a rule with a src selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, src: '192.168.1.0/24' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a dest selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, dest: '198.51.100.0/24' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a out selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, out: 'wan' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a tos selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, tos: '16' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a uidrange selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, uidrange: '1000-2000' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a sport selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, sport: '1024-65535' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a dport selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, dport: '443' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a ipproto selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, ipproto: '6' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a suppress_prefixlength selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, suppress_prefixlength: '0' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule with a goto selector', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, goto: '30000' } }, null, null, 'unknown', [ 'not shown' ] ],
	[ 'a rule whose action is not a lookup', { proto: 'static', device: 'br-guest' },
		{ r: DEF1234, rl: { ...RULE_LAN, action: 'unreachable' } }, null, null, 'unknown', [ 'not shown' ] ],
	// netifd's answer
	[ 'live: a blackhole default in table 1234', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '0.0.0.0', type: 6, table: 1234 } ] }, 'not_uplink' ],
	[ 'live: a unicast default in table 1234 that nothing selects', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254', table: 1234 } ] }, 'not_uplink' ],
	[ 'live: a blackhole default in main', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '0.0.0.0', type: 6 } ] }, 'not_uplink' ],
	[ 'live: a unicast default in main', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254' } ] }, 'uplink', [ 'default' ] ],
	[ 'live: an IPv6 default in main, in netifd\'s shared route array', { proto: 'static', device: 'br-guest' }, null,
		null, { interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '::', mask: 0, nexthop: 'fe80::1', source: '::/0' } ] }, 'uplink', [ 'default' ] ],
	[ 'live: an IPv6 default in main, in a route6 array', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route6: [ { target: '::', mask: 0, nexthop: 'fe80::1' } ] }, 'uplink', [ 'default' ] ],
	[ 'live: an IPv6 default in table 1234 selected by an IPv4 rule only', { proto: 'static', device: 'br-guest' },
		{ rl: RULE_LAN }, null, { interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '::', mask: 0, nexthop: 'fe80::1', table: 1234, source: '::/0' } ] }, 'not_uplink' ],
	[ 'live: an IPv6 default in table 1234 selected by an IPv6 rule', { proto: 'static', device: 'br-guest' },
		{ rl: { ...RULE_LAN, '.type': 'rule6' } }, null, { interface: 'x', up: true, proto: 'static',
			l3_device: 'br-guest', route: [ { target: '::', mask: 0, nexthop: 'fe80::1', table: 1234, source: '::/0' } ] },
		'uplink', [ 'default' ] ],
	[ 'live: an IPv4 default in table 1234 selected by an IPv6 rule only', { proto: 'static', device: 'br-guest' },
		{ rl: { ...RULE_LAN, '.type': 'rule6' } }, null, { interface: 'x', up: true, proto: 'static',
			l3_device: 'br-guest', route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254', table: 1234,
				source: '0.0.0.0/0' } ] }, 'not_uplink' ],
	[ 'live: a default that only applies to one source prefix', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: true, proto: 'static', l3_device: 'br-guest',
			route: [ { target: '::', mask: 0, nexthop: 'fe80::1', source: '2001:db8:7::/48' } ] }, 'unknown',
		[ 'not shown' ] ],
	[ 'live: a default of a network that is down does not count', { proto: 'static', device: 'br-guest' }, null, null,
		{ interface: 'x', up: false, proto: 'static', route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.3.254' } ] },
		'not_uplink' ],
	[ 'live: a child netifd placed in the WAN zone (DS-Lite wan_4), with no section of its own', null, null, null,
		{ interface: 'x', up: true, proto: 'dslite', l3_device: 'ds-wan', data: { zone: 'wan' } }, 'uplink',
		[ 'uplink zone' ] ]
]) {
	let uci = config(c[1] || { proto: 'static' }, c[2], c[3]);
	if (c[1] == null)
		uci.delete('network', 'x');
	let r = RT.classify_net(uci, 'x', c[4]);
	let words = true;
	for (let w in (c[6] || []))
		if (index(r.why || '', w) < 0)
			words = false;
	ok(c[0] + ': ' + c[5], r.state == c[5] && words, r);
	if (c[7] != null)
		ok(c[0] + ': carried on ' + (length(c[7]) ? join(', ', c[7]) : 'no device'),
			sprintf('%J', r.devs) == sprintf('%J', c[7]), r);
	if (c[8] != null)
		ok(c[0] + ': ' + (c[8] ? 'unresolved' : 'nothing unresolved'), (r.unresolved != null) == c[8], r);
}

// A table named in rt_tables and its number are one table, on either side.
{
	const fs = require('fs');
	const RTT = getenv('BURROW_RT_TABLES');
	let saved = fs.readfile(RTT);
	fs.writefile(RTT, '1234\tpolicy_out\n');
	let uci = config({ proto: 'static', device: 'br-guest' }, { r: DEF1234,
		rl: { '.type': 'rule', in: 'lan', lookup: 'policy_out', priority: '100' } });
	let r = RT.classify_net(uci, 'x', null);
	ok('a rule that looks the table up by its name selects the numbered table', r.state == 'uplink', r);
	uci = config({ proto: 'static', device: 'br-guest' }, { r: { ...DEF1234, table: 'policy_out' }, rl: RULE_LAN });
	r = RT.classify_net(uci, 'x', null);
	ok('a rule that looks the table up by its number selects the named table', r.state == 'uplink', r);
	if (saved != null)
		fs.writefile(RTT, saved);
	else
		fs.unlink(RTT);
}

// A process tunnel's interface (proto none, marked) is a tunnel run on top
// of the uplinks: no uplink, never offered as a network to protect; a
// plain proto none network on a device is neither.
{
	let uci = config({ proto: 'none', device: 'pv_p', burrow_tunnel: 'process', addresses: [ '172.16.219.2/32' ] });
	let r = RT.classify_net(uci, 'x', { interface: 'x', up: true, proto: 'none', l3_device: 'pv_p' });
	ok('classify_net: a process tunnel\'s network is a tunnel run on top of the uplinks', r.state == 'not_uplink' &&
		index(r.why, 'tunnel') >= 0, r);
	// The networks the page offers to steer (detect's `networks`).
	let offered = (u) => RT.detect(u, { interface: 'pv_main', source_networks: [] }, false).networks;
	ok('the networks offered to protect: not a process tunnel\'s', index(offered(uci), 'x') < 0 &&
		index(offered(uci), 'lan') >= 0, offered(uci));
	uci = config({ proto: 'none', device: 'eth3' });
	r = RT.classify_net(uci, 'x', null);
	ok('classify_net: proto none that is not burrow\'s is not taken for a tunnel', r.state == 'unknown', r);
	ok('the networks offered to protect: and that one is', index(offered(uci), 'x') >= 0, offered(uci));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CLASSIFIER TESTS PASSED');
exit(fails ? 1 : 0);
