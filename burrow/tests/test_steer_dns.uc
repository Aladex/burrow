#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// DNS of networks steered through a WireGuard instance. The resolver override
// on the tunnel interface cannot carry a client's query: the client asks the
// router, and the router's own lookup uses the main table. An active instance
// with a DNS variant therefore owns a stamped fw4 include whose NAT chain runs
// after fw4's dstnat chain. Its rules are bound to each steered network's
// device, never to a whole zone shared with other networks.
//
// The include redirects new IPv4 UDP/TCP DNS flows to the first provider
// resolver. IPv6 follows the same path only when this server forwards IPv6;
// otherwise only DNS addressed to the router itself is rejected, so the client
// falls back to IPv4 immediately. A user's earlier DNAT remains authoritative.
// Switching DNS off, changing mode or networks, disabling or removing the
// instance, and removing the package take the include and its payload away.

'use strict';

global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';
import { readfile, writefile, stat, unlink } from 'fs';

const RT = require('burrow.routing');
const C = require('burrow.common');
const STATE = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function eq(label, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	ok(label, g == w, 'got ' + g + ', want ' + w);
}

function payload_path(iface) {
	return STATE + '/steer-dns/' + iface + '.nft';
}
function payload(iface) {
	return readfile(payload_path(iface)) || '';
}
function includes(iface) {
	let out = [];
	for (let k, sec in global.MOCK_UCI.firewall)
		if (sec['.type'] == 'include' && sec.burrow_role == 'steer_dns' &&
		    (iface == null || sec.burrow_iface == iface))
			push(out, sec);
	return out;
}
function include_value(iface, opt) {
	let inc = includes(iface);
	return length(inc) ? inc[0][opt] : null;
}
function settings(name, iface, nets, over) {
	let s = { name: name, interface: iface, routing_table: '101', auto_routing: false,
		enabled: true, killswitch: false, ipv6_mode: 'block', vpn_dns: 'standard',
		dns_servers: { v4: [ '10.64.0.1', '10.64.0.2' ], v6: [ 'fd64::1', 'fd64::2' ] },
		source_networks: nets };
	for (let k in (over || {}))
		s[k] = over[k];
	return s;
}
function instance(name, iface, nets, over) {
	let s = { '.type': 'instance', interface: iface, enabled: '1', auto_routing: '0',
		routing_table: '101', source_network: nets, ipv6_mode: 'block', vpn_dns: 'standard' };
	for (let k in (over || {}))
		s[k] = over[k];
	return s;
}
function tunnel(iface, v6) {
	return { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: KEY,
		addresses: [ '10.2.0.2/32' ], burrow_ipv6: v6 ? '1' : '0' };
}
function peer(iface) {
	return { '.type': 'wireguard_' + iface, interface: iface, endpoint_host: '192.0.2.1',
		endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0', '::/0' ] };
}

// Both client networks share the ordinary lan zone with the unsteered LAN.
// Their devices are what scopes the DNS rules. No DNS-specific UCI setting is
// seeded: the first enforcement is also the upgrade path from an existing
// instance.
function router(two) {
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals' },
			main: instance('main', 'wga', [ 'guest' ]) },
		network: {
			lan: { '.type': 'interface', proto: 'static', device: 'br-lan', ipaddr: '192.168.1.1/24' },
			wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
			guest: { '.type': 'interface', proto: 'static', device: 'br-guest', ipaddr: '10.9.2.1/24' },
			iot: { '.type': 'interface', proto: 'static', device: 'br-iot', ipaddr: '10.9.3.1/24' },
			wga: tunnel('wga', false), peer_wga: peer('wga')
		},
		firewall: {
			zlan: { '.type': 'zone', name: 'lan', network: [ 'lan', 'guest', 'iot' ] },
			zwan: { '.type': 'zone', name: 'wan', network: [ 'wan' ], masq: '1' }
		},
		dhcp: {}
	};
	if (two) {
		global.MOCK_UCI.burrow.second = instance('second', 'wgb', [ 'iot' ]);
		global.MOCK_UCI.network.wgb = tunnel('wgb', false);
		global.MOCK_UCI.network.peer_wgb = peer('wgb');
	}
	return cursor();
}
function enforce(s) {
	return RT.enforce(cursor(), s);
}
function main_settings(over) {
	return settings('main', 'wga', [ 'guest' ], over);
}
function v4_rule(dev, resolver) {
	return 'iifname "' + dev + '" meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to ' + resolver;
}
function v6_rule(dev, resolver) {
	return 'iifname "' + dev + '" meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 dnat ip6 to ' + resolver;
}
function v6_link_local_refusal(dev) {
	return 'iifname "' + dev + '" meta nfproto ipv6 ip6 saddr fe80::/10 fib daddr type local ' +
		'meta l4proto { tcp, udp } th dport 53 reject with icmpx type admin-prohibited';
}
function v6_refusal(dev) {
	return 'iifname "' + dev + '" meta nfproto ipv6 fib daddr type local meta l4proto { tcp, udp } th dport 53 ' +
		'reject with icmpx type admin-prohibited';
}

// Existing steered configuration, with no migration and no peer-independent
// tunnel state to consult: the next enforcement installs the redirect.
{
	router(false);
	let s = main_settings();
	let r = enforce(s);
	let inc = includes('wga');
	let text = payload('wga');
	eq('upgrade: one stamped include for the instance', length(inc), 1);
	ok('upgrade: the include is nftables appended inside fw4', length(inc) == 1 &&
		inc[0].type == 'nftables' && inc[0].position == 'table-append' &&
		inc[0].path == payload_path('wga'), inc);
	ok('upgrade: ownership names the instance and role', length(inc) == 1 &&
		inc[0].burrow_managed == '1' && inc[0].burrow_iface == 'wga', inc);
	ok('the change is reported so fw4 is reloaded', r.changed_firewall === true, r);
	ok('the NAT base chain runs after fw4 dstnat',
		index(text, 'type nat hook prerouting priority dstnat + 5; policy accept;') >= 0, text);
	ok('an input chain guards flows older than the redirect',
		index(text, 'chain burrow_steer_dns_in_wga {') >= 0 &&
		index(text, 'type filter hook input priority filter - 5; policy accept;') >= 0, text);
	ok('a user DNAT to the router remains accepted', index(text,
		'iifname "br-guest" meta l4proto { tcp, udp } th dport 53 ct status dnat accept') >= 0, text);
	ok('a user-handled flow keeps its conntrack mark', index(text,
		'iifname "br-guest" meta l4proto { tcp, udp } th dport 53 ct mark & 0x00004000 == 0x00004000 accept') >= 0 &&
		index(text, 'iifname "br-guest" meta l4proto { tcp, udp } th dport 53 ct state new ' +
			'ct mark set ct mark | 0x00004000 accept') >= 0, text);
	ok('an older unmarked router-bound flow is refused', index(text,
		'iifname "br-guest" udp dport 53 reject with icmpx type admin-prohibited') >= 0, text);
	ok('an older TCP router-bound flow is reset', index(text,
		'iifname "br-guest" tcp dport 53 reject with tcp reset') >= 0, text);
	ok('IPv4 UDP and TCP DNS go to the first resolver', index(text, v4_rule('br-guest', '10.64.0.1')) >= 0, text);
	ok('only the first resolver is used', index(text, '10.64.0.2') < 0 && index(text, 'fd64::2') < 0, text);
	ok('without IPv6 through the tunnel, local IPv6 DNS is refused',
		index(text, v6_refusal('br-guest')) >= 0 && index(text, 'dnat ip6') < 0, text);
	ok('an unsteered network sharing the zone is not matched', index(text, 'br-lan') < 0, text);
	ok('the process-tunnel guard table is not used', index(text, 'table inet burrow') < 0, text);
	eq('the existing interface resolver override remains intact', global.MOCK_UCI.network.wga.dns,
		[ '10.64.0.1', '10.64.0.2', 'fd64::1', 'fd64::2' ]);

	let before = text;
	r = enforce(s);
	ok('a second enforcement is quiet', r.changed_firewall !== true && payload('wga') == before, r);

	s.source_networks = [ 'iot' ];
	r = enforce(s);
	text = payload('wga');
	ok('removing a network removes only its rules', index(text, 'br-guest') < 0 &&
		index(text, v4_rule('br-iot', '10.64.0.1')) >= 0 && r.changed_firewall === true, text);

	s.vpn_dns = 'off';
	r = enforce(s);
	eq('VPN DNS off removes the include', length(includes('wga')), 0);
	ok('VPN DNS off removes the payload but keeps steering', stat(payload_path('wga')) == null &&
		length(filter(values(global.MOCK_UCI.network), (x) => x.burrow_role == 'steer_lookup')) == 1, r);

	s.vpn_dns = 'standard';
	enforce(s);
	s.auto_routing = true;
	enforce(s);
	ok('automatic routing has no steered redirect', length(includes('wga')) == 0 &&
		stat(payload_path('wga')) == null);

	s.auto_routing = false;
	s.enabled = false;
	enforce(s);
	ok('a disabled instance leaves no redirect', length(includes('wga')) == 0 &&
		stat(payload_path('wga')) == null);

	s.enabled = true;
	enforce(s);
	global.MOCK_UCI.network.user_route = { '.type': 'route', interface: 'wga', target: '0.0.0.0/0' };
	enforce(s);
	ok('manual routing leaves no managed redirect', length(includes('wga')) == 0 &&
		stat(payload_path('wga')) == null && global.MOCK_UCI.network.user_route.target == '0.0.0.0/0');
}

// A resolver and a server that carries IPv6: both families use the tunnel.
// Losing either condition changes IPv6 to a local-only refusal; IPv4 stays.
{
	router(false);
	global.MOCK_UCI.network.wga.burrow_ipv6 = '1';
	let s = main_settings({ ipv6_mode: 'auto' });
	enforce(s);
	let text = payload('wga');
	ok('IPv6 DNS follows an IPv6-capable tunnel', index(text, v6_rule('br-guest', 'fd64::1')) >= 0 &&
		index(text, v6_refusal('br-guest')) < 0, text);
	ok('link-local-source DNS to the router is refused before remote IPv6 DNAT',
		index(text, v6_link_local_refusal('br-guest')) >= 0 &&
		index(text, v6_link_local_refusal('br-guest')) < index(text, v6_rule('br-guest', 'fd64::1')), text);
	writefile(STATE + '/steer-dns-wga6.nft', text);

	global.MOCK_UCI.network.wga.burrow_ipv6 = '0';
	enforce(s);
	text = payload('wga');
	ok('a server without IPv6 refuses local DNS instead of redirecting it',
		index(text, 'dnat ip6') < 0 && index(text, v6_refusal('br-guest')) >= 0 &&
		index(text, v4_rule('br-guest', '10.64.0.1')) >= 0, text);

	global.MOCK_UCI.network.wga.burrow_ipv6 = '1';
	s.dns_servers.v6 = [];
	enforce(s);
	ok('a missing IPv6 resolver also refuses only local DNS', index(payload('wga'), v6_refusal('br-guest')) >= 0 &&
		index(payload('wga'), 'dnat ip6') < 0, payload('wga'));

	s.dns_servers.v6 = [ 'fd64::1' ];
	s.ipv6_mode = 'off';
	enforce(s);
	ok('IPv6 routing off still prevents local DNS escaping through the WAN',
		index(payload('wga'), v6_refusal('br-guest')) >= 0 && index(payload('wga'), 'dnat ip6') < 0,
		payload('wga'));
}

// fw4's own dstnat chain handles every config redirect before this base chain,
// including a redirect added after burrow's include. Neither is edited.
{
	router(false);
	global.MOCK_UCI.firewall.first_dns = { '.type': 'redirect', src: 'lan', proto: 'udp',
		src_dport: '53', dest_ip: '192.0.2.53', dest_port: '53', target: 'DNAT', reflection: '0' };
	let s = main_settings();
	enforce(s);
	let first = sprintf('%J', global.MOCK_UCI.firewall.first_dns);
	global.MOCK_UCI.firewall.second_dns = { '.type': 'redirect', src: 'lan', proto: 'tcp',
		src_dport: '53', dest_ip: '192.0.2.54', dest_port: '53', target: 'DNAT', reflection: '0' };
	let second = sprintf('%J', global.MOCK_UCI.firewall.second_dns);
	enforce(s);
	ok('user redirects before and after the include are left byte for byte intact',
		sprintf('%J', global.MOCK_UCI.firewall.first_dns) == first &&
		sprintf('%J', global.MOCK_UCI.firewall.second_dns) == second);
	ok('their fw4 dstnat rules precede burrow regardless of section order',
		include_value('wga', 'position') == 'table-append' &&
		index(payload('wga'), 'priority dstnat + 5') >= 0, payload('wga'));
}

// Two instances steer different networks in one shared zone. Each payload
// contains only its owner's network and resolver; disabling one keeps the
// other. The package removal then takes both includes and payloads, but not a
// redirect belonging to the user.
{
	router(true);
	let a = settings('main', 'wga', [ 'guest' ]);
	let b = settings('second', 'wgb', [ 'iot' ], { dns_servers: { v4: [ '10.65.0.1' ], v6: [] } });
	enforce(a);
	enforce(b);
	let pa = payload('wga'), pb = payload('wgb');
	ok('two instances: the first covers only its own network', index(pa, 'br-guest') >= 0 &&
		index(pa, 'br-iot') < 0 && index(pa, '10.65.0.1') < 0, pa);
	ok('two instances: the second covers only its own network', index(pb, 'br-iot') >= 0 &&
		index(pb, 'br-guest') < 0 && index(pb, '10.64.0.1') < 0, pb);
	eq('two instances: each include names its owner',
		[ include_value('wga', 'burrow_iface'), include_value('wgb', 'burrow_iface') ], [ 'wga', 'wgb' ]);

	a.enabled = false;
	enforce(a);
	ok('disabling one instance preserves the other instance\'s DNS redirect',
		length(includes('wga')) == 0 && stat(payload_path('wga')) == null &&
		length(includes('wgb')) == 1 && payload('wgb') == pb);

	a.enabled = true;
	enforce(a);
	global.MOCK_UCI.firewall.keep_dns = { '.type': 'redirect', src: 'lan', proto: 'udp',
		src_dport: '53', dest_ip: '192.0.2.55', target: 'DNAT' };
	let removal = RT.uninstall(cursor());
	eq('package removal takes every steered DNS include', length(includes()), 0);
	ok('package removal takes both payloads', stat(payload_path('wga')) == null &&
		stat(payload_path('wgb')) == null, removal);
	ok('package removal leaves the user\'s redirect', global.MOCK_UCI.firewall.keep_dns.dest_ip == '192.0.2.55' &&
		global.MOCK_UCI.firewall.keep_dns.burrow_managed == null, global.MOCK_UCI.firewall.keep_dns);
}

// A standalone Wi-Fi network can have no device in network UCI: netifd learns
// its actual L3 device from the wireless configuration. Use that runtime name
// while the network is up, and the configured name as the down-network fallback.
{
	let dump = STATE + '/ubus-netifd-dump.json';
	router(false);
	delete global.MOCK_UCI.network.guest.device;
	writefile(dump, sprintf('%J', { interface: [
		{ interface: 'guest', up: true, proto: 'static', l3_device: 'phy0-ap1', device: 'phy0-ap1' }
	] }));
	let r = enforce(main_settings());
	ok('a runtime Wi-Fi L3 device is protected without a network UCI device',
		length(includes('wga')) == 1 && index(payload('wga'), v4_rule('phy0-ap1', '10.64.0.1')) >= 0 &&
		index(payload('wga'), v6_refusal('phy0-ap1')) >= 0, [ r, payload('wga') ]);
	unlink(dump);

	router(false);
	writefile(dump, sprintf('%J', { interface: [
		{ interface: 'guest', up: false, proto: 'static', l3_device: 'phy0-ap1', device: 'phy0-ap1' }
	] }));
	enforce(main_settings());
	ok('a down network falls back to its configured device', index(payload('wga'), v4_rule('br-guest', '10.64.0.1')) >= 0 &&
		index(payload('wga'), 'phy0-ap1') < 0, payload('wga'));
	unlink(dump);
}

// Invalid or wrong-family resolver data is never copied into nft syntax. A
// valid non-canonical address is rendered in canonical form.
{
	router(false);
	let s = main_settings({ dns_servers: { v4: [ 'not-an-ip' ], v6: [ '10.64.0.1' ] } });
	enforce(s);
	ok('invalid and wrong-family resolvers produce no payload', length(includes('wga')) == 0 &&
		stat(payload_path('wga')) == null, payload('wga'));

	router(false);
	global.MOCK_UCI.network.wga.burrow_ipv6 = '1';
	s = main_settings({ ipv6_mode: 'auto',
		dns_servers: { v4: [ '10.64.0.1' ], v6: [ 'FD64:0:0:0:0:0:0:1' ] } });
	enforce(s);
	ok('a resolver is canonicalized before rendering', index(payload('wga'), v6_rule('br-guest', 'fd64::1')) >= 0 &&
		index(payload('wga'), 'FD64:0:0:0:0:0:0:1') < 0, payload('wga'));
}

// No resolver, no usable device, or a process tunnel: no WireGuard redirect is
// invented. A network without a device is named instead of widening the match
// to its whole zone.
{
	router(false);
	let s = main_settings({ dns_servers: null });
	enforce(s);
	ok('no known resolver means no redirect', length(includes('wga')) == 0 && stat(payload_path('wga')) == null);

	delete global.MOCK_UCI.network.guest.device;
	s = main_settings();
	let r = enforce(s);
	ok('a network without one device is not matched by its shared zone', length(includes('wga')) == 0 &&
		length(filter(r.notes, (n) => index(n, 'guest') >= 0 && index(n, 'DNS') >= 0)) == 1, r.notes);

	global.MOCK_UCI.network.guest.device = 'br-guest';
	global.MOCK_UCI.burrow.main.tunnel = 'process';
	global.MOCK_UCI.network.wga = { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' };
	enforce(s);
	ok('a process tunnel gets no WireGuard include', length(includes('wga')) == 0 &&
		stat(payload_path('wga')) == null);
}

// A payload write that fails does not install an include pointing at an absent
// or partially written file. An existing payload remains atomic and unchanged.
{
	router(false);
	let real_write = C.atomic_write;
	C.atomic_write = function(path, data, perm) {
		return (path == payload_path('wga')) ? false : real_write(path, data, perm);
	};
	let s = main_settings();
	let r = enforce(s);
	C.atomic_write = real_write;
	ok('a refused payload write is reported and installs no include', length(includes('wga')) == 0 &&
		stat(payload_path('wga')) == null &&
		length(filter(r.notes, (n) => index(n, 'DNS') >= 0 && index(n, 'write') >= 0)) == 1, r.notes);

	enforce(s);
	let before = payload('wga');
	C.atomic_write = function(path, data, perm) {
		return (path == payload_path('wga')) ? false : real_write(path, data, perm);
	};
	s.dns_servers.v4 = [ '10.66.0.1' ];
	r = enforce(s);
	C.atomic_write = real_write;
	ok('a refused update keeps the previous complete payload and include', payload('wga') == before &&
		length(includes('wga')) == 1 && r.changed_firewall !== true, r);
}

if (fails) {
	printf('\n%d FAILED\n', fails);
	exit(1);
}
print('\nALL TESTS PASSED\n');
