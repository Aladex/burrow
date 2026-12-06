#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The one shape a process-tunnel instance is supported in: managed steered
// routing of its source networks through a table of its own, with the kill
// switch on, IPv6 blocked, a DNS variant of the provider's, and nothing of
// the user's own on the interface (no manual routes or rules, no
// nohostroute). The kill switch and the IPv6 block are forced whatever the
// configuration says: by load_settings for a process tunnel's interface, and
// when the instance is fitted to a process provider. A WireGuard instance is
// untouched by any of it. Run via tests/run.sh.

'use strict';

import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
const T = require('burrow.tunnel');
const I = require('burrow.instance');
const _common = require('burrow.common');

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

const PROC = loadfile(HERE + '/fixtures/fake_process_provider.uc')();
const CAPS = PROC.capabilities;
const DNS = CAPS.dns[0].id;

function base_burrow(over) {
	let main = { '.type': 'instance', interface: 'pv_main', enabled: '1', auto_routing: '0',
		source_network: [ 'guest' ], routing_table: 'pv_main', killswitch: '1', ipv6_mode: 'block', vpn_dns: DNS };
	for (let k, v in (over || {}))
		if (v == null)
			delete main[k];
		else
			main[k] = v;
	return { main: main };
}
function config(burrow, network) {
	global.MOCK_UCI = { burrow: burrow, network: network || {
		pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', addresses: [ '172.16.219.2/32' ] },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest', ipaddr: '192.168.3.1/24' }
	}, firewall: {}, dhcp: {} };
	return cursor();
}
function problems(uci, name) {
	return T.validate_profile(uci, _common.load_settings(uci, name || 'main'), CAPS);
}
function has(list, word) {
	for (let p in list)
		if (index(p, word) >= 0)
			return true;
	return false;
}

// ── the profile ──────────────────────────────────────────────────────────
{
	let uci = config(base_burrow());
	let p = problems(uci);
	ok('the supported shape has no problem', length(p) == 0, p);
	// VPN DNS off means on a process tunnel what it means on WireGuard:
	// burrow does not touch DNS.
	for (let v in [ 'off', null ]) {
		p = problems(config(base_burrow({ vpn_dns: v })));
		ok('VPN DNS ' + (v || 'unset') + ': no problem either', length(p) == 0, p);
	}
}
for (let c in [
	[ 'automatic routing', { auto_routing: '1' }, 'automatic routing' ],
	[ 'no source network', { source_network: null }, 'source network' ],
	[ 'no routing table', { routing_table: null }, 'routing table' ],
	[ 'a DNS variant the provider does not declare', { vpn_dns: 'nosuch' }, 'DNS' ]
]) {
	let uci = config(base_burrow(c[1]));
	let p = problems(uci);
	ok(c[0] + ': refused, saying so', length(p) > 0 && has(p, c[2]), p);
}
{
	let b = base_burrow();
	b.other = { '.type': 'instance', interface: 'pv_other', routing_table: 'pv_main' };
	let p = problems(config(b));
	ok('a routing table another instance uses: refused', has(p, 'routing table') && has(p, 'other'), p);
}
// The table is compared by what it is, not how it is spelled: a name and
// its number in rt_tables are one table. And the router's own tables are no
// table of the instance's own.
{
	const RTT = getenv('BURROW_RT_TABLES');
	const fs = require('fs');
	let saved = fs.readfile(RTT);
	fs.writefile(RTT, '255\tlocal\n254\tmain\n253\tdefault\n0\tunspec\n100\tpv_main # burrow_managed\n' +
		'101\tpv_two # burrow_managed\n');
	let b = base_burrow();
	b.other = { '.type': 'instance', interface: 'pv_other', routing_table: '100' };
	let p = problems(config(b));
	ok('a table another instance names by its number: refused, naming it', has(p, 'routing table') && has(p, 'other'), p);
	b = base_burrow({ routing_table: '101' });
	b.other = { '.type': 'instance', interface: 'pv_other', routing_table: 'pv_two' };
	p = problems(config(b));
	ok('a number another instance names by its name: refused', has(p, 'other'), p);
	b = base_burrow();
	b.other = { '.type': 'instance', interface: 'pv_other', routing_table: 'pv_two' };
	p = problems(config(b));
	ok('a different table under its own name: no problem', length(p) == 0, p);
	for (let t in [ 'main', 'local', 'default', 'unspec', '0', '253', '254', '255' ]) {
		p = problems(config(base_burrow({ routing_table: t })));
		ok(sprintf('the router\'s own table %s: refused', t), has(p, 'routing table') && has(p, 'router'), p);
	}
	fs.writefile(RTT, '');
	p = problems(config(base_burrow({ routing_table: 'main' })));
	ok('main is the router\'s own table even when rt_tables does not list it', has(p, 'router'), p);
	p = problems(config(base_burrow({ routing_table: '254' })));
	ok('and so is its number', has(p, 'router'), p);
	if (saved != null)
		fs.writefile(RTT, saved);
	else
		fs.unlink(RTT);
}
{
	let net = {
		pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow', nohostroute: '1' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest' }
	};
	let p = problems(config(base_burrow(), net));
	ok('nohostroute on the interface: refused', has(p, 'nohostroute'), p);
}
{
	let net = {
		pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process', vpn_type: 'burrow' },
		guest: { '.type': 'interface', proto: 'static', device: 'br-guest' },
		myroute: { '.type': 'route', interface: 'pv_main', target: '10.9.0.0/16' }
	};
	let p = problems(config(base_burrow(), net));
	ok('a route of the user\'s on the interface (manual routing): refused', has(p, 'manual'), p);
}
// The forced values pass even when the configuration says otherwise...
{
	let p = problems(config(base_burrow({ killswitch: '0', ipv6_mode: 'auto' })));
	ok('the kill switch and the IPv6 block are not the user\'s to turn off: still the profile', length(p) == 0, p);
}
// ...but the profile still checks them, should anything hand it others.
{
	let uci = config(base_burrow());
	let s = _common.load_settings(uci, 'main');
	s.killswitch = false;
	ok('settings without the kill switch: refused', has(T.validate_profile(uci, s, CAPS), 'kill switch'));
	s = _common.load_settings(uci, 'main');
	s.ipv6_mode = 'auto';
	ok('settings without the IPv6 block: refused', has(T.validate_profile(uci, s, CAPS), 'IPv6'));
}

// ── forced values ────────────────────────────────────────────────────────
{
	let uci = config(base_burrow({ killswitch: '0', ipv6_mode: 'auto' }));
	let s = _common.load_settings(uci, 'main');
	ok('load_settings forces the kill switch on for a process interface', s.killswitch === true);
	ok('and the IPv6 block', s.ipv6_mode == 'block');
	ok('and leaves the configuration as it is', uci.get('burrow', 'main', 'killswitch') == '0' &&
		uci.get('burrow', 'main', 'ipv6_mode') == 'auto');
}
{
	let uci = config(base_burrow({ killswitch: '0', ipv6_mode: 'auto', interface: 'wg0' }), {
		wg0: { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow' } });
	let s = _common.load_settings(uci, 'main');
	ok('a WireGuard instance keeps its own kill switch and IPv6 mode', s.killswitch === false && s.ipv6_mode == 'auto',
		[ s.killswitch, s.ipv6_mode ]);
}
// A draft has no interface yet: fitting it to a process provider forces them.
{
	let uci = config(base_burrow({ killswitch: '0', ipv6_mode: 'off', interface: 'pv_draft' }), {});
	let s = _common.load_settings(uci, 'main');
	ok('without an interface, load_settings cannot tell', s.killswitch === false);
	let f = I.fit(s, PROC);
	ok('fitting it to a process provider forces the kill switch and the IPv6 block', f.ok && f.s.killswitch === true &&
		f.s.ipv6_mode == 'block', f);
	let wg = loadfile(HERE + '/fixtures/fake_provider.uc')();
	let s2 = _common.load_settings(uci, 'main');
	let f2 = I.fit(s2, wg);
	ok('fitting it to a WireGuard provider does not', f2.ok && f2.s.killswitch === false && f2.s.ipv6_mode == 'off',
		f2);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROCESS PROFILE TESTS PASSED');
exit(fails ? 1 : 0);
