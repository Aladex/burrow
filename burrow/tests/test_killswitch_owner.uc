#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Who owns the kill switch and the IPv6 leak block of automatic routing.
//
// Each is one REJECT rule from the LAN zone to the WAN zone, stamped with the
// instance that wants it. Without the stamp they were global: an instance in
// automatic mode put them in, the next enforcement of a steered instance beside
// it took them away (it wants no such rule), and the automatic one's next
// enforcement put them back — whether the LAN had a kill switch depended on
// which instance had been enforced last.
//
// Covered here: the automatic + steered pair is stable under enforcement in
// any order; rules written before the stamp are taken over in place by the
// instance they protect, with no moment without them, and removed when no
// instance would take them; rules of an instance that no longer exists are
// removed, but never on a configuration that could not be read; deleting one
// instance leaves the other's kill switch alone.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';
import { unlink } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const RT = require('burrow.routing');
const C = require('burrow.common');
const A = require('burrow.apply');
const R = require('burrow.registration');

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
	ok(label, sprintf('%J', got) == sprintf('%J', want), sprintf('got %J, want %J', got, want));
}
function clone(v) {
	return json(sprintf('%J', v));
}

// A router with an instance in automatic mode (`main` on wga: kill switch,
// IPv6 blocked) and a steered one (`media` on wgb: the guest network through
// table tb, kill switch on). `extra` adds instances to the configuration.
function router(extra) {
	let burrow = {
		globals: { '.type': 'globals' },
		main: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'wga', auto_routing: '1',
			killswitch: '1', ipv6_mode: 'block' },
		media: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'wgb', auto_routing: '0',
			routing_table: 'tb', source_network: [ 'guest' ], killswitch: '1', ipv6_mode: 'block' }
	};
	for (let n, sec in (extra || {}))
		burrow[n] = sec;
	let net = {
		lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24' },
		wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
		guest: { '.type': 'interface', proto: 'static', ipaddr: '10.9.2.1/24' }
	};
	for (let n, sec in burrow) {
		if (sec.interface == null)
			continue;
		net[sec.interface] = { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow',
			addresses: [ '10.2.0.2/32' ] };
		net['peer_' + sec.interface] = { '.type': 'wireguard_' + sec.interface, interface: sec.interface,
			endpoint_host: '192.0.2.1', endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0', '::/0' ] };
	}
	global.MOCK_UCI = {
		burrow: burrow,
		network: net,
		firewall: {
			zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
			zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] },
			zguest: { '.type': 'zone', name: 'guest', network: [ 'guest' ] },
			ssh: { '.type': 'rule', name: 'Allow-SSH', src: 'wan', dest_port: '22', target: 'ACCEPT' }
		},
		dhcp: {}
	};
	return cursor();
}

function settings(name) {
	return C.load_settings(cursor(), name);
}
function enforce(name) {
	return RT.enforce(cursor(), settings(name));
}

// The automatic rules on the router: "<role>@<owner>", sorted.
function auto_rules() {
	let out = [];
	for (let n, sec in global.MOCK_UCI.firewall)
		if (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block')
			push(out, sec.burrow_role + '@' + (sec.burrow_iface || '-'));
	return sort(out);
}
// Whether LAN->WAN traffic is rejected (IPv4 and IPv6 rules), whoever owns it.
function lan_blocked() {
	let v4 = false, v6 = false;
	for (let n, sec in global.MOCK_UCI.firewall)
		if (sec['.type'] == 'rule' && sec.src == 'lan' && sec.dest == 'wan' && sec.target == 'REJECT') {
			if (sec.family == 'ipv6')
				v6 = true;
			else
				v4 = true;
		}
	return v4 && v6;
}
function steer_ks(iface) {
	let n = 0;
	for (let name, sec in global.MOCK_UCI.network)
		if (sec.burrow_role == 'steer_ks' && sec.burrow_iface == iface)
			n++;
	return n;
}
// Strip the instance stamp from the automatic rules, as versions before it
// wrote them.
function unstamp() {
	for (let n, sec in global.MOCK_UCI.firewall)
		if (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block')
			delete sec.burrow_iface;
}
function rule_names() {
	let out = [];
	for (let n, sec in global.MOCK_UCI.firewall)
		if (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block')
			push(out, n);
	return sort(out);
}

const OWN = [ 'ipv6block@wga', 'killswitch@wga' ];

// ── Automatic beside steered: stable in any order ────────────────────────
for (let seq in [ 'ab', 'ba', 'abab', 'baab', 'abba', 'bbaabb', 'aabbba' ]) {
	router();
	let flips = [], settled_changes = [];
	let seen_a = false;
	for (let i = 0; i < length(seq); i++) {
		let who = (substr(seq, i, 1) == 'a') ? 'main' : 'media';
		let before = clone(global.MOCK_UCI);
		let res = enforce(who);
		if (who == 'main')
			seen_a = true;
		if (seen_a && sprintf('%J', auto_rules()) != sprintf('%J', OWN))
			push(flips, sprintf('after %s: %J', substr(seq, 0, i + 1), auto_rules()));
		// Once both have run, nothing changes any more.
		if (index(substr(seq, 0, i), 'a') >= 0 && index(substr(seq, 0, i), 'b') >= 0 &&
		    (res.changed_firewall || res.changed_network))
			push(settled_changes, sprintf('step %d (%s)', i + 1, who));
	}
	ok(sprintf('order %s: once the automatic instance ran, its kill switch and IPv6 block stay, exactly once', seq),
		!length(flips), join('; ', flips));
	ok(sprintf('order %s: once both ran, enforcing either changes nothing', seq), !length(settled_changes),
		join('; ', settled_changes));
	ok(sprintf('order %s: the steered instance keeps its own kill switch', seq), steer_ks('wgb') > 0);
}
{
	router();
	enforce('media');
	eq('the steered instance alone puts no LAN-wide kill switch in', auto_rules(), []);
	enforce('main');
	let dm = RT.detect(cursor(), settings('main'), false), db = RT.detect(cursor(), settings('media'), false);
	ok('each instance reports its own kill switch', dm.killswitch && dm.ipv6_block && db.killswitch);
	let off = { ...settings('main'), killswitch: false, ipv6_mode: 'off' };
	RT.enforce(cursor(), off);
	eq('switching the automatic instance\'s off removes only its rules', auto_rules(), []);
	ok('and the steered one keeps its own', steer_ks('wgb') > 0);
	ok('and reports so', RT.detect(cursor(), settings('media'), false).killswitch &&
		!RT.detect(cursor(), off, false).killswitch);
}

// ── Two instances in automatic mode: one rule each ───────────────────────
{
	router({ second: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'wgc', auto_routing: '1',
		killswitch: '1', ipv6_mode: 'block' } });
	for (let n in [ 'main', 'second', 'media', 'main', 'second' ])
		enforce(n);
	eq('two automatic instances have a kill switch each', auto_rules(),
		[ 'ipv6block@wga', 'ipv6block@wgc', 'killswitch@wga', 'killswitch@wgc' ]);
	let res = enforce('second');
	ok('and neither takes the other\'s away', !res.changed_firewall);
}

// ── Rules written before the stamp ───────────────────────────────────────
{
	router();
	enforce('main');
	enforce('media');
	unstamp();
	let names = rule_names();
	let blocked_throughout = true;
	enforce('media');
	blocked_throughout = blocked_throughout && lan_blocked();
	eq('a steered instance leaves the automatic one\'s unstamped rules alone', auto_rules(),
		[ 'ipv6block@-', 'killswitch@-' ]);
	ok('the automatic instance counts them as its own before taking them over',
		RT.detect(cursor(), settings('main'), false).killswitch);
	let res = enforce('main');
	blocked_throughout = blocked_throughout && lan_blocked();
	eq('the automatic instance takes them over', auto_rules(), OWN);
	eq('in place: the same sections, none added or removed', rule_names(), names);
	ok('so the LAN was never without them', blocked_throughout);
	ok('and that is a change to commit', res.changed_firewall);
	res = enforce('media');
	ok('after which the steered instance changes nothing', !res.changed_firewall && auto_rules()[1] == OWN[1]);
}
{
	// Two unstamped kill switches (two old routers' worth): one is taken
	// over, the other has nobody left to take it.
	router();
	enforce('main');
	unstamp();
	let dup = clone(global.MOCK_UCI.firewall[rule_names()[1]]);
	global.MOCK_UCI.firewall.dupks = dup;
	enforce('main');
	eq('of two unstamped copies, one is taken over and the spare removed', auto_rules(), OWN);
}
{
	// Nobody would take them: the automatic instance was switched to steered
	// (or off) by hand, under a version without the stamp.
	router();
	enforce('main');
	unstamp();
	global.MOCK_UCI.burrow.main.auto_routing = '0';
	enforce('media');
	eq('unstamped rules no instance would take over are removed by any enforcement', auto_rules(), []);
}
{
	router();
	enforce('main');
	unstamp();
	global.MOCK_UCI.burrow.main.killswitch = '0';
	enforce('media');
	eq('an unstamped kill switch the automatic instance no longer wants goes; its IPv6 block stays',
		auto_rules(), [ 'ipv6block@-' ]);
	enforce('main');
	eq('until the automatic instance takes the IPv6 block over', auto_rules(), [ 'ipv6block@wga' ]);
}
{
	// The configuration as read does not show the instance being enforced:
	// nothing is removed for want of an owner.
	router();
	enforce('main');
	unstamp();
	let s = settings('media');
	global.MOCK_UCI.burrow.main.auto_routing = '0';
	delete global.MOCK_UCI.burrow.media;
	RT.enforce(cursor(), s);
	eq('with a configuration that does not show the instance itself, nothing is removed', auto_rules(),
		[ 'ipv6block@-', 'killswitch@-' ]);
}

// ── Owner means effectively automatic and on ─────────────────────────────
{
	// auto_routing set, but a route of its own: the core treats main as
	// manual, so it neither puts the rules in nor takes over loose ones.
	router();
	global.MOCK_UCI.network.userroute = { '.type': 'route', interface: 'wga', target: '10.99.0.0/16' };
	eq('an instance made manual by a route of its own is not automatic', RT.detect(cursor(), settings('main'), false).mode,
		'manual');
	enforce('main');
	eq('so its enforcement puts no LAN-wide kill switch in', auto_rules(), []);

	router();
	enforce('main');
	unstamp();
	global.MOCK_UCI.network.userroute = { '.type': 'route', interface: 'wga', target: '10.99.0.0/16' };
	enforce('media');
	eq('and unstamped rules it would not own are not kept for it', auto_rules(), []);

	router();
	enforce('main');
	unstamp();
	global.MOCK_UCI.burrow.main.enabled = '0';
	enforce('media');
	eq('nor for a disabled automatic instance', auto_rules(), []);
	router();
	global.MOCK_UCI.burrow.main.enabled = '0';
	enforce('main');
	eq('which puts none in either', auto_rules(), []);
}

// ── Rules of an instance that no longer exists ───────────────────────────
{
	router();
	enforce('main');
	let s = settings('media');
	delete global.MOCK_UCI.burrow.main;
	RT.enforce(cursor(), s);
	eq('the rules of an instance removed from the configuration are removed', auto_rules(), []);

	router();
	enforce('main');
	delete global.MOCK_UCI.burrow.main;
	delete global.MOCK_UCI.burrow.media;
	RT.enforce(cursor(), s);
	eq('but not on a configuration that does not show the instance being enforced', auto_rules(), OWN);
}

// ── Deleting an instance ─────────────────────────────────────────────────
{
	router({ second: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'wgc', auto_routing: '1',
		killswitch: '1', ipv6_mode: 'block' } });
	for (let n in [ 'main', 'media', 'second' ])
		enforce(n);
	let d = A.delete_instance(cursor(), 'media');
	ok('deleting the steered instance succeeds', d.deleted == 'media', sprintf('%J', d));
	eq('and leaves the automatic instances\' kill switches alone', auto_rules(),
		[ 'ipv6block@wga', 'ipv6block@wgc', 'killswitch@wga', 'killswitch@wgc' ]);
	ok('while its own is gone', steer_ks('wgb') == 0);
	d = A.delete_instance(cursor(), 'second');
	ok('deleting one automatic instance succeeds', d.deleted == 'second', sprintf('%J', d));
	eq('and takes only its own rules', auto_rules(), OWN);
	ok('so the LAN is still blocked outside the tunnel', lan_blocked());
	let res = enforce('main');
	ok('and the remaining instance has nothing to restore', !res.changed_firewall);
}
{
	router();
	enforce('main');
	enforce('media');
	let d = A.delete_instance(cursor(), 'main');
	ok('deleting the automatic main succeeds', d.deleted == 'main', sprintf('%J', d));
	eq('and removes its kill switch and IPv6 block', auto_rules(), []);
	ok('but not the steered instance\'s kill switch', steer_ks('wgb') > 0);
}

unlink(R.STORE);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL KILL SWITCH OWNERSHIP TESTS PASSED');
exit(fails ? 1 : 0);
