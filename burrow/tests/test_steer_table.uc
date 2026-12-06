#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// A steered instance whose routing table changes: its steering rules follow.
//
// Apply writes the new table on the interface (ip4table, ip6table), so netifd
// moves the tunnel's routes there. A steering rule left on the old table then
// sends the steered networks into a table with no route: with the kill switch
// off they fall through to the main table and leave by the WAN while the
// tunnel shows connected; with it on they are cut off. So after the change
// each steered network has exactly one stamped lookup rule, into the new table,
// and nothing stamped names the old one; the kill switch and the IPv6 rules
// stay as they were.

'use strict';

global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

const RT = require('burrow.routing');
const C = require('burrow.common');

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

// A router with one steered WireGuard instance, `media` on wgb: the guest
// network (and, when `two`, the iot network too) through table tb. With `v6`
// IPv6 goes through the tunnel as well (mode 'auto' on a server that forwards
// it), so there is an IPv6 lookup rule beside the IPv4 one.
function router(ks, two, v6) {
	global.MOCK_UCI = {
		burrow: { globals: { '.type': 'globals' },
			media: { '.type': 'instance', provider: 'local', enabled: '1', interface: 'wgb', auto_routing: '0',
				routing_table: 'tb', source_network: two ? [ 'guest', 'iot' ] : [ 'guest' ], killswitch: ks,
				ipv6_mode: v6 ? 'auto' : 'block' } },
		network: { lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24' },
			wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
			guest: { '.type': 'interface', proto: 'static', ipaddr: '10.9.2.1/24' },
			iot: { '.type': 'interface', proto: 'static', ipaddr: '10.9.3.1/24' },
			wgb: { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', addresses: [ '10.2.0.2/32' ],
				burrow_ipv6: v6 ? '1' : '0' },
			peer_wgb: { '.type': 'wireguard_wgb', interface: 'wgb', endpoint_host: '192.0.2.1', endpoint_port: '51820',
				allowed_ips: [ '0.0.0.0/0', '::/0' ] } },
		firewall: { zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
			zwan: { '.type': 'zone', name: 'wan', masq: '1', network: [ 'wan' ] },
			zguest: { '.type': 'zone', name: 'guest', network: [ 'guest', 'iot' ] } },
		dhcp: {}
	};
}
function enforce() {
	return RT.enforce(cursor(), C.load_settings(cursor(), 'media'));
}
// The stamped rules of the instance, as `<type> in=<net> <lookup <t>|action> prio=<p> role=<r>`.
function rules() {
	let out = [];
	for (let n, sec in global.MOCK_UCI.network)
		if ((sec['.type'] == 'rule' || sec['.type'] == 'rule6') && sec.burrow_iface == 'wgb')
			push(out, sprintf('%s in=%s %s prio=%s role=%s', sec['.type'], sec['in'],
				sec.lookup ? 'lookup ' + sec.lookup : sec.action, sec.priority, sec.burrow_role));
	return sort(out);
}
function lookups(rs, net, type) {
	return filter(rs, (r) => index(r, (type || 'rule') + ' in=' + net + ' lookup ') == 0);
}

for (let ks in [ '0', '1' ]) {
	for (let two in [ false, true ]) {
		let tag = sprintf('kill switch %s, %s', (ks == '1') ? 'on' : 'off', two ? 'two networks' : 'one network');
		router(ks, two);
		enforce();
		let before = rules();
		ok(tag + ': steered into tb at first', length(lookups(before, 'guest')) == 1 &&
			index(lookups(before, 'guest')[0], 'lookup tb ') >= 0, sprintf('%J', before));
		global.MOCK_UCI.burrow.media.routing_table = 'tc';
		let r = enforce();
		let after = rules();
		for (let net in (two ? [ 'guest', 'iot' ] : [ 'guest' ])) {
			let l = lookups(after, net);
			ok(sprintf('%s: %s has one lookup rule after the change, into tc', tag, net),
				length(l) == 1 && index(l[0], 'lookup tc ') >= 0, sprintf('%J', after));
		}
		ok(tag + ': no stamped rule names the old table',
			length(filter(after, (x) => index(x, 'lookup tb ') >= 0)) == 0, sprintf('%J', after));
		ok(tag + ': the change is reported, so the network is reloaded', r.changed_network == true, sprintf('%J', r));
		let rest = (rs) => filter(rs, (x) => index(x, ' lookup ') < 0);
		ok(tag + ': the kill switch and the IPv6 rules are as they were',
			sprintf('%J', rest(after)) == sprintf('%J', rest(before)), sprintf('%J -> %J', before, after));
		let again = enforce();
		ok(tag + ': a second enforcement changes nothing', again.changed_network != true && sprintf('%J', rules()) ==
			sprintf('%J', after), sprintf('%J', again));
	}
}

// The rule is corrected where it is, not deleted and added again, and a rule
// of the same network that burrow did not stamp is left as it was.
router('0', false);
global.MOCK_UCI.network.own_rule = { '.type': 'rule', 'in': 'guest', lookup: 'tb', priority: '19000' };
enforce();
let sec_of = function() {
	for (let n, sec in global.MOCK_UCI.network)
		if (sec['.type'] == 'rule' && sec.burrow_role == 'steer_lookup' && sec.burrow_iface == 'wgb')
			return n;
	return null;
};
let sec0 = sec_of();
global.MOCK_UCI.burrow.media.routing_table = 'tc';
enforce();
ok('the steering rule keeps its section', sec0 != null && sec_of() == sec0 &&
	global.MOCK_UCI.network[sec0].lookup == 'tc', sprintf('%J -> %J', sec0, sec_of()));
ok('a rule burrow did not stamp is left as it was', global.MOCK_UCI.network.own_rule != null &&
	global.MOCK_UCI.network.own_rule.lookup == 'tb' && global.MOCK_UCI.network.own_rule.priority == '19000',
	sprintf('%J', global.MOCK_UCI.network.own_rule));

// A stamped rule edited by hand, with the table unchanged: put back as the
// instance wants it (every option, not only the lookup), and the change is
// reported, so netifd loads it.
router('0', false);
enforce();
let sec1 = sec_of();
global.MOCK_UCI.network[sec1].lookup = 'main';
global.MOCK_UCI.network[sec1].priority = '30000';
let rh = enforce();
ok('a stamped rule edited by hand is put back: lookup tb, priority 20000',
	global.MOCK_UCI.network[sec1] != null && global.MOCK_UCI.network[sec1].lookup == 'tb' &&
	global.MOCK_UCI.network[sec1].priority == '20000', sprintf('%J', global.MOCK_UCI.network[sec1]));
ok('a stamped rule edited by hand: the correction is reported', rh.changed_network == true, sprintf('%J', rh));

// IPv6 through the tunnel: its lookup rule follows the table too. (The
// prohibit behind it keeps a stale one from leaking, but the networks would
// lose IPv6 until the instance is switched off and on.)
router('0', false, true);
enforce();
let b6 = rules();
ok('IPv6 through the tunnel: an IPv6 lookup rule into tb at first', length(lookups(b6, 'guest', 'rule6')) == 1 &&
	index(lookups(b6, 'guest', 'rule6')[0], 'lookup tb ') >= 0, sprintf('%J', b6));
global.MOCK_UCI.burrow.media.routing_table = 'tc';
enforce();
let a6 = rules();
ok('IPv6 through the tunnel: after the change one IPv6 lookup rule, into tc', length(lookups(a6, 'guest', 'rule6')) == 1 &&
	index(lookups(a6, 'guest', 'rule6')[0], 'lookup tc ') >= 0, sprintf('%J', a6));
ok('IPv6 through the tunnel: after the change one IPv4 lookup rule, into tc', length(lookups(a6, 'guest')) == 1 &&
	index(lookups(a6, 'guest')[0], 'lookup tc ') >= 0, sprintf('%J', a6));

if (fails) {
	printf('\n%d FAILED\n', fails);
	exit(1);
}
print('\nALL TESTS PASSED\n');
