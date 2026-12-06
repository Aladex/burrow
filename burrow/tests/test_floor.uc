#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The floor of a process instance's routing table (G4): a blackhole default
// route, IPv4 and IPv6, at metric 4096 in the instance's table, written as
// netifd `config route`/`route6` sections on the loopback interface and
// stamped as the package's (role `floor`). When the tunnel's own default
// route is gone (the engine died, netifd took the interface down), what is
// steered into the table hits the floor instead of falling through to the
// main table. routing.reconcile_floor writes it, keeps it, and takes it
// back; the package's removal takes it back with everything else it
// stamped. Run via tests/run.sh.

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
function floors(uci) {
	let out = [];
	for (let t in [ 'route', 'route6' ])
		uci.foreach('network', t, function(s) {
			if (s.burrow_role == 'floor')
				push(out, { type: t, interface: s.interface, type_: s.type, target: s.target, table: s.table,
					metric: s.metric, mark: s.burrow_managed, iface: s.burrow_iface });
		});
	return out;
}

global.MOCK_UCI = { network: {
	loopback: { '.type': 'interface', proto: 'static', device: 'lo' },
	pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' },
	user_rt: { '.type': 'route', interface: 'lan', target: '10.9.0.0/16', table: 'pv_main' }
}, firewall: {}, dhcp: {} };
let uci = cursor();

ok('writing the floor reports a change', RT.reconcile_floor(uci, 'pv_main', 'pv_main', true) === true);
let f = floors(uci);
ok('an IPv4 and an IPv6 blackhole default, metric 4096, in the table, stamped', sprintf('%J', f) == sprintf('%J', [
	{ type: 'route', interface: 'loopback', type_: 'blackhole', target: '0.0.0.0/0', table: 'pv_main', metric: '4096',
		mark: '1', iface: 'pv_main' },
	{ type: 'route6', interface: 'loopback', type_: 'blackhole', target: '::/0', table: 'pv_main', metric: '4096',
		mark: '1', iface: 'pv_main' } ]), f);
ok('writing it again changes nothing', RT.reconcile_floor(uci, 'pv_main', 'pv_main', true) === false &&
	length(floors(uci)) == 2);
ok('the floor is not a route of the user\'s (no manual routing detected)',
	RT.count_user_routes(uci, 'loopback', '') == 0);
ok('a table that changes moves the floor', RT.reconcile_floor(uci, 'pv_main', 'pv_other', true) === true &&
	length(filter(floors(uci), (x) => x.table == 'pv_other')) == 2 && length(floors(uci)) == 2, floors(uci));
ok('another instance\'s floor is its own', RT.reconcile_floor(uci, 'pv_two', 'pv_two', true) === true &&
	length(floors(uci)) == 4);
ok('taking it back removes only that instance\'s floor', RT.reconcile_floor(uci, 'pv_main', null, false) === true &&
	length(floors(uci)) == 2 && floors(uci)[0].iface == 'pv_two', floors(uci));
ok('the user\'s route in the table is untouched', uci.get('network', 'user_rt', 'target') == '10.9.0.0/16');
ok('no table: no floor', RT.reconcile_floor(uci, 'pv_three', '', true) === false &&
	!length(filter(floors(uci), (x) => x.iface == 'pv_three')));
let u = RT.uninstall(uci);
ok('the package\'s removal takes every floor back', length(floors(uci)) == 0 &&
	uci.get('network', 'user_rt') == 'route', u);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL FLOOR TESTS PASSED');
exit(fails ? 1 : 0);
