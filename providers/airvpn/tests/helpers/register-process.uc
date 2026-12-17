// SPDX-License-Identifier: MIT
// A second process for test_airvpn_core.uc: what one process does while
// another writes the registration store at the same time, and what a fresh
// process finds after a reboot, only another process can show. It runs with
// the configuration the test wrote to the file BURROW_MOCK_UCI names, the
// suite's state and run directories (so the curl and wg stubs answer as the
// test set them up), and logs into the file `log` names.
//
//   -D mode=register -D name=<instance> [-D slow=<marker>]
//       the instance's registration (burrow.registration ensure); with
//       `slow`, its first write of the registration store writes `marker`
//       and waits 1.5 s first, with the store's lock held
//   -D mode=boot -D name=<instance>
//       the first tick of the daemon after a boot, for one instance: the
//       catch-up of its registration and the recovery's step
//   -D out=<path>
//       where the answer goes, written once it is complete
//   -D log=<path>
//       where this process's log goes

'use strict';

global.MOCK_UCI_ADOPT = true;

import { writefile } from 'fs';
import { cursor } from 'uci';

const A = require('burrow.apply');
const I = require('burrow.instance');
const R = require('burrow.registration');
const RT = require('burrow.routing');
const RECOVER = require('burrow.recover');

// netifd as the core-driven tests have it: one uplink with a default route.
RT.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp',
		l3_device: 'eth0', metric: 0, route: [ { target: '0.0.0.0', mask: 0,
			nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
RT.stack_refusal = function(dev) { return null; };

if (global.log)
	require('burrow.common').log_to(global.log);

let answer = null;
if (global.mode == 'register') {
	if (global.slow) {
		let write = R.io.write_store, first = true;
		R.io.write_store = function(all) {
			if (first) {
				first = false;
				writefile(global.slow, 'writing');
				sleep(1500);
			}
			return write(all);
		};
	}
	let uci = cursor();
	answer = R.ensure(uci, I.resolve(uci, global.name));
} else if (global.mode == 'boot') {
	let uci = cursor();
	let name = global.name;
	answer = {
		catch_up: A.catch_up(uci, name, I.resolve(uci, name)),
		tick: RECOVER.tick(name, uci)
	};
}
writefile(global.out, sprintf('%J', answer));
