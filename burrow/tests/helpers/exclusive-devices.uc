// SPDX-License-Identifier: MIT
// A second process for test_exclusive_devices.uc: what one process does while
// another holds a lock, or writes the registration store at the same time,
// only two processes can show. It runs with the configuration the test wrote
// to the file BURROW_MOCK_UCI names, the suite's state and run directories,
// and the test providers of fixtures/loader.
//
//   -D mode=apply -D name=<instance>
//       a detached apply's whole body (burrow.apply run_apply, which holds
//       the apply lock); prints its answer
//   -D mode=rpc -D rpcd=<program> -D method=<name> -D args=<json file>
//       one rpcd method, with the write lock its table gives it; prints its
//       answer
//   -D mode=ensure -D name=<instance> [-D slow=<marker>]
//       the instance's registration (burrow.registration ensure); with
//       `slow`, its first write of the registration store writes `marker`
//       and waits 1.5 s first, with the store's lock held; prints the
//       answer
//   -D out=<path>
//       where the answer goes, written once it is complete
//   -D loader=<dir>
//       another directory of test providers (burrow/provider/<id>.uc) to
//       load from, ahead of nothing else

'use strict';

global.MOCK_UCI_ADOPT = true;

import { readfile, writefile } from 'fs';
import { cursor } from 'uci';

const TESTS = getenv('PVT_TESTS');
push(REQUIRE_SEARCH_PATH, TESTS + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, TESTS + '/fixtures/loader/*.uc');
if (global.loader)
	push(REQUIRE_SEARCH_PATH, global.loader + '/*.uc');

const A = require('burrow.apply');
const I = require('burrow.instance');
const R = require('burrow.registration');
const RT = require('burrow.routing');

// netifd as the core-driven tests have it: one uplink with a default route,
// the interface up, the reload accepted.
RT.netifd_dump = function() {
	return { interface: [ { interface: 'wan', up: true, proto: 'dhcp',
		l3_device: 'eth0', metric: 0, route: [ { target: '0.0.0.0', mask: 0,
			nexthop: '192.0.2.1', source: '0.0.0.0/0' } ] } ] };
};
RT.stack_refusal = function(dev) { return null; };

let answer = null;
if (global.mode == 'apply') {
	answer = A.run_apply(global.name);
} else if (global.mode == 'rpc') {
	let methods = loadfile(global.rpcd)().burrow;
	answer = methods[global.method].call({ args: json(readfile(global.args)) });
} else if (global.mode == 'ensure') {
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
}
writefile(global.out, sprintf('%J', answer));
