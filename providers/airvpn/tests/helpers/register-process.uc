// SPDX-License-Identifier: MIT
// A second process for the core-driven provider tests
// (test_airvpn_core.uc, test_airvpn_panel.uc and test_airvpn_lifecycle.uc):
// what one process does while another writes the registration store at the
// same time, what a fresh process finds after a reboot, and what a process
// which stops halfway leaves — only another process can show them. It runs
// with the configuration the test wrote to the file BURROW_MOCK_UCI names,
// the suite's state and run directories (so the curl and wg stubs answer as
// the test set them up), and logs into the file `log` names.
//
//   -D mode=register -D name=<instance> [-D slow=<marker>]
//       the instance's registration (burrow.registration ensure); with
//       `slow`, its first write of the registration store writes `marker`
//       and waits 1.5 s first, with the store's lock held
//   -D mode=boot -D name=<instance>
//       the first tick of the daemon after a boot, for one instance: the
//       catch-up of its registration and the recovery's step
//   -D mode=rpc -D rpcd=<program> -D method=<name> -D args=<json file>
//       one rpcd method, with the write lock its table gives it
//   -D mode=apply -D name=<instance>
//       a detached apply's whole body (burrow.apply run_apply)
//   -D panel=<dir of the panel's scripted account> -D state=<file>
//       the scripted account of the panel tests answers the device
//       service: its state (the devices, the actions and the clock) is
//       read from `state` first and written back after every device action
//   -D pause=<text> -D marker=<file> -D go=<file> [-D pause_before=1]
//       a request, of any service, whose method, URL and form contain
//       `text` writes `marker` and waits for `go`: once the scripted
//       service has performed it, as the answer is on its way; with
//       pause_before, before the service sees it
//   -D die_on=<text>
//       the process dies at a request whose method, URL and form contain
//       `text`, before the scripted service sees the request
//   -D die_after=<text>
//       the same after the scripted service performed the request: the
//       process never sees its answer
//   -D die_store=1
//       the process dies at its first write of the registration store: a
//       clear or a delete then stops after the tunnel was stopped, before
//       the registration was forgotten
//   -D uci_out=<path>
//       the configuration as this process committed it is written there
//       when it ends, as it would stay in /etc/config: the uci mock keeps
//       it in the process only
//   -D out=<path>
//       where the answer goes, written once it is complete
//   -D log=<path>
//       where this process's log goes

'use strict';

global.MOCK_UCI_ADOPT = true;

import { writefile, readfile } from 'fs';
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

function keep_uci() {
	if (global.uci_out)
		writefile(global.uci_out, sprintf('%J', global.MOCK_UCI));
}
if (global.die_store) {
	R.io.write_store = function(all) {
		keep_uci();
		warn('simulated crash\n');
		exit(70);
	};
}

let answer = null;
if (global.panel) {
	let panel = loadfile(global.panel + '/panel-account.uc')().make({
		responses: getenv('BURROW_RUN_DIR') + '/curl-responses',
		state: global.state,
		pause: (global.pause != null)
			? { match: global.pause, marker: global.marker, go: global.go, before: global.pause_before != null } : null,
		die_on: (global.die_on != null) ? global.die_on : null,
		die_after: (global.die_after != null) ? global.die_after : null });
	if (global.state)
		panel.load(global.state);
	panel.install();
}
if (global.mode == 'rpc') {
	let methods = loadfile(global.rpcd)().burrow;
	answer = methods[global.method].call({ args: json(readfile(global.args)) });
} else if (global.mode == 'apply') {
	answer = A.run_apply(global.name);
} else if (global.mode == 'register') {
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
keep_uci();
writefile(global.out, sprintf('%J', answer));
