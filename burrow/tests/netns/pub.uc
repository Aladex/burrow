// SPDX-License-Identifier: MIT
// The publisher, driven against a real kernel by tests/netns/run.sh.
//
//   -D cmd=publish -D mode=<boot|update|uninstall> [-D caller=<instance>]
//       [-D crash=1] [-D fail_full=1]
//       one publication, asked for by `caller`; prints its result as JSON. crash stops it right
//       after the batch was applied (before anything is persisted);
//       fail_full makes the full batch fail to load, so the minimal one is
//       used.
//   -D cmd=activate -D inst=<name>
//       records the instance's claims as activated at the current epoch
//       (what the activation commit does once it exists).
//   -D cmd=envelope -D dev=<bound device> -D proto=<netifd proto>
//       prints routing.uplink_envelope for it, from the real kernel.
//
// The configuration is the uci mock's (BURROW_MOCK_UCI), netifd's answer
// the file NETIFD_DUMP; nft and ip are the real ones.

'use strict';

import { readfile, writefile } from 'fs';

const PUB = require('burrow.publish');

PUB.io.netifd_dump = function() {
	let raw = readfile(getenv('NETIFD_DUMP') || '/nonexistent');
	return raw ? json(raw) : null;
};

if (global.cmd == 'publish') {
	if (global.crash)
		PUB.io.after_apply = function() { die('stopped after the batch was applied'); };
	if (global.fail_full) {
		let real = PUB.io.nft;
		PUB.io.nft = function(args) {
			if (args[0] == '-f' && index(readfile(args[1]) || '', 'protect_pairs') >= 0)
				return { code: 1, stdout: '', stderr: 'refused for the test' };
			return real(args);
		};
	}
	printf('%J\n', PUB.publish(global.mode, { caller: global.caller || 'netns' }));
} else if (global.cmd == 'activate') {
	let ps = json(readfile(PUB.PUBSTATE));
	ps.instances[global.inst].activated_epoch = ps.epoch;
	writefile(PUB.PUBSTATE, sprintf('%J', ps));
	print('activated\n');
} else if (global.cmd == 'envelope') {
	printf('%J\n', require('burrow.routing').uplink_envelope(global.dev, global.proto));
}
