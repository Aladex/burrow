// SPDX-License-Identifier: MIT
// A second process for test_instance_lock.uc: a lock is held by a process,
// and what happens when it ends, or competes, only another process can show.
//
//   -D mode=hold  -D name=<instance> -D ms=<n> -D marker=<path>
//       takes the instance's lock, writes `marker` once it holds it, keeps
//       it for `ms` milliseconds, and lets it go
//   -D mode=die   -D name=<instance> [-D child=1]
//       takes the instance's lock and exits without letting it go, as a
//       killed process would; with `child`, first starts a command that
//       outlives it (it must not keep the lock)
//   -D mode=stress -D lock=<path> -D log=<path> -D rounds=<n>
//       takes `lock` `rounds` times, waiting for it, and logs entering and
//       leaving each hold
//   -D mode=rotate
//       a rotation of `main` that may not wait (rpc), timed by the caller;
//       prints its answer

'use strict';

import { open } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');
const R = require('burrow.registration');

const path = _common.RUN_DIR + '/burrow_registration_' + global.name + '.lock';

if (global.mode == 'hold') {
	R.with_instance(global.name, function() {
		let fh = open(global.marker, 'w');
		fh.write('held');
		fh.close();
		sleep(int(global.ms));
		return null;
	}, 0);
} else if (global.mode == 'die') {
	_common.acquire_owned_lock(path);
	if (global.child)
		system('/bin/sh -c "exec /bin/sleep 3" >/dev/null 2>&1 &');
} else if (global.mode == 'stress') {
	let pid = split(_common.lock_owner(), ' ')[0];
	let log = open(global.log, 'a');
	for (let i = 0; i < int(global.rounds); i++) {
		let got = null;
		while (!(got = _common.acquire_lock(global.lock)))
			sleep(1);
		log.write('in ' + pid + '\n');
		log.flush();
		sleep(1);
		log.write('out ' + pid + '\n');
		log.flush();
		_common.release_lock(got);
	}
	log.close();
} else if (global.mode == 'rotate') {
	printf('%J\n', require('burrow.rotate').rotate(cursor(), 'main', 0));
}
