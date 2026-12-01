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
//   -D mode=old-hold -D lock=<path> -D ms=<n> -D marker=<path>
//       takes `lock` as burrow 0.1.x did (fixtures/locks-0.1.uc), writes
//       `marker` once it holds it, keeps it `ms` milliseconds, and lets it
//       go as 0.1.x did: removing the file
//   -D mode=old-cycle -D lock=<path> [-D kind=plain]
//       takes `lock` as 0.1.x did (an owned lock, or with `kind` a plain
//       one) and lets it go at once, file and all
//   -D mode=old-leave -D lock=<path>
//       takes `lock` as a 0.1.x plain lock and ends without letting it go,
//       as a killed 0.1.x worker did: its file stays
//   -D mode=try -D lock=<path>
//       takes `lock` once, without waiting, and prints "got" or "busy"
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
} else if (global.mode == 'old-hold' || global.mode == 'old-cycle') {
	let OLD = loadfile(getenv('PVT_TESTS') + '/fixtures/locks-0.1.uc')();
	let plain = global.kind == 'plain';
	let got = plain ? OLD.acquire_lock(global.lock) : OLD.acquire_owned_lock(global.lock);
	if (got && global.mode == 'old-hold') {
		let fh = open(global.marker, 'w');
		fh.write('held');
		fh.close();
		sleep(int(global.ms));
	}
	if (got)
		plain ? OLD.release_lock(got) : OLD.release_owned_lock(got);
	printf('%s\n', got ? 'old-held' : 'old-busy');
} else if (global.mode == 'old-leave') {
	let OLD = loadfile(getenv('PVT_TESTS') + '/fixtures/locks-0.1.uc')();
	printf('%s\n', OLD.acquire_lock(global.lock) ? 'old-held' : 'old-busy');
} else if (global.mode == 'try') {
	let got = _common.acquire_lock(global.lock);
	printf('%s\n', got ? 'got' : 'busy');
	if (got)
		_common.release_lock(got);
} else if (global.mode == 'rotate') {
	printf('%J\n', require('burrow.rotate').rotate(cursor(), 'main', 0));
}
