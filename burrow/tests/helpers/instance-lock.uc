// SPDX-License-Identifier: MIT
// A second process for test_instance_lock.uc: the instance lock is judged by
// whether the process that holds it is alive, which only another process
// can show.
//
//   -D mode=hold  -D name=<instance> -D ms=<n> -D marker=<path>
//       takes the instance's lock, writes `marker` once it holds it, keeps
//       it for `ms` milliseconds, and lets it go
//   -D mode=die   -D name=<instance>
//       takes the instance's lock and exits without letting it go, as a
//       killed process would
//   -D mode=release -D name=<instance>
//       asks to let a lock go that this process does not hold
//   -D mode=reclaim -D name=<instance> -D go=<path> -D out=<path>
//       waits for `go` to exist, then tries to take the lock at once; writes
//       "won" and, after holding it a moment, whether the lock still names
//       it ("kept") or "busy" to `out`
//   -D mode=rotate
//       a rotation of `main` that may not wait (rpc), timed by the caller;
//       prints its answer

'use strict';

import { writefile, readfile, rename } from 'fs';
import { cursor } from 'uci';
const _common = require('burrow.common');
const R = require('burrow.registration');

const path = _common.RUN_DIR + '/burrow_registration_' + global.name + '.lock';

if (global.mode == 'hold') {
	R.with_instance(global.name, function() {
		writefile(global.marker, 'held');
		sleep(int(global.ms));
		return null;
	}, 0);
} else if (global.mode == 'die') {
	_common.acquire_owned_lock(path);
} else if (global.mode == 'release') {
	_common.release_owned_lock(path);
} else if (global.mode == 'reclaim') {
	// The parent polls for this file; write it whole (temp + rename) so a
	// slow machine never shows the parent an empty answer.
	let answer = function(text) {
		writefile(global.out + '.tmp', text);
		rename(global.out + '.tmp', global.out);
	};
	while (readfile(global.go) == null)
		sleep(2);
	let got = _common.acquire_owned_lock(path);
	if (got) {
		sleep(300);
		let still = trim(readfile(path) || '') == _common.lock_owner();
		answer(still ? 'won kept' : 'won lost');
		_common.release_owned_lock(got);
	} else {
		answer('busy');
	}
} else if (global.mode == 'rotate') {
	printf('%J\n', require('burrow.rotate').rotate(cursor(), 'main', 0));
}
