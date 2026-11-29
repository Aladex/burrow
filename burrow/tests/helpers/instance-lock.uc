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

'use strict';

import { writefile } from 'fs';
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
}
