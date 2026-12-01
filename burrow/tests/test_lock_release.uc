// SPDX-License-Identifier: MIT
// A lock is let go when the code holding it throws. rpcd and the daemon live
// long, and a lock one of them kept after a caught exception would stay
// held until it was restarted: every later caller would find it busy.
//
// The writers are made to throw before the modules that use them are loaded
// (a module binds what it imports when it is loaded): the secret store's
// private file writer (burrow.ctx store_update), and the fetch status writer
// a list refresh calls while it waits for the refresh slot
// (burrow.cache fetch_and_build).

'use strict';

const FS = require('fs');
const C = require('burrow.common');
const RUN = getenv('BURROW_RUN_DIR') || '/tmp';

let failures = 0;
function ok(name, cond, detail) {
	print(cond ? 'ok   ' : 'FAIL ', name, '\n');
	if (!cond) {
		failures++;
		if (detail != null)
			print('       - ', detail, '\n');
	}
}

function let_go_all() {
	for (let p in C.held_lock_paths())
		C.release_lock(p);
}

// ── the secret store: its writer throws ──────────────────────────────────
{
	let real_open = FS.open;
	FS.open = function(path, mode, perm) {
		if (index(path, 'relprov.json.tmp') >= 0)
			die('the secret store writer failed');
		return real_open(path, mode, perm);
	};
	let CTX = require('burrow.ctx');
	let ctx = CTX.make({ provider: 'relprov', options: {}, sink: () => null });
	let thrown = null;
	try {
		ctx.secrets.set('value', 'data');
	} catch (e) {
		thrown = e.message;
	}
	FS.open = real_open;
	ok('a secret store writer that throws: the exception reaches the caller', thrown == 'the secret store writer failed',
		thrown);
	ok('and the store\'s lock is let go', length(C.held_lock_paths()) == 0 &&
		!C.lock_busy(RUN + '/burrow_secrets_relprov.lock'), sprintf('%J', C.held_lock_paths()));
	let_go_all();
}

// ── a list refresh: the status writer throws while it waits for the slot ─
{
	let real_atomic = C.atomic_write;
	C.atomic_write = function(path, data, perm) {
		if (index(path, 'fetch_status') >= 0)
			die('the status writer failed');
		return real_atomic(path, data, perm);
	};
	let CACHE = require('burrow.cache');
	// The refresh slot is busy: the refresh waits for it, and says so in its
	// status first.
	let slot = FS.open(C.lock_file(C.REFRESH_SLOT), 'ae', 0o600);
	slot.lock('xn');
	let thrown = null;
	try {
		CACHE.fetch_and_build({ id: 'relprov', capabilities: {} }, RUN + '/relprov-cache.json',
			{ key: 'relprov', slot_wait_s: 0 });
	} catch (e) {
		thrown = e.message;
	}
	slot.lock('u');
	slot.close();
	C.atomic_write = real_atomic;
	ok('a status writer that throws while a refresh waits: the exception reaches the caller',
		thrown == 'the status writer failed', thrown);
	ok('and the list\'s lock is let go', length(C.held_lock_paths()) == 0 &&
		!C.lock_busy(C.cache_lock_path('relprov')), sprintf('%J', C.held_lock_paths()));
	let_go_all();
}

print('\n', failures ? ('FAILURES: ' + failures) : 'ALL LOCK RELEASE TESTS PASSED', '\n');
exit(failures ? 1 : 0);
