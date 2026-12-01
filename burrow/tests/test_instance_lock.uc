#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// Locks are flocks (burrow.common): held by a live process however long, free
// the moment their holder ends, however it ends, and never kept by a command
// the holder started. A lock file an earlier version left behind (a pid in
// it) blocks nothing. Two processes taking one lock over and over are never
// inside it together. Driven with second processes (helpers/
// instance-lock.uc). Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile, writefile, unlink, stat, open } from 'fs';
const _common = require('burrow.common');
const R = require('burrow.registration');

const RUN = getenv('BURROW_RUN_DIR');
const LOCK = RUN + '/burrow_registration_lk.lock';
const MARKER = RUN + '/instance-lock-held';

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

function child(args, background) {
	let cmd = sprintf('%s %s %s -S %s/instance-lock.uc', getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '',
		args, getenv('PVT_HELPERS'));
	return system(background ? [ '/bin/sh', '-c', cmd + ' >/dev/null 2>&1 &' ] : [ '/bin/sh', '-c', cmd ]);
}

// Wait (really) until `cond()` holds, at most `ms`.
function until(cond, ms) {
	for (let t = 0; t < ms; t += 50) {
		if (cond())
			return true;
		sleep(50);
	}
	return cond();
}

let ran = function() { return true; };

// A live holder keeps it, however long.
{
	unlink(MARKER);
	child('-D mode=hold -D name=lk -D ms=1500 -D marker=' + MARKER, true);
	check('setup: the other process holds the lock', until(() => readfile(MARKER) != null, 3000));
	check('while it lives, the lock is busy', R.with_instance('lk', ran, 0).ok === false);
	check('a check from this process says so too', _common.lock_busy(LOCK) === true);
	check('once it let go, the lock is taken', until(() => R.with_instance('lk', ran, 0) === true, 3000));
	check('and the file stays where it is', stat(LOCK) != null);
}

// A holder that ends without letting go: the lock is free at once. With a
// command it started still running: that command does not hold it (lock
// files are close-on-exec).
for (let with_child in [ false, true ]) {
	child('-D mode=die -D name=lk' + (with_child ? ' -D child=1' : ''), false);
	check(sprintf('a holder gone without letting go leaves it free%s',
		with_child ? ', a command it left running included' : ''),
		R.with_instance('lk', ran, 0) === true && _common.lock_busy(LOCK) === false);
}

// A lock file an earlier version wrote (an owner record, or a time) is just a
// file: it blocks nothing, and nothing reads it.
for (let content in [ '1 1\n', sprintf('%d\n', time()), split(_common.lock_owner(), ' ')[0] + ' 0\n' ]) {
	writefile(LOCK, content);
	check(sprintf('an old lock file holding %J blocks nothing', trim(content)), R.with_instance('lk', ran, 0) === true);
}

// Within one process: a lock it holds is not taken twice, and letting it go
// frees it for the next.
{
	let a = _common.acquire_lock(LOCK);
	check('a lock this process holds', a == LOCK && _common.lock_busy(LOCK) === true);
	check('is not taken again by it', _common.acquire_lock(LOCK) == null);
	// Held through another open file of this very process: busy all the same.
	_common.release_lock(a);
	let other = open(LOCK, 'a');
	other.lock('xn');
	check('a lock held through another open file is busy', _common.acquire_lock(LOCK) == null);
	other.lock('u');
	other.close();
	let b = _common.acquire_lock(LOCK);
	check('and free once that lets go', b == LOCK);
	_common.release_lock(b);
	check('a lock let go is free', _common.lock_busy(LOCK) === false && length(_common.held_lock_paths()) == 0);
}

// Two processes taking one lock 100 times each are never in it together.
{
	let log = RUN + '/lock-stress.log', lk = RUN + '/lock-stress.lock';
	unlink(log);
	let cmd = sprintf('%s %s -D mode=stress -D lock=%s -D log=%s -D rounds=100 -S %s/instance-lock.uc',
		getenv('UCODE') || 'ucode', getenv('PVT_UCODE_L') || '', lk, log, getenv('PVT_HELPERS'));
	system([ '/bin/sh', '-c', cmd + ' & ' + cmd + ' & wait' ]);
	let lines = filter(split(readfile(log) || '', '\n'), (l) => l != '');
	let inside = null, overlap = 0, holds = 0;
	for (let l in lines) {
		let m = match(l, /^(in|out) ([0-9]+)$/);
		if (!m)
			continue;
		if (m[1] == 'in') {
			if (inside != null)
				overlap++;
			inside = m[2];
			holds++;
		} else {
			if (inside != m[2])
				overlap++;
			inside = null;
		}
	}
	check('two contenders, 100 holds each, never inside together', holds == 200 && overlap == 0,
		sprintf('%d holds, %d overlaps', holds, overlap));
	unlink(log);
}

// A rotation that cannot have the instance lock answers at once: nothing
// was done, so there is nothing to wait for or heal. Measured in real time,
// in a child whose `sleep` is the real one (the suite's stub returns at
// once and would hide a wait).
{
	let cfg = RUN + '/rotate-busy-uci.json';
	writefile(cfg, sprintf('%J', { burrow: { main: { '.type': 'instance', provider: 'local', interface: 'burrow',
		enabled: '1' } }, network: {}, firewall: {}, dhcp: {} }));
	let path = join(':', filter(split(getenv('PATH'), ':'), (p) => index(p, '/stubs') < 0));
	let out = null, took = null;
	R.with_instance('main', function() {
		let t0 = time();
		let p = require('fs').popen(sprintf('BURROW_MOCK_UCI=%s PATH=%s %s %s -L %s/fixtures/loader/*.uc -D mode=rotate ' +
			'-D name=main -S %s/instance-lock.uc 2>/dev/null', cfg, path, getenv('UCODE') || 'ucode',
			getenv('PVT_UCODE_L') || '', getenv('PVT_TESTS'), getenv('PVT_HELPERS')), 'r');
		out = p ? trim(p.read('all')) : '';
		if (p)
			p.close();
		took = time() - t0;
		return null;
	}, 0);
	let res = null;
	try { res = json(out); } catch (e) { res = null; }
	check('a rotation of a busy instance answers busy at once, without healing anything', type(res) == 'object' &&
		res.busy === true && took <= 1, sprintf('%J', [ out, took ]));
	unlink(cfg);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL INSTANCE LOCK TESTS PASSED');
exit(fails ? 1 : 0);
