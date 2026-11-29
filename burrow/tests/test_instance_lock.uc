#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The instance lock knows its owner. It is held for whole operations, which
// can take minutes, so it must never be taken from a holder that is still
// running just because it is old; it is taken over at once from one that is
// gone, whatever its age; and only its owner lets it go. Driven with a second
// process (helpers/instance-lock.uc). Run via tests/run.sh.

'use strict';

import { readfile, writefile, unlink, stat } from 'fs';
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

// Make the lock look old: its age alone must decide nothing while its
// owner runs. Relative to now, by the OWNED_LOCK_LAST_RESORT margin and more.
function age(path) {
	system([ 'touch', '-d', '@' + (time() - _common.OWNED_LOCK_LAST_RESORT - 3600), path ]);
}

let ran = function() { return true; };

// A live owner keeps it, however old the lock looks.
{
	unlink(LOCK);
	unlink(MARKER);
	child('-D mode=hold -D name=lk -D ms=3000 -D marker=' + MARKER, true);
	check('another process takes the lock', until(function() { return readfile(MARKER) != null; }, 5000));
	age(LOCK);
	let r = R.with_instance('lk', ran, 0);
	check('while it runs, its lock is not taken over, however old it looks', type(r) == 'object' && r.ok === false &&
		r.error.code == 'busy', sprintf('%J', r));
	check('and it is still the owner\'s', _common.owner_alive(trim(readfile(LOCK) || '')) === true);
	check('the owner lets it go when it is done', until(function() { return stat(LOCK) == null; }, 6000));
	check('after which it is free', R.with_instance('lk', ran, 0) === true);
}

// A gone owner loses it at once, however new the lock is.
{
	unlink(LOCK);
	check('a process that dies holding the lock leaves it behind',
		child('-D mode=die -D name=lk', false) == 0 && stat(LOCK) != null);
	check('and the next one takes it over at once', R.with_instance('lk', ran, 0) === true);
	check('and lets it go itself', stat(LOCK) == null);
}

// A pid that lives on in another process is not the owner: the start time
// tells them apart. Pid 1 always exists, and never started at time 1.
{
	unlink(LOCK);
	writefile(LOCK, '1 1\n');
	check('a lock whose pid now belongs to another process is taken over', R.with_instance('lk', ran, 0) === true);
	unlink(LOCK);
}

// Only the owner lets it go.
{
	unlink(LOCK);
	let seen = null;
	R.with_instance('lk', function() {
		child('-D mode=release -D name=lk', false);
		seen = readfile(LOCK);
		return null;
	}, 0);
	check('another process cannot let go a lock it does not hold', seen != null &&
		trim(seen) == _common.lock_owner(), seen);
	check('the owner can', stat(LOCK) == null);
}

// A lock that names no owner that can be checked (as a lock left by an
// earlier version does) is judged by age, and only past the last resort.
{
	unlink(LOCK);
	writefile(LOCK, sprintf('%d\n', time()));
	let r = R.with_instance('lk', ran, 0);
	check('a fresh lock without an owner is respected', type(r) == 'object' && r.ok === false && r.error.code == 'busy',
		sprintf('%J', r));
	age(LOCK);
	check('one older than the last resort is taken over', R.with_instance('lk', ran, 0) === true);
	unlink(LOCK);
}

// Two takeovers of one stale lock: the second waits for the first.
{
	unlink(LOCK);
	child('-D mode=die -D name=lk', false);
	writefile(LOCK + '.takeover', '');
	let r = R.with_instance('lk', ran, 0);
	check('while another process takes a stale lock over, it is not taken twice', type(r) == 'object' && r.ok === false,
		sprintf('%J', r));
	unlink(LOCK + '.takeover');
	check('and once that is over it is taken', R.with_instance('lk', ran, 0) === true);
	unlink(LOCK);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL INSTANCE LOCK TESTS PASSED');
exit(fails ? 1 : 0);
