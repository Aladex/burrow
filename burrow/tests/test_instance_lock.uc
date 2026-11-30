#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The instance lock knows its owner. It is held for whole operations, which
// can take minutes, so it must never be taken from a holder that is still
// running just because it is old; it is taken over at once from one that is
// gone, whatever its age; and only its owner lets it go. Driven with a second
// process (helpers/instance-lock.uc). Run via tests/run.sh.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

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

// Two processes reclaiming the same stale lock at the same moment: one wins,
// and the other does not remove the winner's fresh lock. Repeated, since a
// race shows itself only now and then.
{
	let rounds = 12, ok_rounds = 0, detail = [];
	for (let i = 0; i < rounds; i++) {
		unlink(LOCK);
		unlink(LOCK + '.takeover');
		child('-D mode=die -D name=lk', false);
		let go = RUN + '/reclaim-go', a = RUN + '/reclaim-a', b = RUN + '/reclaim-b';
		unlink(go);
		unlink(a);
		unlink(b);
		child('-D mode=reclaim -D name=lk -D go=' + go + ' -D out=' + a, true);
		child('-D mode=reclaim -D name=lk -D go=' + go + ' -D out=' + b, true);
		sleep(100);
		writefile(go, '');
		until(function() { return length(readfile(a) || '') > 0 && length(readfile(b) || '') > 0; }, 15000);
		let ra = readfile(a), rb = readfile(b);
		let wins = (index(ra || '', 'won') == 0 ? 1 : 0) + (index(rb || '', 'won') == 0 ? 1 : 0);
		let lost = (ra == 'won lost' || rb == 'won lost');
		// Both winning in turn is fine (the first let go before the second
		// looked); two holding it at once is not, and shows as "lost".
		if (wins >= 1 && !lost)
			ok_rounds++;
		else
			push(detail, [ ra, rb ]);
	}
	check('two simultaneous reclaimers never both hold the lock, nor remove each other\'s', ok_rounds == rounds,
		sprintf('%J', detail));
	unlink(LOCK);
}

// The loser of such a race at its worst: it read the stale lock, and only
// gets to take it over after the winner has done so and let the marker go.
// What it read is no longer there, so it removes nothing.
{
	unlink(LOCK);
	unlink(MARKER);
	child('-D mode=hold -D name=lk -D ms=2000 -D marker=' + MARKER, true);
	until(function() { return readfile(MARKER) != null; }, 5000);
	let winner = trim(readfile(LOCK) || '');
	let fh = _common.take_over(LOCK, '1 1');
	if (fh)
		fh.close();
	check('a takeover from a stale reading leaves the winner\'s lock in place', fh == null &&
		trim(readfile(LOCK) || '') == winner && _common.owner_alive(winner) === true, readfile(LOCK));
	until(function() { return stat(LOCK) == null; }, 5000);
}

// An owner whose lock was taken over (it was judged gone) and that lets go
// late does not remove the lock of the process that replaced it.
{
	unlink(LOCK);
	unlink(MARKER);
	let mine = _common.acquire_owned_lock(LOCK);
	// What a takeover saw: an owner that cannot be alive.
	writefile(LOCK, '1 1\n');
	child('-D mode=hold -D name=lk -D ms=2000 -D marker=' + MARKER, true);
	until(function() { return readfile(MARKER) != null; }, 5000);
	_common.release_owned_lock(mine);
	check('a replaced owner letting go late leaves the replacement\'s lock alone', mine != null &&
		stat(LOCK) != null && _common.owner_alive(trim(readfile(LOCK) || '')) === true, readfile(LOCK));
	until(function() { return stat(LOCK) == null; }, 5000);
}

// A takeover marker left by a process that died in the middle of one is
// cleared once it is old, and the stale lock is then taken over.
{
	unlink(LOCK);
	child('-D mode=die -D name=lk', false);
	writefile(LOCK + '.takeover', '');
	system([ 'touch', '-d', '@' + (time() - 60), LOCK + '.takeover' ]);
	let first = _common.acquire_owned_lock(LOCK);
	check('an old takeover marker is cleared', first == null && stat(LOCK + '.takeover') == null);
	check('and the next attempt takes the stale lock over', R.with_instance('lk', ran, 0) === true);
	unlink(LOCK);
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
