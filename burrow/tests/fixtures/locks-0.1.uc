// SPDX-License-Identifier: MIT
// The locks of burrow 0.1.0, as released: a file of the lock's name made
// with O_EXCL, no flock, and a release that removes the file. A plain lock
// writes the time in it; an owned one "<pid> <start time>". Loaded by the
// tests of the upgrade from 0.1.x (test_instance_lock.uc through
// helpers/instance-lock.uc) to run an operation of that version next to
// this one's locks.

'use strict';

import { open, stat, unlink, readfile } from 'fs';

function one_line(v) {
	return type(v) == 'string' && index(v, '\n') < 0 && index(v, '\r') < 0 && index(v, chr(0)) < 0;
}

// O_EXCL lock file with stale-lock reclamation. Returns the path token or
// null when the lock is held by someone else.
function acquire_lock(path, max_age) {
	max_age = max_age || 600;
	let fh = open(path, 'wx');
	if (!fh) {
		// Reclaim a lock left behind by a killed worker; without this a crash
		// would block rotation forever.
		let st = stat(path);
		if (st && st.mtime && (time() - st.mtime) > max_age) {
			unlink(path);
			fh = open(path, 'wx');
		}
	}
	if (!fh)
		return null;
	fh.write(sprintf('%d\n', time()));
	fh.close();
	return path;
}

function release_lock(token) {
	if (token)
		unlink(token);
}

// ── Locks that know their owner ──────────────────────────────────────────
// For a lock held across a whole operation, which can take minutes: it is
// stale only when the process holding it is gone, never merely because it
// is old. The file says who holds it — the pid and that process's start time
// (field 22 of /proc/<pid>/stat), since a pid alone is reused — and only an
// owner that cannot be checked at all (a file with anything else in it, such
// as a lock an earlier version left behind, or one still being written) is
// judged by age, and then only past OWNED_LOCK_LAST_RESORT, longer than any
// operation that holds such a lock is allowed to run.
const OWNED_LOCK_LAST_RESORT = 900;
// A takeover marker older than this belonged to a process that died in the
// middle of the few steps a takeover takes.
const TAKEOVER_STALE = 10;

// "<pid> <start time>" of a process, or null when it does not exist.
function process_identity(pid) {
	let raw = readfile('/proc/' + pid + '/stat');
	if (!raw)
		return null;
	// The command name is in parentheses and may contain anything, spaces
	// and parentheses included: the fields are counted after the last ')'.
	let i = rindex(raw, ')');
	if (i < 0)
		return null;
	let f = split(trim(substr(raw, i + 1)), ' ');
	let own = (pid == 'self') ? split(trim(raw), ' ')[0] : '' + pid;
	return (length(f) > 19 && match(own, /^[0-9]+$/)) ? own + ' ' + f[19] : null;
}

// This process, as an owner.
function lock_owner() {
	return process_identity('self');
}

// Whether the owner a lock file names is alive: true, false, or null when
// the file does not name one that can be checked.
function owner_alive(text) {
	let m = one_line(text) ? match(text, /^([0-9]+) ([0-9]+)$/) : null;
	if (!m)
		return null;
	return process_identity(m[1]) === m[0];
}

// Take over `path`, whose content was `held` when its owner was found gone.
// One contender at a time, under the takeover marker: two that both found it
// stale must not both remove it. And only while it still says `held` — a
// contender that read it before another one took it over (and let the marker
// go) sees the new owner's content there and must not remove that lock.
// Returns an open handle on the new lock file, or null.
function take_over(path, held) {
	let marker = path + '.takeover';
	let tm = open(marker, 'wx');
	if (!tm) {
		let ms = stat(marker);
		if (ms && ms.mtime && time() - ms.mtime > TAKEOVER_STALE)
			unlink(marker);
		return null;
	}
	tm.close();
	if (trim(readfile(path) || '') == held)
		unlink(path);
	let fh = open(path, 'wx');
	unlink(marker);
	return fh;
}

// Take `path` for this process. Returns the path token, or null when a live
// owner holds it (or another process is taking over a stale one right now).
function acquire_owned_lock(path) {
	let me = lock_owner();
	if (!me)
		return null;
	let fh = open(path, 'wx');
	if (!fh) {
		let held = trim(readfile(path) || '');
		let alive = owner_alive(held);
		if (alive === true)
			return null;
		if (alive === null) {
			let st = stat(path);
			if (!st || !st.mtime || time() - st.mtime <= OWNED_LOCK_LAST_RESORT)
				return null;
		}
		fh = take_over(path, held);
		if (!fh)
			return null;
	}
	fh.write(me + '\n');
	fh.close();
	return path;
}

// Let `token` go — only while this process still owns it.
function release_owned_lock(token) {
	if (token && trim(readfile(token) || '') == lock_owner())
		unlink(token);
}

return { acquire_lock, release_lock, acquire_owned_lock, release_owned_lock, lock_owner };
