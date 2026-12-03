#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The locks of the package (burrow.common lock_take, and every taker of
// it) have their files in the private directory (<run dir>/burrow, made
// 0700 by root before anything of the package runs), where no other user
// can make a name. A name made at a lock's old places in the run directory
// (its own name, which a version of 0.1.x held, and <name>.flk, which 0.2.0
// held) holds nothing unless it is what that version made: a regular file
// of this process's user with one link. What the previous version holds
// there is still seen, until the upgrade's drain has ended it.
//
// Also: the private directory made at the daemon's start, by the init
// scripts and by rpcd's plugin; the endpoint underlay's reconcile run one
// at a time by the daemon. Run via tests/run.sh; each planted case is a
// child process under a time limit, so a taker that waits for good fails
// its row instead of holding the suite.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, stat, lstat, lsdir, chmod } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const PRIV = RUN + '/burrow';
const W = RUN + '/lock-dir-test';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
// The pids of the helper processes a planted case started.
const HELPERS = W + '/helpers';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', (type(detail) == 'string') ? detail : sprintf('%J', detail));
	}
}
function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}
function ms() {
	let c = clock(true);
	return c[0] * 1000 + int(c[1] / 1000000);
}

// The package's takers: the lock's name, and the call that takes it as its
// owner does (with a short wait where it has one).
function takers() {
	const C = require('burrow.common');
	const PUB = require('burrow.publish');
	const RG = require('burrow.registration');
	return {
		plain: [ RUN + '/burrow_x.lock', () => C.acquire_owned_lock(RUN + '/burrow_x.lock') != null ],
		publication: [ PUB.LOCK, () => PUB.under_lock(() => 'ran', 1000).held === true ],
		instance: [ RG.instance_lock_path('main'), () => RG.with_instance('main', () => 'ran', 1000) == 'ran' ],
		'rotation state': [ RUN + '/burrow_rotate_state_main.lock',
			() => require('burrow.rotate').record({ last_recover: 1 }, 'main') != null ],
		apply: [ C.APPLY_LOCK_FILE, () => C.acquire_lock(C.APPLY_LOCK_FILE, C.APPLY_MAX_RUNTIME) != null ],
		'rpc write': [ C.RPC_WRITE_LOCK, () => C.acquire_owned_lock(C.RPC_WRITE_LOCK) != null ],
		accounts: [ C.ACCOUNTS_LOCK, () => C.with_accounts_lock(() => 'ran', 1000) == 'ran' ],
		uplink: [ RUN + '/burrow_uplink.lock', () => C.acquire_lock(RUN + '/burrow_uplink.lock', 60) != null ],
		cache: [ C.cache_lock_path('proton'), () => C.acquire_owned_lock(C.cache_lock_path('proton')) != null ],
		'refresh slot': [ C.REFRESH_SLOT, () => C.acquire_owned_lock(C.REFRESH_SLOT) != null ],
		'busy check': [ RUN + '/burrow_x.lock', () => C.lock_busy(RUN + '/burrow_x.lock') === false ]
	};
}

// ── a child of the daemon's tick: the endpoint underlay's reconcile ────
if (getenv('PVT_TICK_CHILD') != null) {
	const C = require('burrow.common');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	C.drop_inherited_locks();
	C.log_to(getenv('PVT_TICK_CHILD'));
	printf('%J\n', require('burrow.rotate').uplink_reconcile(cursor()));
	exit(0);
}

// ── the child: plant, then take ─────────────────────────────────────────
if (getenv('PVT_LOCK_CASE') != null) {
	const C = require('burrow.common');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let t = takers()[getenv('PVT_LOCK_CASE')];
	let path = t[0], plant = getenv('PVT_LOCK_PLANT');
	// Each helper process started here is noted by its pid (HELPERS): the
	// parent ends those, and only those.
	let note = function(pid) {
		writefile(HELPERS, (readfile(HELPERS) || '') + pid + '\n');
		return pid;
	};
	// A process that runs, named as 0.1.x named a lock's owner.
	let live = () => C.process_identity(note(trim(sh('/bin/sleep 9.4411 >/dev/null 2>&1 & echo $!'))));
	// A file held under flock by a process that runs.
	let held = function(f) {
		note(trim(sh(sprintf(': >> %s; (flock -x 9; exec /bin/sleep 9.4412) 9<%s >/dev/null 2>&1 & echo $!', f, f))));
		sleep(300);
	};
	sh(sprintf('rm -f %s %s.flk', path, path));
	if (plant == 'flk-fifo')
		sh('mkfifo ' + path + '.flk');
	else if (plant == 'name-fifo')
		sh('mkfifo ' + path);
	else if (plant == 'name-symlink-live') {
		writefile(W + '/named', live() + '\n');
		sh(sprintf('ln -s %s/named %s', W, path));
	} else if (plant == 'name-hardlink-live') {
		writefile(W + '/named', live() + '\n');
		sh(sprintf('ln %s/named %s', W, path));
	} else if (plant == 'flk-symlink-held') {
		held(W + '/heldfile');
		sh(sprintf('ln -s %s/heldfile %s.flk', W, path));
	} else if (plant == 'name-live')
		writefile(path, live() + '\n');
	else if (plant == 'flk-held')
		held(path + '.flk');
	// What is at the lock's old places now.
	let at = (p) => { let x = lstat(p); return x ? x.type : 'none'; };
	let planted = at(path) + ' ' + at(path + '.flk');
	let t0 = ms();
	let res = t[1]();
	printf('%J\n', { ms: ms() - t0, taken: res, planted: planted });
	exit(0);
}

sh('rm -rf ' + W);
mkdir(W);

// A case in a child, killed after 5 s: { ms, taken } or { hung }.
let child = function(taker, plant) {
	unlink(W + '/child.out');
	let cmd = sprintf('env PVT_LOCK_CASE=%s PVT_LOCK_PLANT=%s %s %s -S %s', sprintf('%J', taker), plant, getenv('UCODE'),
		getenv('PVT_UCODE_L'), sourcepath());
	let t0 = ms();
	sh('timeout -k 1 5 ' + cmd + ' >' + W + '/child.out 2>&1 </dev/null');
	let took = ms() - t0;
	for (let pid in split(trim(readfile(HELPERS) || ''), '\n'))
		if (match(pid, /^[0-9]+$/))
			sh('kill -KILL ' + pid + ' 2>/dev/null; true');
	unlink(HELPERS);
	let path = takers()[taker][0];
	sh(sprintf('rm -f %s %s.flk %s/named %s/heldfile; rm -rf %s', path, path, W, W, PRIV));
	let out = readfile(W + '/child.out') || '';
	let m = match(out, /\{ "ms": .*\}\s*$/);
	let r = null;
	try { r = m ? json(m[0]) : null; } catch (e) { r = null; }
	return r || { hung: took >= 4500, ms: took, raw: out };
};
// What each kind leaves at the lock's own name and at <name>.flk.
const PLANTED = { 'flk-fifo': 'none fifo', 'name-fifo': 'fifo none', 'name-symlink-live': 'link none',
	'name-hardlink-live': 'file none', 'flk-symlink-held': 'none link', 'name-live': 'file none', 'flk-held': 'none file' };
// A hung case planted before it hung: what it planted is not printed.
let planted = (r, plant) => r.hung === true || r.planted == PLANTED[plant];

const C = require('burrow.common');
global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };

// ── where the lock files are ────────────────────────────────────────────
sh('rm -rf ' + PRIV);
{
	let names = [];
	for (let n, t in takers())
		if (n != 'busy check')
			push(names, t[0]);
	// The rest of the package's locks, by their names (burrow.registration,
	// burrow.rotate, burrow.cachefile, burrow.ctx, burrow.account,
	// burrow.common's tier lock).
	for (let b in [ 'burrow_registrations.lock', 'burrow_rotate_main.lock', 'burrow_cache_reader_0.lock',
			'burrow_secrets_wireguard.lock', 'burrow_wireguard1.session.lock', 'burrow_secrets_acct_a1.lock',
			'burrow_tier_a1.lock' ])
		push(names, RUN + '/' + b);
	let wrong = [];
	for (let p in names) {
		let t = C.acquire_owned_lock(p);
		let base = replace(p, /^.*\//, '');
		if (t == null || stat(PRIV + '/' + base + '.flk') == null || lstat(RUN + '/' + base + '.flk') != null ||
		    lstat(p) != null)
			push(wrong, base);
		C.release_owned_lock(t);
	}
	ok(sprintf('every lock of the package (%d) has its file in the private directory, none at its old places', length(names)),
		!length(wrong), wrong);
	let s = lstat(PRIV);
	ok('the private directory, made by the first lock taken: a directory, 0700', s != null && s.type == 'directory' &&
		(s.mode & 0o7777) == 0o700, s);
	ok('a lock file stays when its lock is let go', stat(PRIV + '/burrow_x.lock.flk') != null);
	// Locks named in the private directory already (the probe's, the
	// recovery's): their file is the one there; taken once, let go, again.
	let in_priv = [];
	for (let b in [ 'burrow_probe_pv_main.lock', 'burrow_recover_main.lock' ]) {
		let t1 = C.acquire_owned_lock(PRIV + '/' + b);
		let t2 = (t1 != null) ? C.acquire_owned_lock(PRIV + '/' + b) : 'none';
		C.release_owned_lock(t1);
		let t3 = C.acquire_owned_lock(PRIV + '/' + b);
		C.release_owned_lock(t3);
		push(in_priv, [ b, t1 != null, t2 == null, t3 != null ]);
	}
	ok('a lock named in the private directory (the probe\'s, the recovery\'s): taken, busy while held, taken again once let go',
		length(filter(in_priv, (x) => x[1] && x[2] && x[3])) == 2, in_priv);
}

// ── names planted at the old places ─────────────────────────────────────
for (let n in keys(takers())) {
	for (let plant in [ 'flk-fifo', 'name-fifo' ]) {
		let r = child(n, plant);
		ok(sprintf('%s: a pipe at the lock\'s %s holds nothing: taken at once%s', n, (plant == 'flk-fifo') ? 'old file (.flk)' :
			'own name', r.hung ? ' (STILL WAITING after 5 s)' : sprintf(' (%d ms)', r.ms)),
			planted(r, plant) && r.taken === true && r.ms < 1500, r);
	}
}
{
	let r = child('plain', 'name-symlink-live');
	ok('a symlink at the lock\'s own name, to a file naming a process that runs: holds nothing',
		planted(r, 'name-symlink-live') && r.taken === true && r.ms < 1500, r);
	r = child('plain', 'name-hardlink-live');
	ok('a second link at the lock\'s own name of a file naming a process that runs: holds nothing',
		planted(r, 'name-hardlink-live') && r.taken === true && r.ms < 1500, r);
	r = child('plain', 'flk-symlink-held');
	ok('a symlink at the lock\'s old file (.flk), to a file another process holds: holds nothing',
		planted(r, 'flk-symlink-held') && r.taken === true && r.ms < 1500, r);
	// What the previous versions made and still hold is seen (an upgrade:
	// see the drain below).
	r = child('plain', 'name-live');
	ok('a file of this user at the lock\'s own name naming a process that runs (as 0.1.x held a lock): busy',
		planted(r, 'name-live') && r.taken === false && r.ms < 1500, r);
	r = child('plain', 'flk-held');
	ok('a file of this user at the lock\'s old file (.flk) another process holds under flock (as 0.2.0 held a lock): busy',
		planted(r, 'flk-held') && r.taken === false && r.ms < 1500, r);
	r = child('instance', 'flk-held');
	ok('the same for the instance\'s lock: busy', planted(r, 'flk-held') && r.taken === false, r);
	r = child('busy check', 'flk-held');
	ok('and the check whether a lock is busy says so', planted(r, 'flk-held') && r.taken === false, r);
}

// ── the private directory refused ───────────────────────────────────────
{
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	let logf = W + '/refused.log';
	C.log_to(logf);
	let t0 = ms();
	let t = C.acquire_owned_lock(RUN + '/burrow_x.lock');
	let busy = C.lock_busy(RUN + '/burrow_x.lock');
	let took = ms() - t0;
	C.log_to('/dev/stderr');
	sh('rm -f ' + PRIV);
	ok(sprintf('the private directory\'s name taken by a file: no lock is taken, at once (%d ms), none is made at the old ' +
		'place, said so', took), t == null && busy === true && took < 500 && lstat(RUN + '/burrow_x.lock.flk') == null &&
		index(readfile(logf) || '', 'the private directory cannot be used') >= 0, [ t, busy, readfile(logf) ]);
	if (t != null)
		C.release_owned_lock(t);
}

// Said once per cause, and again once the directory was used in between,
// where the only use of it is a lock: refused twice, a lock taken, refused
// twice again.
{
	let logf = W + '/said-lock.log';
	unlink(logf);
	C.log_to(logf);
	C.private_path('used');
	let take = function() {
		let t = C.acquire_owned_lock(RUN + '/burrow_x.lock');
		if (t)
			C.release_owned_lock(t);
		return t != null;
	};
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	let a = [ take(), take() ];
	sh('rm -f ' + PRIV);
	push(a, take());
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	push(a, take(), take());
	C.log_to('/dev/stderr');
	sh('rm -f ' + PRIV);
	let lines = filter(split(readfile(logf) || '', '\n'), (l) => index(l, 'the private directory cannot be used') >= 0);
	ok(sprintf('refused twice, a lock taken, refused twice again: said once each time (%d lines)', length(lines)),
		length(lines) == 2 && sprintf('%J', a) == '[ false, false, true, false, false ]', [ a, lines ]);
}

// Every taker refused because the private directory cannot be used says
// that, at once: not "already running" or "try again", and without waiting
// out its bound (5 s where it has one).
{
	const PUB = require('burrow.publish');
	const RG = require('burrow.registration');
	const ROT = require('burrow.rotate');
	global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
	let rpc = loadfile(global.RPCD)();
	let logf = W + '/takers.log';
	unlink(logf);
	C.log_to(logf);
	sh('rm -rf ' + PRIV);
	C.private_path('used');
	sh('rm -rf ' + PRIV + '; : > ' + PRIV);
	let timed = function(fn) {
		let t0 = ms();
		let r = fn();
		return { ms: ms() - t0, r: r };
	};
	let said = (t) => index(sprintf('%J', t), 'the private directory cannot be used: ' + PRIV + ' is not a directory') >= 0;
	let ap = timed(() => require('burrow.apply').run_apply('main'));
	let wr = timed(() => rpc.burrow.apply.call({ args: { instance: 'main' } }));
	let up = timed(() => ROT.uplink_reconcile(cursor()));
	let rs = timed(() => ROT.record({ last_recover: 1 }, 'main'));
	let inst = timed(() => RG.with_instance('main', () => 'ran', 5000));
	let pub = timed(() => PUB.under_lock(() => 'ran', 5000));
	let act = timed(() => PUB.commit_activation('main', {}, 'pv_main', 1));
	let lift = timed(() => PUB.lift_backoff('main'));
	C.log_to('/dev/stderr');
	sh('rm -f ' + PRIV);
	let log = readfile(logf) || '';
	ok(sprintf('the apply: skipped, saying why, at once (%d ms)', ap.ms), ap.r != null && ap.r.skipped === true &&
		said(ap.r.reason) && index(ap.r.reason, 'already running') < 0 && ap.ms < 1000, ap);
	ok(sprintf('a write through rpcd: refused, saying why, at once (%d ms)', wr.ms), wr.r != null &&
		wr.r.code == 'unavailable' && said(wr.r.error) && index(wr.r.error, 'try again') < 0 && wr.ms < 1000, wr);
	ok(sprintf('the endpoint underlay\'s reconcile: skipped, saying why, at once (%d ms)', up.ms), up.r != null &&
		said(up.r.skipped) && up.ms < 1000, up);
	ok(sprintf('the rotation state\'s record: nothing recorded, at once (%d ms), the log saying why and not that the state ' +
		'was locked', rs.ms), rs.r == null && rs.ms < 1000 && index(log, 'the private directory cannot be used') >= 0 &&
		index(log, PRIV + ' is not a directory') >= 0 && index(log, 'could not lock rotation state') < 0,
		[ rs, log ]);
	ok(sprintf('the instance\'s operation: refused as unavailable, saying why, at once (%d ms of its 5 s)', inst.ms),
		type(inst.r) == 'object' && inst.r.ok === false && inst.r.error.code == 'unavailable' && said(inst.r.error.message) &&
		inst.ms < 1000, inst);
	ok(sprintf('the publication: not held, saying why, at once (%d ms of its 5 s)', pub.ms), type(pub.r) == 'object' &&
		pub.r.held === false && said(pub.r.why) && pub.ms < 1000, pub);
	ok(sprintf('an activation\'s commit under the publication lock: refused, saying why, at once (%d ms)', act.ms),
		type(act.r) == 'object' && act.r.ok === false && said(act.r.why) && act.ms < 1000, act);
	ok(sprintf('the lift of a backoff under the publication lock: not lifted, at once (%d ms)', lift.ms), lift.r === false &&
		lift.ms < 1000, lift);
}

// ── the previous version's lock, and the drain of an upgrade ────────────
// 0.2.0 held a lock by flock on <name>.flk in the run directory. While a
// process of it may still run (an upgrade, from the moment the files are
// replaced until the postinst's drain has ended it), this version takes
// that file too when it is the regular file of this user that 0.2.0 made:
// the two do not run one operation at once. The drain (the core package's
// real postinst text) ends the old process; then the lock is free.
const ROOT = getenv('PVT_TESTS') + '/../..';
const TAG = W + '/pkgtest';
const REC = W + '/pkg.log';
const RPCD_STUB = W + '/pkg-rpcd';
const SERVICE = W + '/pkg-burrow';
const STATE = W + '/pkg-state';
const OLD_FLK = C.APPLY_LOCK_FILE + '.flk';
// What the drain knows burrow's code by, tagged: it only ever finds this
// test's own processes.
const MOD = 'pkgtest' + split(readfile('/proc/self/stat') || '0', ' ')[0] + 'burrow.';
{
	sh('rm -rf ' + PRIV + ' ' + OLD_FLK);
	for (let d in [ TAG, TAG + '/usr', TAG + '/usr/bin', STATE ])
		mkdir(d, 0o755);
	writefile(RPCD_STUB, '#!/bin/sh\necho "rpcd $*" >> ' + REC + '\n[ -e ' + W + '/old.pid ] && kill -0 "$(cat ' + W +
		'/old.pid)" 2>/dev/null && echo "rpcd: the old process still runs" >> ' + REC + '\nexit 0\n');
	writefile(SERVICE, '#!/bin/sh\necho "burrow $*" >> ' + REC + '\ncase "$1" in enabled) exit 0 ;; esac\nexit 0\n');
	chmod(RPCD_STUB, 0o755);
	chmod(SERVICE, 0o755);
	// The old version's apply worker: its lock held by flock on the old
	// file, as 0.2.0 holds it, until it is asked to stop.
	writefile(TAG + '/usr/bin/burrow-apply', '#!/bin/sh\nexec 9>>' + OLD_FLK + '\nflock -x 9\n: > ' + W + '/old.held\n' +
		'trap \'exit 0\' TERM\nwhile :; do /bin/sleep 1 9>&- & wait $!; done\n');
	chmod(TAG + '/usr/bin/burrow-apply', 0o755);
	let mk = readfile(ROOT + '/burrow/Makefile') || '';
	let head = 'define Package/burrow/postinst\n';
	let at = index(mk, head);
	let body = (at >= 0) ? substr(mk, at + length(head)) : '';
	body = substr(body, 0, index(body, '\nendef'));
	body = replace(body, '$$', '$$');
	for (let s in [ [ '/etc/init.d/rpcd', RPCD_STUB ], [ '/etc/init.d/burrow', SERVICE ], [ '\tbin=/usr/bin/burrow-\n',
			'\tbin=' + TAG + '/usr/bin/burrow-\n' ], [ '\tmods=/usr/share/ucode/burrow/\n',
			'\tmods=' + TAG + '/usr/share/ucode/burrow/\n' ], [ '\tmod=burrow.\n', '\tmod=' + MOD + '\n' ],
			[ '\twait_s=30\n', '\twait_s=1\n' ], [ '\tgrace_s=5\n', '\tgrace_s=2\n' ] ]) {
		if (index(body, s[0]) < 0)
			body = null;
		if (body != null)
			body = replace(body, s[0], s[1]);
	}
	let script = W + '/postinst';
	writefile(script, body || 'exit 9\n');
	let old = trim(sh('sh ' + TAG + '/usr/bin/burrow-apply main >/dev/null 2>&1 & echo $!'));
	writefile(W + '/old.pid', old + '\n');
	for (let i = 0; i < 50 && stat(W + '/old.held') == null; i++)
		sleep(100);
	let during = C.acquire_lock(C.APPLY_LOCK_FILE, C.APPLY_MAX_RUNTIME);
	if (during != null)
		C.release_lock(during);
	unlink(REC);
	let out = sh(sprintf('PKG_UPGRADE=1 sh %s configure; echo "rc=$?"', script));
	let gone = stat('/proc/' + old) == null || match(readfile('/proc/' + old + '/stat') || '', /^[0-9]+ \(.*\) Z /) != null;
	let after = C.acquire_lock(C.APPLY_LOCK_FILE, C.APPLY_MAX_RUNTIME);
	let rec = readfile(REC) || '';
	ok('an old version\'s apply holding its lock at the old place: this version\'s apply does not get the lock meanwhile',
		body != null && stat(W + '/old.held') != null && during == null, [ during, out ]);
	ok('the upgrade\'s postinst drains that process before rpcd is reloaded; then the lock is this version\'s',
		index(out, 'rc=0') >= 0 && gone && index(rec, 'rpcd reload') >= 0 && index(rec, 'still runs') < 0 && after != null,
		[ out, rec, gone, after ]);
	if (after != null)
		C.release_lock(after);
	sh('kill -KILL ' + old + ' 2>/dev/null; true');
	// While this version holds the lock, a process of the old version that
	// tries for it (flock on the old file, as 0.2.0 does) does not get it.
	let mine = C.acquire_lock(C.APPLY_LOCK_FILE, C.APPLY_MAX_RUNTIME);
	let theirs = trim(sh(sprintf('flock -xn %s -c "echo taken" || echo busy', OLD_FLK)));
	if (mine != null)
		C.release_lock(mine);
	let theirs_free = trim(sh(sprintf('flock -xn %s -c "echo taken" || echo busy', OLD_FLK)));
	ok('while this version holds the lock, the old version\'s take of it is busy; once let go, it is free',
		mine != null && theirs == 'busy' && theirs_free == 'taken', [ mine, theirs, theirs_free ]);
	sh('rm -f ' + OLD_FLK);
}

// ── the private directory, made before anything of the package runs ────
// After a boot the run directory is empty, and an engine (its user is not
// root) could be first at the name: it is made by the init scripts, by the
// daemon as it starts and by rpcd's plugin as it loads (the publisher's own
// is in test_publish).
{
	let init = function(file, keep) {
		if (!keep)
			sh('rm -rf ' + PRIV);
		return sh(sprintf('cd %s && BURROW_STATE_DIR=%s sh -c \'procd_open_instance() { [ -d "%s" ] && echo "before procd: made" ' +
			'|| echo "before procd: none"; }; procd_set_param() { :; }; procd_close_instance() { :; }; logger() { :; }; ' +
			'chgrp() { :; }; chmod() { :; }; ' +
			'. %s/../files/etc/init.d/%s; start_service\'', W, STATE, PRIV, HERE, file));
	};
	let out = init('burrow');
	let s = lstat(PRIV);
	ok('the service\'s init script makes the private directory, 0700, before procd starts the daemon',
		index(out, 'before procd: made') >= 0 && s != null && s.type == 'directory' && (s.mode & 0o7777) == 0o700, [ out, s ]);
	init('burrow-tunnel');
	s = lstat(PRIV);
	ok('and so does the guards\' init script at boot (before the first publication)', s != null && s.type == 'directory' &&
		(s.mode & 0o7777) == 0o700, s);
	sh('rm -rf ' + PRIV + '; mkdir -m 0755 ' + PRIV);
	out = init('burrow', true);
	ok('one already there is left as it is (its checks are the package\'s, at every use)',
		trim(sh('stat -c %a ' + PRIV)) == '755', out);
	sh('rm -rf ' + PRIV);
	let daemon = readfile(HERE + '/../files/usr/bin/burrow-service') || '';
	let made = index(daemon, '\n_common.private_dir();\n');
	ok('the daemon makes it as it starts, before its first tick', made > 0 && made < index(daemon, '\nuloop.init();\n') &&
		made < index(daemon, '\ntick();\n'));
	sh('rm -rf ' + PRIV);
	let obj = loadfile(global.RPCD)();
	s = lstat(PRIV);
	ok('and rpcd\'s plugin as it loads', obj != null && s != null && s.type == 'directory' && (s.mode & 0o7777) == 0o700, s);
}

// ── the endpoint underlay's reconcile, one at a time ────────────────────
// The daemon starts it in a child at every tick; not while the last one
// still runs, and one that has run long is said once (burrow.service
// job_due).
{
	const S = require('burrow.service');
	let have = type(S.job_due) == 'function';
	let said = [];
	let alive = {};
	let slot = {};
	let due = (now) => have ? S.job_due(slot, (t) => alive[t] === true, now, (m) => push(said, m), 'the uplink job') : null;
	let d1 = due(100);
	slot.task = 'u1';
	alive.u1 = true;
	let d2 = due(130), d3 = due(160);
	let d4 = due(100 + 360), d5 = due(100 + 390);
	alive.u1 = false;
	let d6 = due(100 + 420);
	ok('a tick starts it when none runs, not while the last one runs, and again once it has ended', d1 === true &&
		d2 === false && d3 === false && d4 === false && d5 === false && d6 === true, [ d1, d2, d3, d4, d5, d6 ]);
	ok('one that has run 360 s is said once', length(said) == 1 && index(said[0] || '', 'the uplink job') >= 0, said);
	slot.task = 'u2';
	alive.u2 = true;
	let d7 = due(100 + 420 + 360), d8 = due(100 + 420 + 390);
	ok('the next job of the slot that runs as long is a new one: said too, once', d7 === false && d8 === false &&
		length(said) == 2 && index(said[1] || '', 'the uplink job') >= 0, said);
	let daemon = readfile(HERE + '/../files/usr/bin/burrow-service') || '';
	ok('the daemon starts the endpoint underlay\'s reconcile only when it is due',
		index(daemon, '\tif (_service.job_due(uplink_job, running, _common.clock.now(), log, ') >= 0 &&
		index(daemon, '\t\tuplink_job.task = run_task(function() { _rotate.uplink_reconcile(); });\n') >= 0 &&
		length(split(daemon, '_rotate.uplink_reconcile()')) == 2, null);
}

// ── the private directory's problem, said by the daemon ─────────────────
// The daemon says it at its tick, once per cause and again after the
// directory was usable in between; the children it starts (the endpoint
// underlay's reconcile here) say nothing of it, however many. Each child is
// a process of its own that begins as the daemon's begins (burrow-service
// run_task: the daemon's locks let go first), so it knows nothing of what
// the daemon already said.
{
	const S = require('burrow.service');
	// Ticks of the daemon; before each, `plan[i]` says what is at the
	// private directory's name: 'taken' (a file), or 'taken-after' (the
	// directory there at the tick's own check, the name taken by a file
	// before the child runs).
	let daemon_ticks = function(plan, logf) {
		unlink(logf);
		C.log_to(logf);
		// The daemon's check at its tick (burrow.common private_check).
		let check = () => (type(C.private_check) == 'function') ? C.private_check() : null;
		sh('rm -rf ' + PRIV);
		check();
		let slot = {}, answers = [];
		for (let p in plan) {
			sh('rm -rf ' + PRIV + ((p == 'taken') ? '; : > ' + PRIV : ''));
			check();
			if (p == 'taken-after')
				sh('rm -rf ' + PRIV + '; : > ' + PRIV);
			if (!S.job_due(slot, (t) => false, C.clock.now(), C.log, 'the endpoint underlay\'s reconcile'))
				continue;
			let out = sh(sprintf('timeout -k 1 10 env PVT_TICK_CHILD=%s %s %s -S %s </dev/null', logf, getenv('UCODE'),
				getenv('PVT_UCODE_L'), sourcepath()));
			let a = null;
			try { a = json(trim(out)); } catch (e) { a = { raw: out }; }
			push(answers, a);
		}
		C.log_to('/dev/stderr');
		sh('rm -rf ' + PRIV);
		let lines = filter(split(readfile(logf) || '', '\n'), (l) => index(l, 'the private directory cannot be used') >= 0);
		return { lines: lines, answers: answers };
	};
	let skipped = (r) => length(filter(r.answers, (a) => type(a) == 'object' && type(a.skipped) == 'string' &&
		index(a.skipped, 'the private directory cannot be used') == 0)) == 3;
	let r = daemon_ticks([ 'taken', 'taken', 'taken' ], W + '/ticks.log');
	ok(sprintf('three ticks, the name taken, a reconcile child each: the problem said once in the daemon\'s log (%d lines)',
		length(r.lines)), length(r.lines) == 1 && skipped(r), r);
	r = daemon_ticks([ 'taken-after', 'taken', 'taken' ], W + '/ticks-after.log');
	ok(sprintf('the name taken after the tick\'s check, before its child takes the lock: the child says nothing, the next ' +
		'tick says it (%d lines for three ticks)', length(r.lines)), length(r.lines) == 1 && skipped(r), r);
	let daemon = readfile(HERE + '/../files/usr/bin/burrow-service') || '';
	let at = index(daemon, '\nfunction tick() {\n');
	let check = index(daemon, '\t_common.private_check();\n');
	ok('the daemon checks the private directory first thing at every tick', at > 0 && check > at &&
		check < index(daemon, '\tlet uci = cursor();\n', at) && length(split(daemon, 'private_check(')) == 2);
}

sh('rm -rf ' + W + ' ' + PRIV);
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL LOCK DIRECTORY TESTS PASSED');
exit(fails ? 1 : 0);
