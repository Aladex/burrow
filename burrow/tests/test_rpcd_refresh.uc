#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// rpcd-refresh, the script every burrow package's install and removal scripts
// call to bring rpcd onto the installed code, run here from its real text with
// its paths relocated, under a stand-in rpcd and a stand-in package manager.
//
// A reload of rpcd (SIGHUP) keeps every ucode module file it had open, with
// the ucode of OpenWrt 24.10 and 25.12; each reload leaves them behind, and
// at the limit of open files rpcd loads no ucode object any more. So:
//
// - one refresh per package transaction however many scripts ask, after the
//   package manager has exited, not during it; the scripts return at once and
//   the job keeps none of their output open, nor any other file it was given
//   (LuCI's call holds its own lock on one: a second call waits for it);
// - run under rpcd (a program it runs for a call), after that call has
//   ended as well;
// - only when burrow's code (or LuCI's access list for it) differs from what
//   rpcd was last brought onto;
// - restarted instead of reloaded once rpcd has half its open files in use,
//   with a line in the system log; never restarted when the wait ran out;
// - a second transaction that starts while the job waits is waited for too,
//   even one that has not reached its own script yet, or has none; a call
//   made while the job finishes is still served, also when something else
//   has the lock just then; a request is seen only once it is whole; a job
//   that died, or anything it left, blocks no later one; the job outlives a
//   hangup;
// - what rpcd was brought onto is remembered only once the init script
//   succeeded and rpcd runs, so a refresh that failed is tried again;
// - nothing into a staging root, without rpcd's init script, or without a
//   running rpcd; where no request can be left, a reload right away; it
//   prints nothing and always succeeds.
//
// With BURROW_TEST_BUSYBOX set to a busybox binary, the script is run by its
// ash, the router's shell; otherwise by /bin/sh. Some holds are made with
// points the test inserts into the script: hold-<name> in the work directory
// stops it there until the file is removed.

'use strict';

import { readfile, writefile, unlink, popen, chmod, mkdir, stat, readlink } from 'fs';

let fails = 0;
function ok(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}
function same(a, b) {
	return sprintf('%J', a) == sprintf('%J', b);
}

const PID = split(readfile('/proc/self/stat') || '0', ' ')[0];
const RUN = getenv('BURROW_RUN_DIR');
const ROOT = getenv('PVT_TESTS') + '/../..';
const W = RUN + '/rpcd-refresh-' + PID;
// The stand-ins' names: their own, so that only this run's are ever found,
// for rpcd, opkg, apk and LuCI's package-manager-call.
const NAME = substr('rpcdt' + PID, 0, 15);
const OPKG = substr('opkgt' + PID, 0, 15);
const APK = substr('apkt' + PID, 0, 15);
const CALL = substr('pmcallt' + PID, 0, 15);
const CALLS = W + '/calls';
const REQ = W + '/run/burrow-rpcd.req';
const LOCK = W + '/run/burrow-rpcd.lock';
const STAMP = W + '/run/burrow-rpcd.stamp';
const HELPER = W + '/rpcd-refresh';
const RPCD_PID = W + '/rpcd.pid';
const WAIT_S = 10;
const BUSYBOX = getenv('BURROW_TEST_BUSYBOX');

function sh(cmd) {
	let p = popen(cmd + ' 2>&1; echo "rc=$?"', 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	return out;
}
function nap(s) {
	system('/bin/sleep ' + s);
}
function calls() {
	let t = trim(readfile(CALLS) || '');
	return length(t) ? split(t, '\n') : [];
}
function alive(pid) {
	let st = readfile('/proc/' + pid + '/stat');
	let at = st ? rindex(st, ')') : -1;
	return at > 0 && substr(trim(substr(st, at + 1)), 0, 1) != 'Z';
}

system('rm -rf ' + W);
for (let d in [ W, W + '/run', W + '/init', W + '/bin', W + '/slow', W + '/nob', W + '/other', W + '/luci', W + '/share', W + '/share/rpcd', W + '/share/rpcd/ucode',
                W + '/share/rpcd/acl.d', W + '/share/ucode', W + '/share/ucode/burrow', W + '/share/ucode/burrow/provider' ])
	mkdir(d, 0o755);

// The script with its paths relocated and its wait shortened; null when one
// of them is not where the test expects it.
function relocated(init) {
	let s = readfile(ROOT + '/burrow/files/usr/libexec/burrow-rpcd-refresh');
	if (!s)
		return null;
	let hold = 'hold_at() {\n\t[ -e ' + W + '/hold-$1 ] || return 0\n\t: > ' + W + '/held-$1\n' +
		'\twhile [ -e ' + W + '/hold-$1 ]; do /bin/sleep 0.05; done\n}\n';
	for (let r in [ [ '\nrpcd=rpcd\n', '\nrpcd=' + NAME + '\n' ], [ '\nwait_s=1800\n', '\nwait_s=' + WAIT_S + '\n' + hold ],
	                [ "\npms='opkg apk'\n", "\npms='" + OPKG + ' ' + APK + "'\n" ],
	                [ '\ncall=package-manager\n', '\ncall=' + CALL + '\n' ],
	                [ '\t\tflock -u 9\n', '\t\thold_at unlock\n\t\tflock -u 9\n' ],
	                [ 'echo "$waits" > ', '{ hold_at request; echo "$waits"; } > ' ],
	                [ '#!/bin/sh\n', '#!' + (BUSYBOX ? BUSYBOX + ' ash' : '/bin/sh') + '\n' ] ]) {
		if (index(s, r[0]) < 0)
			return null;
		s = replace(s, r[0], r[1]);
	}
	s = replace(s, /\/etc\/init\.d\/rpcd/g, init || (W + '/init/rpcd'));
	s = replace(s, /\/var\/run\//g, W + '/run/');
	s = replace(s, /\/usr\/share\//g, W + '/share/');
	s = replace(s, /logger -t burrow/g, W + '/bin/logger');
	// The suite's `sleep` is instant; the job's polling must really wait.
	s = replace(s, /\bsleep 1\b/g, '/bin/sleep 1');
	return (index(s, '/etc/') >= 0 || index(s, '/var/') >= 0 || index(s, '/usr/') >= 0) ? null : s;
}
let text = relocated();
printf('# the script run by %s\n', BUSYBOX ? BUSYBOX + ' ash' : '/bin/sh');
ok('the script names no path the test cannot relocate, and has its names and wait to replace', text != null);
writefile(HELPER, text || 'exit 0\n');
chmod(HELPER, 0o755);

// rpcd's init script records what it is asked; a restart ends the stand-in
// and starts a new one, as procd would. With fail-init it fails and does
// nothing; with noop-restart a restart succeeds and does nothing; with
// reload-dies rpcd ends on a reload and procd starts a new one; with
// slow-reload a reload takes 2 s, with slow-restart a restart 2 s more once
// the new rpcd runs; with check-lock it records "lock free" when nothing has
// the script's lock.
writefile(W + '/init/rpcd', '#!/bin/sh\necho "rpcd $*" >> ' + CALLS + '\n' +
	'[ -e ' + W + '/check-lock ] && flock -n ' + LOCK + ' true && echo "lock free" >> ' + CALLS + '\n' +
	'[ "$1" = reload ] && [ -e ' + W + '/slow-reload ] && /bin/sleep 2\n' +
	'[ -e ' + W + '/fail-init ] && exit 1\n' +
	'[ "$1" = restart ] && [ -e ' + W + '/noop-restart ] && exit 0\n' +
	'if [ "$1" = restart ] || { [ "$1" = reload ] && [ -e ' + W + '/reload-dies ]; }; then\n' +
	'\tkill $(cat ' + RPCD_PID + '); ' + W + '/bin/' + NAME + ' 3 </dev/null >/dev/null 2>&1 &\nfi\n' +
	'[ "$1" = restart ] && [ -e ' + W + '/slow-restart ] && /bin/sleep 2\nexit 0\n');
writefile(W + '/bin/logger', '#!/bin/sh\necho "log $*" >> ' + CALLS + '\n');
// The stand-in rpcd: `n` files open in all under a limit of 64; with a
// command after it, runs that as a child (a call) and goes on.
writefile(W + '/bin/' + NAME, '#!/usr/bin/python3\nimport os, sys, time, resource, subprocess\n' +
	'resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))\n' +
	'open("' + RPCD_PID + '", "w").write(str(os.getpid()))\n' +
	'fds = []\nwhile len(os.listdir("/proc/self/fd")) - 1 < int(sys.argv[1]):\n    fds.append(os.open("/dev/null", os.O_RDONLY))\n' +
	'if len(sys.argv) > 2:\n    subprocess.call(sys.argv[2:], stdin=subprocess.DEVNULL)\n' +
	'time.sleep(120)\n');
// The jobs: the script's processes that have its lock file open (on fd 9,
// or wherever the shell keeps fd 9 while a command runs without it).
const JOBS = 'for d in /proc/[0-9]*; do tr "\\0" " " 2>/dev/null < $d/cmdline | grep -qF ' + HELPER + ' || continue; ' +
	'for f in $d/fd/*; do [ "$(readlink $f 2>/dev/null)" = ' + LOCK + ' ] && { echo ${d#/proc/}; break; }; done; done';
// The stand-in package managers: each runs an install script `count` times
// (the script calls rpcd-refresh, as the packages' scripts do), records
// that, lingers `linger` seconds and records its exit. `hup` sends the job
// a hangup meanwhile; `out` records every file the job has open and how many
// jobs there are; `slow` takes 3 s before its scripts.
function pm_script(name) {
	writefile(W + '/bin/' + name, '#!/bin/sh\n' +
		'linger=$1; count=$2; tag=$3; extra=$4\n' +
		'[ "$extra" = slow ] && /bin/sleep 3\n' +
		'i=0; while [ $i -lt $count ]; do sh -c "' + HELPER + '"; i=$((i + 1)); done\n' +
		'echo "hooks done$tag" >> ' + CALLS + '\n' +
		'j=$(' + JOBS + ')\n' +
		'[ "$extra" = out ] && echo "job $(for f in /proc/$j/fd/*; do readlink $f; done | sort -u | tr \'\\n\' \' \')" >> ' + CALLS + '\n' +
		'[ "$extra" = out ] && echo "jobs $(echo $j | wc -w)" >> ' + CALLS + '\n' +
		'[ "$extra" = hup ] && kill -HUP $j\n' +
		'/bin/sleep $linger\n' +
		'echo "pm exit$tag" >> ' + CALLS + '\n');
	chmod(W + '/bin/' + name, 0o755);
}
pm_script(OPKG);
pm_script(APK);
// LuCI's package-manager-call: runs opkg, then answers a while later.
writefile(W + '/bin/' + CALL, '#!/bin/sh\n' + W + '/bin/' + OPKG + ' 0 1\n/bin/sleep 2\n' +
	'echo "call answered" >> ' + CALLS + '\n');
// The same, running apk for a second transaction: one whose scripts are
// slow to start, and one with no burrow package in it.
writefile(W + '/slow/' + CALL, '#!/bin/sh\n/bin/sleep 0.5\n' + W + '/bin/' + APK + ' 0 1 " B" slow\n/bin/sleep 1\n' +
	'echo "call answered B" >> ' + CALLS + '\n');
writefile(W + '/nob/' + CALL, '#!/bin/sh\n/bin/sleep 0.5\n' + W + '/bin/' + APK + ' 2 0 " B"\n/bin/sleep 1\n' +
	'echo "call answered B" >> ' + CALLS + '\n');
for (let f in [ 'bin/', 'slow/', 'nob/' ])
	chmod(W + '/' + f + CALL, 0o755);
// Another program rpcd runs for a call (not package-manager-call), that runs
// opkg and answers a while later.
const OTHER = W + '/other/' + substr('xcallt' + PID, 0, 15);
writefile(OTHER, '#!/bin/sh\n' + W + '/bin/' + OPKG + ' 0 1\n/bin/sleep 2\necho "call answered" >> ' + CALLS + '\n');
chmod(OTHER, 0o755);
for (let f in [ 'init/rpcd', 'bin/logger', 'bin/' + NAME ])
	chmod(W + '/' + f, 0o755);

function code(v) {
	writefile(W + '/share/rpcd/ucode/burrow.uc', '// object ' + v + '\n');
	writefile(W + '/share/ucode/burrow/common.uc', '// common ' + v + '\n');
	writefile(W + '/share/rpcd/acl.d/luci-app-burrow.json', '{}\n');
}
// A stand-in rpcd with `n` files open, running; its pid.
let rpcd_proc = null;
// Every stand-in rpcd ended.
function end_rpcd() {
	system('for d in /proc/[0-9]*; do [ "$(cat $d/comm 2>/dev/null)" = ' + NAME + ' ] && kill ${d#/proc/}; done; true');
}
function start_rpcd(n, child) {
	end_rpcd();
	unlink(RPCD_PID);
	let p = popen(sprintf('%s/bin/%s %d %s </dev/null >/dev/null 2>&1 & echo $!', W, NAME, n, child || ''), 'r');
	rpcd_proc = p ? trim(p.read('line') || '') : '';
	if (p)
		p.close();
	for (let i = 0; i < 100 && !(readfile(RPCD_PID) && readfile('/proc/' + rpcd_proc + '/comm') == NAME + '\n'); i++)
		nap(0.05);
	return rpcd_proc;
}
// No job (its lock free), and no request left.
function idle() {
	return sh('set -- ' + REQ + '/r.*; [ -e "$1" ] && echo request; flock -n ' + LOCK + ' true || echo job') == 'rc=0';
}
// Wait for the job to be done, up to `s` seconds.
function settle(s) {
	for (let i = 0; i < s * 10 && !idle(); i++)
		nap(0.1);
	return idle();
}
// The rpcd actions recorded.
function acts(c) {
	return filter(c, (x) => index(x, 'rpcd ') == 0);
}
// The stand-in rpcd running now, once it is not `old`: a restart's new one
// is found by its name before it has written its pid.
function current(old) {
	let now = '';
	for (let i = 0; i < 50; i++) {
		now = trim(readfile(RPCD_PID) || '');
		if (now != old && readfile('/proc/' + now + '/comm') == NAME + '\n')
			break;
		nap(0.1);
	}
	return now;
}
function reset() {
	unlink(CALLS);
}
function sig_stamp() {
	return trim(readfile(STAMP) || '');
}

code(1);
start_rpcd(3);

// ── one refresh per transaction, after it ──
reset();
let out = sh(W + '/bin/' + OPKG + ' 2 3 "" out');
let done = settle(5);
let c = calls();
ok('three scripts in one opkg transaction: one reload, after opkg has exited',
	done && same(filter(c, (x) => index(x, 'job') != 0), [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', c));
ok('one job for the three', index(c, 'jobs 1') >= 0, sprintf('%J', c));
ok('the scripts print nothing and return while opkg runs', out == 'rc=0', out);
let jobout = filter(c, (x) => index(x, 'job ') == 0)[0] || '';
ok('the job keeps none of the package manager\'s input or output open, nor any other file but its lock',
	jobout == 'job /dev/null ' + LOCK + ' ', jobout);
ok('and remembers what rpcd was brought onto: its pid and the code',
	match(sig_stamp(), regexp('^' + rpcd_proc + ' [0-9a-f]{32}')) != null, sig_stamp());

reset();
sh(W + '/bin/' + OPKG + ' 1 2');
settle(5);
ok('another transaction with the same code: rpcd is left alone', same(calls(), [ 'hooks done', 'pm exit' ]),
	sprintf('%J', calls()));

reset();
writefile(W + '/share/ucode/burrow/provider/x.uc', '// a provider\n');
sh(W + '/bin/' + APK + ' 1 2');
settle(5);
ok('a provider module added, through apk: one reload after apk has exited',
	same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', calls()));

reset();
writefile(W + '/share/rpcd/acl.d/luci-app-burrow.json', '{ "changed": true }\n');
sh(W + '/bin/' + OPKG + ' 0 1');
settle(5);
ok('LuCI\'s access list for burrow changed: one reload', same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]),
	sprintf('%J', calls()));

reset();
unlink(W + '/share/ucode/burrow/provider/x.uc');
unlink(W + '/share/rpcd/ucode/burrow.uc');
sh(W + '/bin/' + OPKG + ' 0 1');
settle(5);
ok('files removed: one reload, so the object is no longer served', same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]),
	sprintf('%J', calls()));

// ── restarted when half its files are in use ──
code(2);
let old = start_rpcd(40);
reset();
sh(W + '/bin/' + OPKG + ' 1 2');
settle(15);
c = calls();
ok('rpcd with 40 of 64 files open: restarted instead of reloaded, once, after opkg, with a line in the log',
	length(c) == 4 && same(slice(c, 0, 2), [ 'hooks done', 'pm exit' ]) && index(c[2], 'log rpcd has ') == 0 &&
	index(c[2], ' of 64 files open') > 0 && c[3] == 'rpcd restart', sprintf('%J', c));
let now = current(old);
ok('and remembers the new rpcd', now != old && index(sig_stamp(), now + ' ') == 0, sprintf('%s %s', now, sig_stamp()));
rpcd_proc = now;
// A job killed while rpcd restarts never lets go of its lock itself; the
// lock is gone with it only if nothing the restart started has it too (the
// stand-in init script starts the new rpcd itself, so that one would keep
// whatever the init script was given).
code(40);
old = start_rpcd(40);
reset();
writefile(W + '/slow-restart', '');
sh(HELPER);
for (let i = 0; i < 100 && index(calls(), 'rpcd restart') < 0; i++)
	nap(0.05);
let killed = split(sh(JOBS), '\n')[0];
system('kill -KILL ' + killed + ' 2>/dev/null');
unlink(W + '/slow-restart');
rpcd_proc = current(old);
nap(2.5);
code(41);
reset();
sh(HELPER);
settle(5);
ok('a job killed while rpcd restarts: the next call is served all the same', index(killed, 'rc=') != 0 &&
	same(calls(), [ 'rpcd reload' ]), sprintf('%s %J', killed, calls()));

// ── run from LuCI ──
code(3);
reset();
start_rpcd(3, W + '/bin/' + CALL);
for (let i = 0; i < 100 && index(calls(), 'call answered') < 0; i++)
	nap(0.1);
settle(5);
ok('run from LuCI: reloaded only once the rpcd call that ran opkg has answered',
	same(calls(), [ 'hooks done', 'pm exit', 'call answered', 'rpcd reload' ]), sprintf('%J', calls()));

code(30);
reset();
start_rpcd(3, OTHER);
for (let i = 0; i < 100 && index(calls(), 'call answered') < 0; i++)
	nap(0.1);
settle(5);
ok('run from another program rpcd runs for a call: reloaded only once it has answered',
	same(calls(), [ 'hooks done', 'pm exit', 'call answered', 'rpcd reload' ]), sprintf('%J', calls()));

// ── a package manager that does not end ──
code(4);
start_rpcd(40);
reset();
let t0 = time();
let p = popen(W + '/bin/' + OPKG + ' ' + (WAIT_S + 4) + ' 1 >/dev/null 2>&1', 'r');
for (let i = 0; i < (WAIT_S + 3) * 10 && length(filter(calls(), (x) => index(x, 'rpcd ') == 0)) == 0; i++)
	nap(0.1);
c = calls();
ok(sprintf('opkg still running after the wait (%d s): reloaded then, never restarted', WAIT_S),
	same(c, [ 'hooks done', 'rpcd reload' ]) && time() - t0 >= WAIT_S - 1, sprintf('%J after %d s', c, time() - t0));
if (p)
	p.close();
settle(5);

// ── two transactions, the second while the job waits ──
code(5);
start_rpcd(3);
reset();
let a = popen(W + '/bin/' + OPKG + ' 2 1 " A" >/dev/null 2>&1', 'r');
nap(0.5);
let b = popen(W + '/bin/' + APK + ' 4 1 " B" >/dev/null 2>&1', 'r');
if (a)
	a.close();
if (b)
	b.close();
settle(5);
c = calls();
ok('a second transaction while the job waits: one reload, after both',
	length(c) == 5 && c[4] == 'rpcd reload' && index(c, 'pm exit A') >= 0 && index(c, 'pm exit B') >= 0, sprintf('%J', c));

// ── the job outlives a hangup ──
code(6);
reset();
sh(W + '/bin/' + OPKG + ' 2 1 "" hup');
settle(5);
ok('the job outlives a hangup sent while it waits', same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]),
	sprintf('%J', calls()));

// ── a job that died, and what one may leave ──
code(7);
reset();
p = popen(W + '/bin/' + OPKG + ' 3 1 >/dev/null 2>&1', 'r');
let job = '';
for (let i = 0; i < 50 && job == ''; i++) {
	job = split(sh(JOBS), '\n')[0];
	if (index(job, 'rc=') == 0)
		job = '';
	nap(0.1);
}
system('kill -KILL ' + job + ' 2>/dev/null');
if (p)
	p.close();
reset();
sh(W + '/bin/' + OPKG + ' 1 1');
settle(5);
ok('a job killed while it waits does not stop the next transaction\'s refresh', job != '' &&
	same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%s %J', job, calls()));

// Left behind: requests nobody took, one half written, the lock file, and the
// directory of an earlier version of the script with no job in it.
code(8);
reset();
system('mkdir -p ' + REQ + ' ' + W + '/run/burrow-rpcd; echo 999999 > ' + REQ + '/r.999999; echo > ' + REQ +
	'/.r.999998; : > ' + LOCK + '; echo 999997 > ' + W + '/run/burrow-rpcd/again');
out = sh(HELPER);
done = settle(5);
ok('what a crash may leave stops nothing: one reload, and no request left', out == 'rc=0' && done &&
	same(calls(), [ 'rpcd reload' ]), sprintf('%s %J', out, calls()));
system('rm -rf ' + W + '/run/burrow-rpcd');

// ── another transaction while the job waits, run from LuCI ──
// rpcd has 40 of 64 files open, so its refresh is a restart, which would
// lose the answer of a LuCI call still running. A transaction (A) ends while
// LuCI runs another (B) through rpcd.
code(9);
old = start_rpcd(40, W + '/slow/' + CALL);
reset();
sh(W + '/bin/' + OPKG + ' 0.5 1 " A"');
for (let i = 0; i < 150 && index(calls(), 'call answered B') < 0; i++)
	nap(0.1);
settle(15);
c = calls();
let at = index(c, 'call answered B');
ok('B\'s scripts start only after A has ended: rpcd restarted once, after B\'s call has answered',
	at > 0 && same(acts(c), [ 'rpcd restart' ]) && index(c, 'rpcd restart') > at, sprintf('%J', c));
rpcd_proc = current(rpcd_proc);
code(10);
start_rpcd(40, W + '/nob/' + CALL);
reset();
sh(W + '/bin/' + OPKG + ' 0.5 1 " A"');
for (let i = 0; i < 150 && index(calls(), 'call answered B') < 0; i++)
	nap(0.1);
settle(15);
c = calls();
at = index(c, 'call answered B');
ok('B has no burrow package: rpcd restarted once, after B\'s call has answered',
	at > 0 && same(acts(c), [ 'rpcd restart' ]) && index(c, 'rpcd restart') > at, sprintf('%J', c));
rpcd_proc = current(rpcd_proc);

// ── a refresh that failed ──
code(11);
start_rpcd(3);
let before = sig_stamp();
reset();
writefile(W + '/fail-init', '');
out = sh(HELPER);
settle(5);
unlink(W + '/fail-init');
ok('the init script fails the reload: nothing remembered', same(calls(), [ 'rpcd reload' ]) && sig_stamp() == before,
	sprintf('%J %s', calls(), sig_stamp()));
reset();
out = sh(HELPER);
settle(5);
ok('so the next call reloads again, and remembers it', same(calls(), [ 'rpcd reload' ]) &&
	index(sig_stamp(), rpcd_proc + ' ') == 0, sprintf('%J %s', calls(), sig_stamp()));
code(12);
before = sig_stamp();
reset();
writefile(W + '/reload-dies', '');
sh(HELPER);
settle(5);
unlink(W + '/reload-dies');
ok('rpcd ends on the reload: nothing remembered', same(calls(), [ 'rpcd reload' ]) && sig_stamp() == before,
	sprintf('%J %s', calls(), sig_stamp()));
rpcd_proc = current(rpcd_proc);
code(13);
old = start_rpcd(40);
before = sig_stamp();
reset();
writefile(W + '/fail-init', '');
sh(HELPER);
settle(15);
unlink(W + '/fail-init');
ok('the init script fails the restart: nothing remembered', same(acts(calls()), [ 'rpcd restart' ]) &&
	sig_stamp() == before && alive(old), sprintf('%J %s', calls(), sig_stamp()));
reset();
writefile(W + '/noop-restart', '');
sh(HELPER);
settle(15);
unlink(W + '/noop-restart');
ok('the restart leaves the old rpcd running: nothing remembered', same(acts(calls()), [ 'rpcd restart' ]) &&
	sig_stamp() == before && alive(old), sprintf('%J %s', calls(), sig_stamp()));
reset();
sh(HELPER);
settle(15);
now = current(old);
ok('the next call restarts it, and remembers the new rpcd', same(acts(calls()), [ 'rpcd restart' ]) && now != old &&
	index(sig_stamp(), now + ' ') == 0, sprintf('%J %s', calls(), sig_stamp()));
rpcd_proc = now;

// ── without flock ──
code(14);
start_rpcd(3);
writefile(W + '/no-flock', replace(text, 'type flock ', 'type flock-missing '));
chmod(W + '/no-flock', 0o755);
reset();
out = sh(W + '/no-flock');
ok('without flock: rpcd reloaded right away, nothing printed', text != null && index(text, 'type flock ') > 0 &&
	out == 'rc=0' && same(calls(), [ 'rpcd reload' ]), sprintf('%s %J', out, calls()));

// ── a request while the job finishes ──
// Made while the job reloads rpcd (a reload of 2 s here): the job has taken
// every request it will see before that, and holds the lock, so this call
// starts no job of its own; the job finds the request once it has let go of
// the lock.
code(31);
start_rpcd(3);
reset();
writefile(W + '/slow-reload', '');
sh(HELPER);
ok('a call returns while its job still runs, though its output is read to the end',
	sh('flock -n ' + LOCK + ' true') != 'rc=0');
for (let i = 0; i < 50 && index(calls(), 'rpcd reload') < 0; i++)
	nap(0.05);
code(32);
out = sh(HELPER);
unlink(W + '/slow-reload');
done = settle(8);
ok('a call made while the job reloads rpcd: served by it, a second reload for the new code',
	done && out == 'rc=0' && same(calls(), [ 'rpcd reload', 'rpcd reload' ]), sprintf('%s %J', out, calls()));

// ── at exactly half its files ──
code(42);
start_rpcd(31);
reset();
sh(HELPER);
settle(5);
ok('rpcd with 31 of 64 files open: reloaded', same(calls(), [ 'rpcd reload' ]), sprintf('%J', calls()));
code(43);
old = start_rpcd(32);
reset();
sh(HELPER);
settle(15);
c = calls();
ok('rpcd with 32 of 64: restarted', same(acts(c), [ 'rpcd restart' ]) && index(c[0], 'log rpcd has 32 of 64 ') == 0,
	sprintf('%J', c));
rpcd_proc = current(old);

// Wait for a hold point to be reached; true once it is.
function held(name) {
	for (let i = 0; i < 100 && stat(W + '/held-' + name) == null; i++)
		nap(0.05);
	return stat(W + '/held-' + name) != null;
}
function wait_call(line, s) {
	for (let i = 0; i < s * 10 && index(calls(), line) < 0; i++)
		nap(0.1);
	return index(calls(), line) >= 0;
}

// ── a call made just before the job lets go of the lock ──
// The job is held right before it lets go; a call made then finds the lock
// had, and leaves its request to it. With check-lock the init script records
// a reload made without the lock.
code(44);
start_rpcd(3);
reset();
writefile(W + '/check-lock', '');
writefile(W + '/hold-unlock', '');
sh(HELPER);
let reached = held('unlock');
code(45);
out = sh(HELPER);
unlink(W + '/hold-unlock');
done = settle(8);
unlink(W + '/check-lock');
ok('a call made just before the job lets go of the lock: served by it, a second reload, the lock held all along',
	reached && done && out == 'rc=0' && same(calls(), [ 'rpcd reload', 'rpcd reload' ]), sprintf('%s %J', out, calls()));

// The same, and when the job asks for the lock again something else has it
// (as the packages' scripts' check of it, or this test's, does for an
// instant): the request is still served.
code(46);
reset();
unlink(W + '/held-unlock');
writefile(W + '/hold-unlock', '');
sh(HELPER);
reached = held('unlock');
code(47);
sh(HELPER);
system('sh -c \'exec 8>>' + LOCK + '; flock 8; : > ' + W + '/other-held; exec /bin/sleep 1.5\' </dev/null >/dev/null 2>&1 &');
nap(0.2);
unlink(W + '/hold-unlock');
for (let i = 0; i < 50 && stat(W + '/other-held') == null; i++)
	nap(0.05);
done = settle(10);
ok('the lock had elsewhere when the job asks for it again: the request is still served',
	reached && stat(W + '/other-held') != null && done && same(calls(), [ 'rpcd reload', 'rpcd reload' ]),
	sprintf('%J', calls()));
unlink(W + '/other-held');

// ── a request is taken only once it is whole ──
// rpcd has 40 of 64 files open, so its refresh is a restart. A transaction
// (A) runs; meanwhile a program rpcd runs for a call makes a request and is
// held after creating its file, before writing it, while the job looks. A
// ends a second after the call has gone on, the call answers 4 s after.
code(48);
old = start_rpcd(40);
reset();
p = popen(W + '/bin/' + OPKG + ' 30 1 " A" </dev/null >/dev/null 2>&1 & echo $!', 'r');
let pm_a = p ? trim(p.read('line') || '') : '';
if (p)
	p.close();
wait_call('hooks done A', 5);
unlink(W + '/held-request');
writefile(W + '/hold-request', '');
writefile(W + '/reqcall', '#!/bin/sh\n' + HELPER + '\n/bin/sleep 4\necho "call answered" >> ' + CALLS + '\n');
chmod(W + '/reqcall', 0o755);
start_rpcd(40, W + '/reqcall');
reached = held('request');
nap(1.5);
unlink(W + '/hold-request');
nap(1);
system('kill ' + pm_a + ' 2>/dev/null');
wait_call('call answered', 10);
settle(15);
c = calls();
at = index(c, 'call answered');
ok('a request half written is not taken: rpcd restarted once, after the call that made it has answered',
	reached && at > 0 && same(acts(c), [ 'rpcd restart' ]) && index(c, 'rpcd restart') > at, sprintf('%J', c));
rpcd_proc = current(rpcd_proc);

// ── a job killed while it sleeps ──
// A call made right after: the job's sleep, still running, has no part in
// the lock, so the call starts the next job.
code(49);
start_rpcd(3);
reset();
system(W + '/bin/' + OPKG + ' 3 1 " A" </dev/null >/dev/null 2>&1 &');
wait_call('hooks done A', 5);
nap(0.3);
job = split(sh(JOBS), '\n')[0];
system('kill -KILL ' + job + ' 2>/dev/null');
out = sh(HELPER);
wait_call('pm exit A', 8);
settle(5);
c = calls();
ok('a job killed while it sleeps: a call made right after starts the next one, which reloads after opkg',
	index(job, 'rc=') != 0 && out == 'rc=0' && same(acts(c), [ 'rpcd reload' ]) &&
	index(c, 'rpcd reload') > index(c, 'pm exit A'), sprintf('%s %J', job, c));

// ── two LuCI package operations at once ──
// LuCI's package-manager-call takes its own lock on a file, on fd 200, which
// the package manager, its scripts and so this script inherit; a second call
// waits for that lock. It runs as soon as the first has ended, not when the
// job is done.
writefile(W + '/luci/' + CALL, '#!/bin/sh\n(\n\tflock -x 200\n\techo "pm start$1" >> ' + CALLS + '\n' +
	'\t' + W + '/bin/' + OPKG + ' 1 1 "$1"\n) 200>' + W + '/ipkg.lock\nrm -f ' + W + '/ipkg.lock\n' +
	'echo "call answered$1" >> ' + CALLS + '\n');
chmod(W + '/luci/' + CALL, 0o755);
code(50);
start_rpcd(3);
reset();
system(W + '/luci/' + CALL + ' " A" </dev/null >/dev/null 2>&1 &');
wait_call('hooks done A', 5);
system(W + '/luci/' + CALL + ' " B" </dev/null >/dev/null 2>&1 &');
nap(0.3);
let kept = sh('j=$(' + JOBS + '); echo "jobs $(echo $j | wc -w), files of LuCI\'s lock $(for d in $j; do ' +
	'for f in /proc/$d/fd/*; do readlink $f; done; done | grep -c ipkg.lock)"');
wait_call('call answered A', 5);
let t1 = time();
let started = wait_call('pm start B', WAIT_S + 5);
let late_b = time() - t1;
wait_call('call answered B', 10);
settle(5);
c = calls();
ok('the job keeps no file LuCI\'s call locks', kept == 'jobs 1, files of LuCI\'s lock 0\nrc=0', kept);
ok('a second LuCI call waiting for its lock runs once the first has answered, not once the job is done',
	started && late_b < 3, sprintf('%d s %J', late_b, c));
ok('and rpcd is reloaded once, after both', same(acts(c), [ 'rpcd reload' ]) &&
	index(c, 'rpcd reload') > index(c, 'call answered B'), sprintf('%J', c));

// ── where no request can be left ──
code(51);
reset();
system('rm -rf ' + REQ + '; : > ' + REQ);
out = sh(HELPER);
nap(1.5);
ok('the request cannot be written: rpcd reloaded right away, nothing printed', out == 'rc=0' &&
	same(calls(), [ 'rpcd reload' ]), sprintf('%s %J', out, calls()));
system('rm -f ' + REQ + '; mv ' + LOCK + ' ' + LOCK + '.was; mkdir ' + LOCK);
code(52);
reset();
out = sh(HELPER);
nap(1.5);
ok('the lock cannot be opened: rpcd reloaded right away, nothing printed', out == 'rc=0' &&
	same(calls(), [ 'rpcd reload' ]), sprintf('%s %J', out, calls()));
system('rmdir ' + LOCK + '; mv ' + LOCK + '.was ' + LOCK);
reset();
sh(HELPER);
settle(5);
ok('and the request it left is served by the next call\'s job', same(calls(), [ 'rpcd reload' ]) && idle(),
	sprintf('%J', calls()));

// ── an ended package manager not reaped yet ──
code(33);
old = start_rpcd(40);
reset();
// A process that keeps, unreaped for 30 s, a child named as opkg that ended.
writefile(W + '/zombie', 'import ctypes, os, time\n' +
	'if os.fork() == 0:\n' +
	'    os.setsid()\n' +
	'    null = os.open("/dev/null", os.O_RDWR)\n' +
	'    for fd in (0, 1, 2):\n' +
	'        os.dup2(null, fd)\n' +
	'    if os.fork() == 0:\n' +
	'        ctypes.CDLL(None).prctl(15, b"' + OPKG + '", 0, 0, 0)\n' +
	'        os._exit(0)\n' +
	'    time.sleep(30)\n' +
	'    os._exit(0)\n' +
	'time.sleep(0.3)\n');
sh('python3 ' + W + '/zombie');
t0 = time();
sh(HELPER);
settle(15);
ok('an ended opkg its parent has not reaped is not waited for: rpcd restarted at once',
	same(acts(calls()), [ 'rpcd restart' ]) && time() - t0 < WAIT_S, sprintf('%J after %d s', calls(), time() - t0));
rpcd_proc = current(old);

// ── without a package manager ──
code(15);
reset();
out = sh(HELPER);
settle(5);
ok('run by hand: one reload right away, and nothing printed', out == 'rc=0' && same(calls(), [ 'rpcd reload' ]),
	sprintf('%s %J', out, calls()));

// ── when nothing is done ──
code(16);
reset();
system('rm -rf ' + REQ);
out = sh('IPKG_INSTROOT=' + W + '/staging ' + HELPER);
nap(1.5);
ok('into a staging root: nothing, not even a job', out == 'rc=0' && same(calls(), []) && stat(REQ) == null,
	sprintf('%s %J', out, calls()));
writefile(W + '/no-init', relocated(W + '/no-such-rpcd'));
chmod(W + '/no-init', 0o755);
out = sh(W + '/no-init');
nap(1.5);
ok('without rpcd\'s init script: nothing', out == 'rc=0' && same(calls(), []) && stat(REQ) == null,
	sprintf('%s %J', out, calls()));
end_rpcd();
for (let i = 0; i < 50 && alive(rpcd_proc); i++)
	nap(0.1);
before = sig_stamp();
out = sh(HELPER);
settle(5);
ok('with no rpcd running: nothing asked of it, and nothing remembered', out == 'rc=0' && same(calls(), []) &&
	sig_stamp() == before, sprintf('%s %J', out, calls()));

// ── the packages' own scripts, one transaction ──
// Every burrow package's install script, as the Makefiles carry it, run by
// one opkg: the core, the five providers and luci-app-burrow, the upgrade of
// all of them that used to reload rpcd seven times. Then their removal: the
// providers' postrm, and the core's prerm and postrm, the last one without
// rpcd-refresh (its files are gone by then).
function script_of(makefile, pkg, kind) {
	let mk = readfile(ROOT + '/' + makefile) || '';
	let head = sprintf('define Package/%s/%s\n', pkg, kind);
	let at = index(mk, head);
	if (at < 0)
		return null;
	let body = substr(mk, at + length(head));
	return replace(substr(body, 0, index(body, '\nendef')), '$$', '$$');
}
function hook(makefile, pkg, kind, refresh) {
	let s = script_of(makefile, pkg, kind);
	if (s == null)
		return null;
	// First, the core postrm's run directories: this run's own directory may
	// be under a /tmp/burrow-* too, and is not to be taken for one of them.
	s = replace(s, /\/tmp\/burrow/g, W + '/tmp-burrow');
	s = replace(s, /\/usr\/libexec\/burrow-rpcd-refresh/g, refresh || HELPER);
	s = replace(s, /\/var\/run\/burrow-rpcd/g, W + '/run/burrow-rpcd');
	s = replace(s, /\/etc\/init\.d\/rpcd/g, W + '/init/rpcd');
	s = replace(s, /\/etc\/init\.d\//g, W + '/init/');
	s = replace(s, /\/usr\/lib\/opkg\/info\//g, W + '/opkg/');
	s = replace(s, /\/lib\/apk\/packages\//g, W + '/apk/');
	s = replace(s, /\/etc\/burrow/g, W + '/etc-burrow');
	s = replace(s, /\/usr\/bin\/burrow-uplink/g, '/bin/true');
	s = replace(s, /\/tmp\/luci-/g, W + '/luci-');
	// The core's postrm: the user database and its locks, relocated as well
	// (an empty database: nothing to take out).
	s = replace(s, /\/var\/lock\//g, W + '/lock/');
	s = replace(s, /\/bin\/lock /g, '/bin/true ');
	s = replace(s, /\/etc\/(passwd|shadow|group)/g, (m, f) => W + '/userdb/' + f);
	return (index(s, '/etc/') >= 0 || index(s, '/var/') >= 0) ? null : s;
}
// The service, stopped: asked, it says so.
writefile(W + '/init/burrow', '#!/bin/sh\n[ "$1" = running ] && exit 1\nexit 0\n');
chmod(W + '/init/burrow', 0o755);
mkdir(W + '/etc-burrow', 0o755);
mkdir(W + '/tx', 0o755);
mkdir(W + '/userdb', 0o755);
for (let f in [ 'passwd', 'shadow', 'group' ])
	writefile(W + '/userdb/' + f, '');
// opkg running a list of scripts, each with its arguments.
writefile(W + '/tx/' + OPKG, '#!/bin/sh\nwhile read -r f a; do sh "$f" $a >/dev/null 2>&1; done < ' + W + '/tx/list\n' +
	'echo "hooks done" >> ' + CALLS + '\n/bin/sleep 1\necho "pm exit" >> ' + CALLS + '\n');
chmod(W + '/tx/' + OPKG, 0o755);
const PROVIDERS = [ 'proton', 'nord', 'mullvad', 'airvpn', 'wireguard', 'adguard' ];
function transaction(scripts) {
	let list = '';
	for (let i = 0; i < length(scripts); i++) {
		if (scripts[i][0] == null)
			return null;
		writefile(W + '/tx/' + i + '.sh', scripts[i][0]);
		list += W + '/tx/' + i + '.sh ' + scripts[i][1] + '\n';
	}
	writefile(W + '/tx/list', list);
	reset();
	sh(W + '/tx/' + OPKG);
	settle(5);
	return calls();
}
code(17);
start_rpcd(3);
let up = [ [ hook('burrow/Makefile', 'burrow', 'postinst'), 'configure' ] ];
for (let pr in PROVIDERS)
	push(up, [ hook('providers/' + pr + '/Makefile', 'burrow-' + pr, 'postinst'), 'configure' ]);
push(up, [ hook('luci-app-burrow/Makefile', 'luci-app-burrow', 'postinst'), 'configure' ]);
c = transaction(up);
ok('the eight packages\' install scripts in one opkg transaction: one reload of rpcd, after it',
	same(c, [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', c));
let down = [];
for (let pr in PROVIDERS)
	push(down, [ hook('providers/' + pr + '/Makefile', 'burrow-' + pr, 'postrm'), 'remove' ]);
push(down, [ hook('burrow/Makefile', 'burrow', 'prerm'), 'remove' ]);
push(down, [ hook('burrow/Makefile', 'burrow', 'postrm', W + '/no-such-refresh'), 'remove' ]);
system('rm -rf ' + W + '/share/ucode/burrow ' + W + '/share/rpcd/ucode/burrow.uc');
c = transaction(down);
ok('their removal in one transaction, the core\'s postrm without rpcd-refresh: one reload, after it',
	same(c, [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', c));

// Each provider removed on its own: its postrm is the only script of the
// transaction, and still nothing reloads rpcd before the transaction ends.
for (let i = 0; i < length(PROVIDERS); i++) {
	code(20 + i);
	c = transaction([ [ hook('providers/' + PROVIDERS[i] + '/Makefile', 'burrow-' + PROVIDERS[i], 'postrm'), 'remove' ] ]);
	ok(sprintf('burrow-%s removed on its own: one reload, after the transaction', PROVIDERS[i]),
		same(c, [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', c));
}

end_rpcd();
system('rm -rf ' + W);
if (fails) {
	printf('\n%d FAILED\n', fails);
	exit(1);
}
print('\nALL TESTS PASSED\n');
