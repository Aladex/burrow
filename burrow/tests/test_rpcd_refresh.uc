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
//   the job keeps none of their output open;
// - run from LuCI (the package manager under rpcd), after the rpcd call that
//   ran it has ended as well;
// - only when burrow's code (or LuCI's access list for it) differs from what
//   rpcd was last brought onto;
// - restarted instead of reloaded once rpcd has half its open files in use,
//   with a line in the system log; never restarted when the wait ran out;
// - a second transaction that starts while the job waits is waited for too;
//   a job that died leaves nothing that blocks the next one; the job outlives
//   a hangup;
// - nothing into a staging root, without rpcd's init script, or without a
//   running rpcd; it prints nothing and always succeeds.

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
// The stand-in rpcd's name: its own, so that only this run's is ever found.
const NAME = substr('rpcdt' + PID, 0, 15);
const CALLS = W + '/calls';
const STATE = W + '/run/burrow-rpcd';
const STAMP = W + '/run/burrow-rpcd.stamp';
const HELPER = W + '/rpcd-refresh';
const RPCD_PID = W + '/rpcd.pid';
const WAIT_S = 6;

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
for (let d in [ W, W + '/run', W + '/init', W + '/bin', W + '/share', W + '/share/rpcd', W + '/share/rpcd/ucode',
                W + '/share/rpcd/acl.d', W + '/share/ucode', W + '/share/ucode/burrow', W + '/share/ucode/burrow/provider' ])
	mkdir(d, 0o755);

// The script with its paths relocated and its wait shortened; null when one
// of them is not where the test expects it.
function relocated(init) {
	let s = readfile(ROOT + '/burrow/files/usr/libexec/burrow-rpcd-refresh');
	if (!s)
		return null;
	for (let r in [ [ '\nrpcd=rpcd\n', '\nrpcd=' + NAME + '\n' ], [ '\nwait_s=1800\n', '\nwait_s=' + WAIT_S + '\n' ] ]) {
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
ok('the script names no path the test cannot relocate, and has its name and wait to shorten', text != null);
writefile(HELPER, text || 'exit 0\n');
chmod(HELPER, 0o755);

// rpcd's init script records what it is asked; a restart ends the stand-in
// and starts a new one, as procd would.
writefile(W + '/init/rpcd', '#!/bin/sh\necho "rpcd $*" >> ' + CALLS + '\n' +
	'[ "$1" = restart ] && { kill $(cat ' + RPCD_PID + '); ' + W + '/bin/' + NAME + ' 3 </dev/null >/dev/null 2>&1 & }\nexit 0\n');
writefile(W + '/bin/logger', '#!/bin/sh\necho "log $*" >> ' + CALLS + '\n');
// The stand-in rpcd: `n` files open under a limit of 64; with a command
// after it, runs that as a child (a LuCI call) and goes on.
writefile(W + '/bin/' + NAME, '#!/usr/bin/python3\nimport os, sys, time, resource, subprocess\n' +
	'resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))\n' +
	'open("' + RPCD_PID + '", "w").write(str(os.getpid()))\n' +
	'fds = [ os.open("/dev/null", os.O_RDONLY) for _ in range(int(sys.argv[1])) ]\n' +
	'if len(sys.argv) > 2:\n    subprocess.call(sys.argv[2:], stdin=subprocess.DEVNULL)\n' +
	'time.sleep(120)\n');
// The stand-in package managers: each runs an install script `count` times
// (the script calls rpcd-refresh, as the packages' scripts do), records
// that, lingers `linger` seconds and records its exit. `hup` sends the job
// a hangup meanwhile; `out` records where the job's output goes.
function pm_script(name) {
	writefile(W + '/bin/' + name, '#!/bin/sh\n' +
		'linger=$1; count=$2; tag=$3; extra=$4\n' +
		'i=0; while [ $i -lt $count ]; do sh -c "' + HELPER + '"; i=$((i + 1)); done\n' +
		'echo "hooks done$tag" >> ' + CALLS + '\n' +
		'j=$(cat ' + STATE + '/pid 2>/dev/null)\n' +
		'[ "$extra" = out ] && echo "job $(readlink /proc/$j/fd/0) $(readlink /proc/$j/fd/1) $(readlink /proc/$j/fd/2)" >> ' + CALLS + '\n' +
		'[ "$extra" = hup ] && kill -HUP $j\n' +
		'/bin/sleep $linger\n' +
		'echo "pm exit$tag" >> ' + CALLS + '\n');
	chmod(W + '/bin/' + name, 0o755);
}
pm_script('opkg');
pm_script('apk');
// LuCI's package-manager-call: runs opkg, then answers a while later.
writefile(W + '/bin/package-manager-call', '#!/bin/sh\n' + W + '/bin/opkg 0 1\n/bin/sleep 2\n' +
	'echo "call answered" >> ' + CALLS + '\n');
chmod(W + '/bin/package-manager-call', 0o755);
for (let f in [ 'init/rpcd', 'bin/logger', 'bin/' + NAME ])
	chmod(W + '/' + f, 0o755);

function code(v) {
	writefile(W + '/share/rpcd/ucode/burrow.uc', '// object ' + v + '\n');
	writefile(W + '/share/ucode/burrow/common.uc', '// common ' + v + '\n');
	writefile(W + '/share/rpcd/acl.d/luci-app-burrow.json', '{}\n');
}
// A stand-in rpcd with `n` files open, running; its pid.
let rpcd_proc = null;
function start_rpcd(n, child) {
	if (rpcd_proc)
		system('kill ' + rpcd_proc + ' 2>/dev/null');
	unlink(RPCD_PID);
	let p = popen(sprintf('%s/bin/%s %d %s </dev/null >/dev/null 2>&1 & echo $!', W, NAME, n, child || ''), 'r');
	rpcd_proc = p ? trim(p.read('line') || '') : '';
	if (p)
		p.close();
	for (let i = 0; i < 100 && !(readfile(RPCD_PID) && readfile('/proc/' + rpcd_proc + '/comm') == NAME + '\n'); i++)
		nap(0.05);
	return rpcd_proc;
}
// Wait for the job to be done (its state directory gone), up to `s` seconds.
function settle(s) {
	for (let i = 0; i < s * 10 && stat(STATE) != null; i++)
		nap(0.1);
	return stat(STATE) == null;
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
let out = sh(W + '/bin/opkg 2 3 "" out');
let done = settle(5);
let c = calls();
ok('three scripts in one opkg transaction: one reload, after opkg has exited',
	done && same(filter(c, (x) => index(x, 'job ') != 0), [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', c));
ok('the scripts print nothing and return while opkg runs', out == 'rc=0', out);
let jobout = filter(c, (x) => index(x, 'job ') == 0)[0] || '';
ok('the job keeps none of the package manager\'s input or output open',
	jobout == 'job /dev/null /dev/null /dev/null', jobout);
ok('and remembers what rpcd was brought onto: its pid and the code',
	match(sig_stamp(), regexp('^' + rpcd_proc + ' [0-9a-f]{32}')) != null, sig_stamp());

reset();
sh(W + '/bin/opkg 1 2');
settle(5);
ok('another transaction with the same code: rpcd is left alone', same(calls(), [ 'hooks done', 'pm exit' ]),
	sprintf('%J', calls()));

reset();
writefile(W + '/share/ucode/burrow/provider/x.uc', '// a provider\n');
sh(W + '/bin/apk 1 2');
settle(5);
ok('a provider module added, through apk: one reload after apk has exited',
	same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', calls()));

reset();
writefile(W + '/share/rpcd/acl.d/luci-app-burrow.json', '{ "changed": true }\n');
sh(W + '/bin/opkg 0 1');
settle(5);
ok('LuCI\'s access list for burrow changed: one reload', same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]),
	sprintf('%J', calls()));

reset();
unlink(W + '/share/ucode/burrow/provider/x.uc');
unlink(W + '/share/rpcd/ucode/burrow.uc');
sh(W + '/bin/opkg 0 1');
settle(5);
ok('files removed: one reload, so the object is no longer served', same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]),
	sprintf('%J', calls()));

// ── restarted when half its files are in use ──
code(2);
let old = start_rpcd(40);
reset();
sh(W + '/bin/opkg 1 2');
settle(15);
c = calls();
ok('rpcd with 40 of 64 files open: restarted instead of reloaded, once, after opkg, with a line in the log',
	length(c) == 4 && same(slice(c, 0, 2), [ 'hooks done', 'pm exit' ]) && index(c[2], 'log rpcd has ') == 0 &&
	index(c[2], ' of 64 files open') > 0 && c[3] == 'rpcd restart', sprintf('%J', c));
let now = trim(readfile(RPCD_PID) || '');
ok('and remembers the new rpcd', now != old && index(sig_stamp(), now + ' ') == 0, sprintf('%s %s', now, sig_stamp()));
rpcd_proc = now;

// ── run from LuCI ──
code(3);
reset();
start_rpcd(3, W + '/bin/package-manager-call');
for (let i = 0; i < 100 && index(calls(), 'call answered') < 0; i++)
	nap(0.1);
settle(5);
ok('run from LuCI: reloaded only once the rpcd call that ran opkg has answered',
	same(calls(), [ 'hooks done', 'pm exit', 'call answered', 'rpcd reload' ]), sprintf('%J', calls()));

// ── a package manager that does not end ──
code(4);
start_rpcd(40);
reset();
let t0 = time();
let p = popen(W + '/bin/opkg ' + (WAIT_S + 4) + ' 1 >/dev/null 2>&1', 'r');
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
let a = popen(W + '/bin/opkg 2 1 " A" >/dev/null 2>&1', 'r');
nap(0.5);
let b = popen(W + '/bin/apk 4 1 " B" >/dev/null 2>&1', 'r');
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
sh(W + '/bin/opkg 2 1 "" hup');
settle(5);
ok('the job outlives a hangup sent while it waits', same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]),
	sprintf('%J', calls()));

// ── a job that died ──
code(7);
reset();
mkdir(STATE, 0o755);
let dead = trim(sh('sh -c "echo \\$\\$"'));
dead = split(dead, '\n')[0];
writefile(STATE + '/pid', dead + '\n');
sh(W + '/bin/opkg 1 1');
settle(5);
ok('a state left by a job that died does not stop the next', !alive(dead) &&
	same(calls(), [ 'hooks done', 'pm exit', 'rpcd reload' ]), sprintf('%J', calls()));

// ── without a package manager ──
code(8);
reset();
out = sh('sh ' + HELPER);
settle(5);
ok('run by hand: one reload right away, and nothing printed', out == 'rc=0' && same(calls(), [ 'rpcd reload' ]),
	sprintf('%s %J', out, calls()));

// ── when nothing is done ──
code(9);
reset();
out = sh('IPKG_INSTROOT=' + W + '/staging sh ' + HELPER);
nap(1.5);
ok('into a staging root: nothing, not even a job', out == 'rc=0' && same(calls(), []) && stat(STATE) == null,
	sprintf('%s %J', out, calls()));
writefile(W + '/no-init', relocated(W + '/no-such-rpcd'));
out = sh('sh ' + W + '/no-init');
nap(1.5);
ok('without rpcd\'s init script: nothing', out == 'rc=0' && same(calls(), []) && stat(STATE) == null,
	sprintf('%s %J', out, calls()));
system('kill ' + rpcd_proc + ' 2>/dev/null');
for (let i = 0; i < 50 && alive(rpcd_proc); i++)
	nap(0.1);
let before = sig_stamp();
out = sh('sh ' + HELPER);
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
	s = replace(s, /\/var\/run\/burrow-rpcd/g, STATE);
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
mkdir(W + '/userdb', 0o755);
for (let f in [ 'passwd', 'shadow', 'group' ])
	writefile(W + '/userdb/' + f, '');
mkdir(W + '/tx', 0o755);
// opkg running a list of scripts, each with its arguments.
writefile(W + '/tx/opkg', '#!/bin/sh\nwhile read -r f a; do sh "$f" $a >/dev/null 2>&1; done < ' + W + '/tx/list\n' +
	'echo "hooks done" >> ' + CALLS + '\n/bin/sleep 1\necho "pm exit" >> ' + CALLS + '\n');
chmod(W + '/tx/opkg', 0o755);
const PROVIDERS = [ 'proton', 'nord', 'mullvad', 'wireguard', 'adguard' ];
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
	sh(W + '/tx/opkg');
	settle(5);
	return calls();
}
code(10);
start_rpcd(3);
let up = [ [ hook('burrow/Makefile', 'burrow', 'postinst'), 'configure' ] ];
for (let pr in PROVIDERS)
	push(up, [ hook('providers/' + pr + '/Makefile', 'burrow-' + pr, 'postinst'), 'configure' ]);
push(up, [ hook('luci-app-burrow/Makefile', 'luci-app-burrow', 'postinst'), 'configure' ]);
c = transaction(up);
ok('the seven packages\' install scripts in one opkg transaction: one reload of rpcd, after it',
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

system('kill ' + rpcd_proc + ' 2>/dev/null');
system('rm -rf ' + W);
if (fails) {
	printf('\n%d FAILED\n', fails);
	exit(1);
}
print('\nALL TESTS PASSED\n');
