#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The install and removal scripts of the core package and of every provider
// package, run here through the Makefile's real script text. Run via
// tests/run.sh.
//
// Two long-lived processes hold burrow's modules once they have loaded them:
// rpcd (the burrow object, the core modules and every provider module it
// uses) and the burrow service, which loads the providers of the accounts in
// use. After an install, an upgrade or a removal both would go on with the
// code they loaded before.
//
// - rpcd is refreshed (the core's rpcd-refresh, which reloads it once per
//   transaction, after it: test_rpcd_refresh.uc) by every package once it is
//   installed, on opkg (postinst, install and upgrade alike) and on apk
//   (post-install and post-upgrade run the same script), and by every
//   package once it is removed (postrm: opkg remove, apk del), never on an
//   upgrade there (opkg passes "upgrade", apk exports PKG_UPGRADE), where the
//   new version's postinst refreshes it. Without rpcd-refresh (the core's
//   own postrm, once its files are gone) rpcd is reloaded directly, unless a
//   refresh is already pending. luci-app-burrow does the same in place of
//   luci.mk's postinst, which reloads rpcd itself, and clears LuCI's caches.
// - The service: the core package's own install starts and stops it (OpenWrt
//   default_postinst and the prerm), but a provider package carries no init
//   script, so a provider's install, upgrade or removal restarts a running
//   service itself. A stopped service stays stopped, and one held for removal
//   (/etc/burrow/uninstalling) is left alone: starting it lifts the hold.
// - On an upgrade of the core package (PKG_UPGRADE=1, which opkg and apk
//   both export; opkg passes "configure"), its postinst first stops the
//   service and drains every process still executing burrow's code, old
//   workers and the old daemon, SIGTERM before SIGKILL, before rpcd is
//   reloaded; then it starts the service again when it is enabled. The old
//   version's locks and this one's do not see each other. Nothing else is
//   touched: not a process that only names burrow's files, not the
//   processes the postinst runs from, and nothing on an install. Once the
//   old version's processes are gone, before rpcd is reloaded, it runs one
//   reconcile pass of the new version (burrow-uplink), whether or not the
//   service is enabled: that pass repairs what an earlier version left
//   behind (the steering rules on another table than their interface's). What a
//   process is known by is tagged here, so that the test can only ever find
//   its own processes, and the waits are shortened.
// - Run inside the package manager's own wrapper (OpenWrt's default_postinst
//   of 24.10, 25.12 and snapshot, in the order each runs it), an install, an
//   upgrade and an upgrade into a staging root all end with the service
//   running.
// - Nothing runs into a staging root (IPKG_INSTROOT), and a missing or
//   refusing rpcd or service never fails the install or the removal.

'use strict';

import { readfile, writefile, unlink, popen, chmod, mkdir, stat } from 'fs';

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

const RUN = getenv('BURROW_RUN_DIR');
const ROOT = getenv('PVT_TESTS') + '/../..';
const REC = RUN + '/pkg-scripts.log';
// Stand in for /etc/init.d/rpcd and /etc/init.d/burrow: each records what it
// was asked. The service runs while RUNNING exists (start and stop make and
// remove it), and is enabled unless DISABLED exists.
const RPCD = RUN + '/pkg-rpcd';
const SERVICE = RUN + '/pkg-burrow';
const RUNNING = RUN + '/pkg-burrow-running';
const DISABLED = RUN + '/pkg-burrow-disabled';
// The state directory and its removal hold, relocated.
const STATE = RUN + '/pkg-state';
const HOLD = STATE + '/uninstalling';
// The pids the drain must have ended before rpcd is reloaded: the stand-in
// rpcd records each one still running then.
const WATCH = RUN + '/pkg-watch';
// Stand in for rpcd-refresh: records that it was asked. PENDING stands in
// for its lock, which a refresh still to come holds.
const REFRESH = RUN + '/pkg-refresh';
const PENDING = RUN + '/pkg-pending';
const LUCI = RUN + '/pkg-luci';
writefile(RPCD, '#!/bin/sh\necho "rpcd $*" >> ' + REC + '\n' +
	'[ -f ' + WATCH + ' ] && for p in $(cat ' + WATCH + '); do ' +
	'[ -e /proc/$p ] && ! grep -q "^[0-9]* (.*) Z " /proc/$p/stat 2>/dev/null && echo "alive $p" >> ' + REC +
	'; done\nexit 0\n');
writefile(SERVICE, '#!/bin/sh\necho "burrow $*" >> ' + REC + '\n' +
	'case "$1" in\n' +
	'running) [ -e ' + RUNNING + ' ]; exit $? ;;\n' +
	'enabled) [ ! -e ' + DISABLED + ' ]; exit $? ;;\n' +
	'start) : > ' + RUNNING + ' ;;\n' +
	'stop) rm -f ' + RUNNING + ' ;;\n' +
	'esac\nexit 0\n');
writefile(REFRESH, '#!/bin/sh\necho refresh >> ' + REC + '\nexit 0\n');
chmod(RPCD, 0o755);
chmod(SERVICE, 0o755);
chmod(REFRESH, 0o755);
// A refresh pending: its lock held, by a process that only holds it.
function hold() {
	system('sh -c \'exec 9>>' + PENDING + '.lock; flock 9; exec /bin/sleep 60\' </dev/null >/dev/null 2>&1 & echo $! > ' +
		PENDING + '.holder');
	for (let i = 0; i < 100; i++) {
		let p = popen('flock -n ' + PENDING + '.lock true; echo $?', 'r');
		let rc = p ? trim(p.read('all') || '') : '';
		if (p)
			p.close();
		if (rc != '0')
			break;
		system('/bin/sleep 0.05');
	}
}
function release() {
	system('kill $(cat ' + PENDING + '.holder) 2>/dev/null; rm -f ' + PENDING + '.holder');
}

const PACKAGES = [ [ 'burrow', 'burrow' ], [ 'burrow-proton', 'providers/proton' ], [ 'burrow-nord', 'providers/nord' ],
	[ 'burrow-mullvad', 'providers/mullvad' ], [ 'burrow-airvpn', 'providers/airvpn' ],
	[ 'burrow-wireguard', 'providers/wireguard' ] ];

function script_of(makefile, pkg, kind) {
	let mk = readfile(makefile) || '';
	let head = sprintf('define Package/%s/%s\n', pkg, kind);
	let at = index(mk, head);
	if (at < 0)
		return null;
	let body = substr(mk, at + length(head));
	return replace(substr(body, 0, index(body, '\nendef')), '$$', '$$');
}

// The script with every system path relocated; null when one is left.
// The user database and the run directories the postrm cleans, moved
// under the run directory too: nothing of the system's is touched, the real
// /tmp included.
const USERDB = RUN + '/pkg-userdb';
const TMPDIR = RUN + '/pkg-tmp';
// OpenWrt's lock, standing in: it takes and releases at once.
const LOCK = RUN + '/pkg-lock';
writefile(LOCK, '#!/bin/sh\nexit 0\n');
chmod(LOCK, 0o755);
function relocated(body, rpcd, service, refresh) {
	// First: the run directory itself may be under /tmp/burrow-*.
	// Twice: two such paths may share the blank between them.
	let s = body;
	for (let i = 0; i < 2; i++)
		s = replace(s, /([ \t])\/tmp\/burrow(-tunnel)?([ \t\n;]|$)/g,
			(m, a, t, b) => a + TMPDIR + '/burrow' + (t || '') + b);
	s = replace(s, /\/usr\/libexec\/burrow-rpcd-refresh/g, refresh || REFRESH);
	s = replace(s, /\/var\/run\/burrow-rpcd/g, PENDING);
	s = replace(s, /\/tmp\/luci-/g, LUCI + '-');
	s = replace(s, /\/etc\/init\.d\/rpcd/g, rpcd || RPCD);
	s = replace(s, /\/etc\/init\.d\/burrow/g, service || SERVICE);
	s = replace(s, /\/etc\/burrow/g, STATE);
	// A name may end a line: some ucode releases do not let [^...] match a
	// newline, so the end of a line is a boundary of its own.
	s = replace(s, /\/etc\/(passwd|shadow|group)([^A-Za-z]|$)/g, (m, f, b) => USERDB + '/' + f + (b || ''));
	s = replace(s, /\/bin\/lock([^A-Za-z]|$)/g, (m, b) => LOCK + (b || ''));
	let rest = join('', split(s, RUN + '/'));
	return (index(s, '/etc/') >= 0 || index(rest, '/tmp/') >= 0) ? null : s;
}

// Run the script as the package manager does, with `args` after it, the
// service running or not and the hold there or not. What was asked of rpcd
// and the service, in order.
function run(script, env, args, running, held) {
	unlink(REC);
	mkdir(STATE, 0o700);
	if (running)
		writefile(RUNNING, '');
	else
		unlink(RUNNING);
	if (held)
		writefile(HOLD, '');
	else
		unlink(HOLD);
	let p = popen(sprintf('%s sh %s %s 2>&1; echo "rc=$?"', env, script, args), 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	let rec = trim(readfile(REC) || '');
	return { out: out, calls: length(rec) ? split(rec, '\n') : [] };
}

function same(a, b) {
	return sprintf('%J', a) == sprintf('%J', b);
}

// The core postinst with what it knows burrow's processes by tagged, and
// its waits shortened; null when one of them is not there to tag. The tag is
// a directory of this run, so the test only ever finds its own processes.
// The two waits stay apart, so that a drain using the wrong one shows: the
// daemon fake ends on its own DAEMON_EXIT_S after SIGTERM, later than the
// grace (with the scans of /proc it takes) and well before the wait.
const TAG = RUN + '/pkgtest';
const MOD = 'pkgtest' + split(readfile('/proc/self/stat') || '0', ' ')[0] + 'burrow.';
function tagged(text) {
	let swaps = [ [ '\tbin=/usr/bin/burrow-\n', '\tbin=' + TAG + '/usr/bin/burrow-\n' ],
		[ '\tmods=/usr/share/ucode/burrow/\n', '\tmods=' + TAG + '/usr/share/ucode/burrow/\n' ],
		[ '\tmod=burrow.\n', '\tmod=' + MOD + '\n' ],
		[ '\twait_s=30\n', '\twait_s=12\n' ], [ '\tgrace_s=5\n', '\tgrace_s=1\n' ] ];
	for (let s in swaps) {
		let at = index(text, s[0]);
		if (at < 0)
			return null;
		text = substr(text, 0, at) + s[1] + substr(text, at + length(s[0]));
	}
	return text;
}

// Start `cmd` in the background, apart from this process; its pid.
function spawn(cmd) {
	let p = popen(sprintf('%s >/dev/null 2>&1 & echo $!', cmd), 'r');
	let pid = p ? trim(p.read('line') || '') : '';
	if (p)
		p.close();
	return pid;
}

function cmdline(pid) {
	return join(' ', split(readfile('/proc/' + pid + '/cmdline') || '', chr(0)));
}

// Whether `pid` runs: there, and not a zombie. (Its command line is not
// the test: it reads empty for a moment while the process execs.)
function alive(pid) {
	let st = readfile('/proc/' + pid + '/stat');
	let at = st ? rindex(st, ')') : -1;
	return at > 0 && substr(trim(substr(st, at + 1)), 0, 1) != 'Z';
}

// burrow's programs and modules, tagged. A worker records the SIGTERM it
// gets and ends; the daemon records it and goes on (as one blocked would),
// and ends by itself only DAEMON_EXIT_S later, recording that too: ended
// without that record, SIGKILL ended it, once the grace had run out. TERMS
// shows SIGTERM came first.
const TERMS = TAG + '/terms';
const UPLINK_FAILS = TAG + '/uplink-fails';
const DAEMON_EXIT_S = 7;
const UCODE = getenv('UCODE') || 'ucode';
const FIFO = TAG + '/fifo';
function make_programs() {
	for (let d in [ TAG, TAG + '/usr', TAG + '/usr/bin', TAG + '/usr/share', TAG + '/usr/share/ucode',
	                TAG + '/usr/share/ucode/burrow' ])
		mkdir(d, 0o755);
	writefile(TAG + '/usr/bin/burrow-apply', '#!/bin/sh\n' +
		'trap \'echo "apply $$" >> ' + TERMS + '; exit 0\' TERM\n' +
		'while :; do /bin/sleep 1 & wait $!; done\n');
	writefile(TAG + '/usr/bin/burrow-service', 'import os, signal, time\n' +
		'end = None\n' +
		'def term(sig, frame):\n' +
		'    global end\n' +
		'    open("' + TERMS + '", "a").write("service %d\\n" % os.getpid())\n' +
		'    if end is None:\n' +
		'        end = time.monotonic() + ' + DAEMON_EXIT_S + '\n' +
		'signal.signal(signal.SIGTERM, term)\n' +
		'while True:\n' +
		'    time.sleep(0.1)\n' +
		'    if end is not None and time.monotonic() >= end:\n' +
		'        open("' + TERMS + '", "a").write("service-exit %d\\n" % os.getpid())\n' +
		'        os._exit(0)\n');
	writefile(TAG + '/usr/share/ucode/burrow/job.uc', 'sleep(60000);\n');
	writefile(TAG + '/usr/share/ucode/burrow/common.uc', '// burrow\n');
	writefile(TAG + '/usr/bin/burrow-parent', '#!/bin/sh\nsh "$@"\necho "rc=$?"\n');
	// The reconcile pass records that it ran, and every pid of the old
	// version still running then, as the stand-in rpcd does. It fails while
	// UPLINK_FAILS exists.
	writefile(TAG + '/usr/bin/burrow-uplink', '#!/bin/sh\necho "uplink $*" >> ' + REC + '\n' +
		'[ -f ' + WATCH + ' ] && for p in $(cat ' + WATCH + '); do ' +
		'[ -e /proc/$p ] && ! grep -q "^[0-9]* (.*) Z " /proc/$p/stat 2>/dev/null && echo "alive $p" >> ' + REC +
		'; done\n[ -f ' + UPLINK_FAILS + ' ] && exit 1\nexit 0\n');
	for (let f in [ 'usr/bin/burrow-apply', 'usr/bin/burrow-parent', 'usr/bin/burrow-uplink' ])
		chmod(TAG + '/' + f, 0o755);
	system('rm -f ' + FIFO + '; mkfifo ' + FIFO);
}

// A running 0.1.x: an apply worker, the shell that started one, the daemon
// (ucode running burrow-service), a job in a module, and a helper whose code
// requires the modules; and bystanders that only name burrow's files or
// look alike: a reader of the daemon's program, a grep through a module, a
// program of another name given a burrow path, a shell whose command is not
// burrow's, and a plain sleep. { burrow: [ pids ], others: [ pids ] }.
function fakes() {
	unlink(TERMS);
	let svc = sprintf('python3 -c \'import os, sys; os.execv(sys.executable, [ "ucode", "-S", "%s" ])\'',
		TAG + '/usr/bin/burrow-service');
	let burrow = [
		spawn('sh ' + TAG + '/usr/bin/burrow-apply main'),
		spawn('sh -c \'' + TAG + '/usr/bin/burrow-apply main; :\''),
		spawn(svc),
		spawn(UCODE + ' -L ' + TAG + '/usr/share/ucode ' + TAG + '/usr/share/ucode/burrow/job.uc'),
		spawn(UCODE + ' -e \'sleep(60000); require("' + MOD + 'common");\''),
	];
	let others = [
		spawn('tail -f ' + TAG + '/usr/bin/burrow-service'),
		spawn('grep burrow ' + FIFO + ' ' + TAG + '/usr/share/ucode/burrow/common.uc'),
		spawn('python3 -c \'import time; time.sleep(60)\' ' + TAG + '/usr/bin/burrow-apply main'),
		spawn('sh -c \'/bin/sleep 60; :\' ' + TAG + '/usr/bin/burrow-apply'),
		spawn('/bin/sleep 60'),
	];
	// Each running as itself (the daemon once it has exec'd) before anything
	// is asked of it.
	for (let i = 0; i < 200; i++) {
		if (length(filter([ ...burrow, ...others ], alive)) == 10 && index(cmdline(burrow[2]), 'ucode -S') == 0 &&
		    length(filter([ ...burrow, ...slice(others, 0, 4) ], (x) => index(cmdline(x), 'pkgtest') >= 0)) == 9)
			break;
		system('/bin/sleep 0.05');
	}
	return { burrow: burrow, others: others };
}

function end_all(f) {
	for (let pid in [ ...f.burrow, ...f.others ])
		if (match(pid, /^[0-9]+$/))
			system('kill -KILL ' + pid + ' 2>/dev/null');
	system('pkill -KILL -f "^/bin/sh ' + TAG + '/usr/bin/burrow-apply" 2>/dev/null');
}

// Run the core postinst as the package manager does, from a parent that is
// itself a burrow program (it must not be touched).
function run_drain(script, env, args) {
	unlink(REC);
	mkdir(STATE, 0o700);
	writefile(RUNNING, '');
	unlink(HOLD);
	let p = popen(sprintf('%s sh %s/usr/bin/burrow-parent %s %s 2>&1', env, TAG, script, args), 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	let rec = trim(readfile(REC) || '');
	return { out: out, calls: length(rec) ? split(rec, '\n') : [] };
}

// ── the package manager's own wrapper around the postinst ────────────────
// OpenWrt's default_postinst (fixtures/openwrt) as each release runs it:
// opkg (24.10) runs a postinst that calls default_postinst, which sources
// the package's own postinst first and then starts its init script; apk
// (25.12, snapshot) runs a post-install that calls default_postinst (which
// starts the service) and then carries the package's own postinst text,
// and a post-upgrade that exports PKG_UPGRADE=1 in front of that.
// OpenWrt's include/package-pack.mk writes these wrappers.
const PM = RUN + '/pkg-pm';
const PM_INIT = PM + '/init.d/burrow';
function pm_function(release) {
	let f = readfile(ROOT + '/burrow/tests/fixtures/openwrt/default_postinst-' + release + '.sh');
	if (!f)
		return null;
	for (let s in [ [ '/usr/lib/opkg/info/', PM + '/opkg/' ], [ '/lib/apk/packages/', PM + '/apk/' ],
	                [ '/etc/rc.common', PM + '/rc.common' ], [ '/etc/init.d/', PM + '/init.d/' ], [ '/tmp/luci', PM + '/luci' ],
	                [ '/rootfs-overlay', PM + '/overlay' ], [ '/etc/modules.d/', PM + '/modules.d/' ],
	                [ '/etc/sysctl.d/', PM + '/sysctl.d/' ], [ '/etc/uci-defaults/', PM + '/uci-defaults/' ] ])
		f = replace(f, s[0], s[1]);
	return (index(f, '/etc/') >= 0) ? null : 'add_group_and_user() { :; }\nupdate_alternatives() { :; }\n' + f + '\n';
}

// Run `release`'s wrapper for `mode` (install, upgrade, staging-upgrade)
// with `hook` as the package's postinst; the service running before or not.
// What was asked of the service and rpcd, and whether it runs at the end.
function pm_run(release, hook, mode, running_before) {
	system('rm -rf ' + PM);
	for (let d in [ PM, PM + '/opkg', PM + '/apk', PM + '/init.d' ])
		mkdir(d, 0o755);
	writefile(PM_INIT, readfile(SERVICE));
	chmod(PM_INIT, 0o755);
	let fn = pm_function(release);
	if (!fn)
		return null;
	let opkg = (release == '24.10');
	writefile(PM + (opkg ? '/opkg' : '/apk') + '/burrow.list', PM_INIT + '\n');
	let own = replace(hook, /^#![^\n]*\n/, '');
	let script, args = '';
	if (opkg) {
		writefile(PM + '/opkg/burrow.postinst-pkg', hook);
		script = PM + '/opkg/burrow.postinst';
		writefile(script, '#!/bin/sh\n[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n' + fn + 'default_postinst $0 $@\n');
		args = 'configure';
	} else {
		let install = '#!/bin/sh\n[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n' + fn +
			'export root="${IPKG_INSTROOT}"\nexport pkgname="burrow"\nadd_group_and_user\ndefault_postinst\n' + own;
		script = PM + '/apk/burrow.' + (mode == 'install' ? 'post-install' : 'post-upgrade');
		writefile(script, (mode == 'install') ? install :
			'#!/bin/sh\nexport PKG_UPGRADE=1\n' + replace(install, /^#![^\n]*\n/, ''));
	}
	let env = 'IPKG_INSTROOT=' + ((mode == 'staging-upgrade') ? RUN + '/staging' : '');
	if (opkg)
		env += (mode == 'install') ? ' PKG_UPGRADE=0' : ' PKG_UPGRADE=1';
	unlink(REC);
	if (running_before)
		writefile(RUNNING, '');
	else
		unlink(RUNNING);
	let p = popen(sprintf('%s sh %s %s 2>&1; echo "rc=$?"', env, script, args), 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p)
		p.close();
	let rec = trim(readfile(REC) || '');
	return { out: out, calls: length(rec) ? split(rec, '\n') : [], running: stat(RUNNING) != null };
}

const LIVE = 'IPKG_INSTROOT=';
const STAGING = 'IPKG_INSTROOT=' + RUN + '/staging';

for (let pkg in PACKAGES) {
	let name = pkg[0], provider = (name != 'burrow');
	let mk = ROOT + '/' + pkg[1] + '/Makefile';
	// What a running, unheld service sees from this package's scripts.
	let refresh = provider ? [ 'burrow running', 'burrow restart' ] : [];

	// ── postinst ──
	let body = script_of(mk, name, 'postinst');
	ok(sprintf('%s has a postinst', name), body != null);
	let text = body ? relocated(body) : null;
	if (text != null && !provider) {
		text = tagged(text);
		ok('burrow: the postinst knows burrow\'s processes by its programs and modules, and waits 30 s', text != null);
		make_programs();
	}
	if (text != null) {
		let script = RUN + '/postinst-' + name + '.sh';
		writefile(script, text);
		let r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: an install asks for rpcd to be refreshed once, quietly', name),
			same(r.calls, [ 'refresh', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		// The core package stops the service on an upgrade first, and starts it
		// again at the end when it is enabled.
		let stop = provider ? [] : [ 'burrow stop', 'uplink ' ];
		let start = provider ? [] : [ 'burrow enabled', 'burrow start' ];
		r = run(script, LIVE + ' PKG_UPGRADE=1', 'configure', true, false);
		ok(sprintf('%s: so does an opkg upgrade', name),
			same(r.calls, [ ...stop, 'refresh', ...start, ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		r = run(script, LIVE + ' PKG_UPGRADE=1', '', true, false);
		ok(sprintf('%s: and an apk upgrade', name),
			same(r.calls, [ ...stop, 'refresh', ...start, ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		if (!provider) {
			r = run(script, LIVE, 'upgrade 0.1.0-r1', true, false);
			ok('burrow: an "upgrade" argument counts as one too', same(r.calls, [ ...stop, 'refresh', ...start ]),
				sprintf('%J', r));
			// A pass that fails does not fail the upgrade: rpcd is reloaded and
			// the service started all the same.
			writefile(UPLINK_FAILS, '');
			r = run(script, LIVE + ' PKG_UPGRADE=1', '', true, false);
			unlink(UPLINK_FAILS);
			ok('burrow: a reconcile pass that fails does not fail the upgrade',
				same(r.calls, [ ...stop, 'refresh', ...start ]) && r.out == 'rc=0', sprintf('%J', r));
			writefile(DISABLED, '');
			r = run(script, LIVE + ' PKG_UPGRADE=1', '', true, false);
			unlink(DISABLED);
			ok('burrow: an upgrade does not start a service that is not enabled',
				same(r.calls, [ 'burrow stop', 'uplink ', 'refresh', 'burrow enabled' ]) && r.out == 'rc=0', sprintf('%J', r));
			// An upgrade with 0.1.x still running: opkg, then apk.
			for (let how in [ [ 'opkg', LIVE + ' PKG_UPGRADE=1', 'configure' ], [ 'apk', LIVE + ' PKG_UPGRADE=1', '' ] ]) {
				let f = fakes();
				writefile(WATCH, join(' ', f.burrow) + '\n');
				let down = filter([ ...f.burrow, ...f.others ], (x) => !alive(x));
				let started = length(f.burrow) == 5 && length(f.others) == 5 && length(down) == 0;
				r = run_drain(script, how[1], how[2]);
				let left = filter(f.burrow, alive), spared = filter(f.others, alive);
				let terms = split(trim(readfile(TERMS) || ''), '\n');
				ok(sprintf('burrow: an %s upgrade stops the service, ends every process of the old version ' +
					'before one reconcile pass of the new one and the reload of rpcd, then starts the service', how[0]), started &&
					same(r.calls, [ 'burrow stop', 'uplink ', 'refresh', 'burrow enabled', 'burrow start' ]) && length(left) == 0,
					sprintf("%J", { started: started, down: map(down, (x) => index([ ...f.burrow, ...f.others ], x)), calls: r.calls,
						left: map(left, (x) => [ x, split(readfile('/proc/' + x + '/stat') || '', ' ')[2], cmdline(x) ]) }));
				ok('SIGTERM first: the worker ends on it, and the daemon that ignores it gets SIGKILL after it',
					index(terms, 'apply ' + f.burrow[0]) >= 0 && index(terms, 'service ' + f.burrow[2]) >= 0,
					sprintf('%J', terms));
				ok(sprintf('SIGKILL once the grace has run out, not the wait: the daemon is killed before it ' +
					'would have ended by itself (%d s after SIGTERM)', DAEMON_EXIT_S),
					index(terms, 'service ' + f.burrow[2]) >= 0 && index(terms, 'service-exit ' + f.burrow[2]) < 0 &&
					!alive(f.burrow[2]), sprintf('%J', terms));
				ok('and touches nothing else: what only names burrow\'s files, nor the processes it runs from',
					length(spared) == 5 && r.out == 'rc=0', sprintf('%J', { spared: spared, out: r.out }));
				unlink(WATCH);
				end_all(f);
			}
			// An install is not an upgrade: nothing is stopped or ended.
			let f = fakes();
			r = run(script, LIVE, '', true, false);
			ok('burrow: an install stops nothing and ends nothing', same(r.calls, [ 'refresh' ]) &&
				length(filter(f.burrow, alive)) == 5, sprintf('%J', r));
			end_all(f);
			// Inside each release's own wrapper: the service runs at the end.
			for (let release in [ '24.10', '25.12', 'snapshot' ])
				for (let mode in [ 'install', 'upgrade', 'staging-upgrade' ]) {
					let w = pm_run(release, text, mode, mode != 'install');
					let last_stop = -1, last_start = -1;
					for (let i = 0; w && i < length(w.calls); i++) {
						if (w.calls[i] == 'burrow stop')
							last_stop = i;
						if (w.calls[i] == 'burrow start')
							last_start = i;
					}
					ok(sprintf('burrow: %s, %s through its package manager: the service runs at the end', release, mode),
						w != null && w.running && last_start >= last_stop && match(w.out, /rc=0$/) != null,
						sprintf('%J', w));
				}
		}
		if (provider) {
			r = run(script, LIVE, '', false, false);
			ok(sprintf('%s: a stopped service stays stopped', name),
				same(r.calls, [ 'refresh', 'burrow running' ]) && r.out == 'rc=0', sprintf('%J', r));
			r = run(script, LIVE, '', true, true);
			ok(sprintf('%s: a service held for removal is left alone', name),
				same(r.calls, [ 'refresh' ]) && r.out == 'rc=0' && stat(HOLD) != null, sprintf('%J', r));
		}
		r = run(script, STAGING, '', true, false);
		ok(sprintf('%s: a staging root asks nothing', name), same(r.calls, []) && r.out == 'rc=0', sprintf('%J', r));
		writefile(script, relocated(body, RUN + '/no-such-rpcd', RUN + '/no-such-service'));
		r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: without rpcd or the service the install still succeeds', name), r.out == 'rc=0',
			sprintf('%J', r));
		writefile(script, relocated(body, '/bin/false', '/bin/true'));
		r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: and with an rpcd that refuses the reload', name), r.out == 'rc=0', sprintf('%J', r));
		writefile(script, relocated(body, null, null, RUN + '/no-such-refresh'));
		r = run(script, LIVE, '', true, false);
		ok(sprintf('%s: without rpcd-refresh, rpcd is reloaded directly', name),
			same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
		hold();
		r = run(script, LIVE, '', true, false);
		release();
		ok(sprintf('%s: but not while a refresh is pending', name), same(r.calls, refresh) && r.out == 'rc=0',
			sprintf('%J', r));
		unlink(script);
	} else if (body != null) {
		ok(sprintf('%s: the postinst names no path the test cannot relocate', name), false);
	}

	// ── postrm ──
	body = script_of(mk, name, 'postrm');
	ok(sprintf('%s has a postrm', name), body != null);
	text = body ? relocated(body) : null;
	if (body != null)
		ok(sprintf('%s: the postrm names no path the test cannot relocate', name), text != null);
	if (text == null)
		continue;
	let script = RUN + '/postrm-' + name + '.sh';
	writefile(script, text);
	let r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: opkg remove asks for rpcd to be refreshed once, quietly', name),
		same(r.calls, [ 'refresh', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
	if (!provider)
		ok('burrow: after the state directory is gone', stat(STATE) == null);
	r = run(script, LIVE + ' PKG_UPGRADE=0', '', true, false);
	ok(sprintf('%s: so does apk del', name),
		same(r.calls, [ 'refresh', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
	if (provider) {
		r = run(script, LIVE, 'remove', false, false);
		ok(sprintf('%s: a removal leaves a stopped service stopped', name),
			same(r.calls, [ 'refresh', 'burrow running' ]) && r.out == 'rc=0', sprintf('%J', r));
		r = run(script, LIVE, 'remove', true, true);
		ok(sprintf('%s: and one held for removal alone', name),
			same(r.calls, [ 'refresh' ]) && r.out == 'rc=0' && stat(HOLD) != null, sprintf('%J', r));
	}
	r = run(script, LIVE, 'upgrade 0.1.0-r1', true, false);
	ok(sprintf('%s: an opkg upgrade asks nothing here (the new postinst does)', name),
		same(r.calls, []) && r.out == 'rc=0' && stat(STATE) != null, sprintf('%J', r));
	r = run(script, LIVE + ' PKG_UPGRADE=1', '', true, false);
	ok(sprintf('%s: nor an apk upgrade', name), same(r.calls, []) && r.out == 'rc=0' && stat(STATE) != null,
		sprintf('%J', r));
	r = run(script, STAGING, 'remove', true, false);
	ok(sprintf('%s: a staging root asks nothing', name), same(r.calls, []) && r.out == 'rc=0' && stat(STATE) != null,
		sprintf('%J', r));
	writefile(script, relocated(body, RUN + '/no-such-rpcd', RUN + '/no-such-service'));
	r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: without rpcd or the service the removal still succeeds', name), r.out == 'rc=0',
		sprintf('%J', r));
	writefile(script, relocated(body, '/bin/false', '/bin/true'));
	r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: and with an rpcd that refuses the reload', name), r.out == 'rc=0', sprintf('%J', r));
	// The core's own postrm runs with its rpcd-refresh gone: its prerm has
	// asked for the refresh, so rpcd is reloaded only when none is pending.
	writefile(script, relocated(body, null, null, RUN + '/no-such-refresh'));
	r = run(script, LIVE, 'remove', true, false);
	ok(sprintf('%s: without rpcd-refresh, the removal reloads rpcd directly', name),
		same(r.calls, [ 'rpcd reload', ...refresh ]) && r.out == 'rc=0', sprintf('%J', r));
	hold();
	r = run(script, LIVE, 'remove', true, false);
	release();
	ok(sprintf('%s: but not while a refresh is pending', name), same(r.calls, refresh) && r.out == 'rc=0',
		sprintf('%J', r));
	unlink(script);
}

// ── luci-app-burrow ──
// Its own postinst in place of luci.mk's: LuCI's menu and module caches
// cleared, rpcd refreshed through the core's script, never reloaded here.
{
	let body = script_of(ROOT + '/luci-app-burrow/Makefile', 'luci-app-burrow', 'postinst');
	ok('luci-app-burrow has its own postinst', body != null);
	let text = body ? relocated(body) : null;
	ok('luci-app-burrow: the postinst names no path the test cannot relocate', body == null || text != null);
	if (text != null) {
		let script = RUN + '/postinst-luci.sh';
		writefile(script, text);
		let caches = function() {
			writefile(LUCI + '-indexcache.abc', '');
			mkdir(LUCI + '-modulecache', 0o755);
			writefile(LUCI + '-modulecache/x', '');
		};
		caches();
		let r = run(script, LIVE, 'configure', true, false);
		ok('luci-app-burrow: an install asks for rpcd to be refreshed once, and reloads nothing itself',
			same(r.calls, [ 'refresh' ]) && r.out == 'rc=0', sprintf('%J', r));
		ok('and clears LuCI\'s menu and module caches', stat(LUCI + '-indexcache.abc') == null &&
			stat(LUCI + '-modulecache') == null);
		writefile(script, relocated(body, null, null, RUN + '/no-such-refresh'));
		r = run(script, LIVE, '', true, false);
		ok('luci-app-burrow: without rpcd-refresh, rpcd is reloaded directly', same(r.calls, [ 'rpcd reload' ]) &&
			r.out == 'rc=0', sprintf('%J', r));
		hold();
		r = run(script, LIVE, '', true, false);
		release();
		ok('luci-app-burrow: but not while a refresh is pending', same(r.calls, []) && r.out == 'rc=0', sprintf('%J', r));
		writefile(script, text);
		caches();
		r = run(script, STAGING, '', true, false);
		ok('luci-app-burrow: a staging root asks nothing and clears nothing', same(r.calls, []) && r.out == 'rc=0' &&
			stat(LUCI + '-indexcache.abc') != null, sprintf('%J', r));
		system('rm -rf ' + LUCI + '-indexcache.abc ' + LUCI + '-modulecache');
		unlink(script);
	}
}

if (fails) {
	printf('%d check(s) failed\n', fails);
	exit(1);
}
print('ALL PACKAGE SCRIPT TESTS PASSED\n');
