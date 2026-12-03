#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The commands of a process tunnel's liveness, status and recovery run
// bounded in time (burrow.common run_bounded, shell_bounded): the real
// wrappers (the recovery's logread and kill, the status's drop counter,
// the external address's curl, the probe's ping) against stand-ins on PATH
// that never end. Each ends by its own bound or by the deadline in force,
// whichever comes first; none is started once the deadline has passed;
// nothing is left running; the output kept is capped. Run via
// tests/run.sh: each case is a child process with the stand-ins first on
// PATH.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, stat, lsdir } from 'fs';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/bounded-test';
// The private directory of the bounded commands' files.
const PRIV = RUN + '/burrow';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');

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

// ── the child: one case, its time and its answer ─────────────────────────
if (getenv('PVT_BOUNDED_CASE') != null) {
	const C = require('burrow.common');
	const name = getenv('PVT_BOUNDED_CASE');
	const outer = getenv('PVT_BOUNDED_DEADLINE');
	let run = function() {
		if (name == 'logread')
			return require('burrow.recover').io.logread();
		if (name == 'kill')
			return require('burrow.recover').io.kill(1, 'HUP');
		if (name == 'drops')
			return require('burrow.status').process_io.drops();
		if (name == 'external_ip')
			return require('burrow.probe').external_ip('pv_main');
		if (name == 'ping' || name == 'probe_curl') {
			let P = require('burrow.probe');
			return P.once('pv_main', P.io.mono_ms() + 15000, [ '192.0.2.1' ]);
		}
		if (name == 'chatty')
			return C.run_bounded([ 'chatty' ], 2000, 1000);
		// Another child of the caller ends while the command runs (the
		// caller may be rpcd, whose plugins have children of their own).
		if (name == 'other_child' || name == 'other_child_deadline') {
			let q = popen('/bin/sleep 1.4152', 'r');
			let res = (name == 'other_child') ? C.run_bounded([ '/bin/sleep', '6.4153' ], 2000, 0)
				: C.shell_bounded('exec /bin/sleep 7.4155', 10000);
			q.close();
			return res;
		}
		if (name == 'big_write') {
			let res = C.run_bounded([ 'sh', '-c', 'head -c 30000000 /dev/zero; stat -c %s ' + PRIV +
				'/burrow_out_*[0-9] > ' + W + '/side' ], 8000, 1000);
			return { kept: length(res.stdout), size: int(trim(readfile(W + '/side') || '-1')) };
		}
		if (name == 'caller_killed')
			return C.run_bounded([ '/bin/sleep', '4.4161' ], 8000, 10);
		if (name == 'quick')
			return C.run_bounded([ '/bin/true' ], 2000, 0);
		// A command that ends by itself 0.2 s before its bound, while
		// another child of the caller ends: never ended early.
		if (name == 'floor') {
			let q = popen('/bin/sleep 0.5', 'r');
			let res = C.run_bounded([ '/bin/sleep', '2.3' ], 2500, 0);
			q.close();
			return res;
		}
		// Two callers at once: the other's output is written meanwhile.
		if (name == 'slow')
			return C.run_bounded([ '/bin/sh', '-c', '/bin/sleep 1.4581; echo out' ], 4000, 100);
		// Shells killed before or while they set up the guard.
		if (name == 'early') {
			for (let i = 0; i < 160; i++)
				C.shell_bounded('exec /bin/sleep 2.4301', 1 + i % 8);
			return true;
		}
		// Names already there where the next command's files go.
		let me = match(readfile('/proc/self/stat'), /^([0-9]+) /)[1];
		if (name == 'planted_out') {
			C.run_bounded([ '/bin/true' ], 2000, 10);
			system(sprintf('mkfifo -m 0666 %s/burrow_out_%s_2', PRIV, me));
			return C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
		}
		if (name == 'planted_pipe') {
			C.run_bounded([ '/bin/true' ], 2000, 0);
			writefile(sprintf('%s/burrow_out_%s_2.fifo', PRIV, me), 'planted');
			let res = C.run_bounded([ '/bin/sleep', '6.4231' ], 2000, 0);
			return { ...res, left: readfile(sprintf('%s/burrow_out_%s_2.fifo', PRIV, me)) };
		}
		// A file of a gone process that had this pid: cleared at the start.
		if (name == 'stale_own') {
			system('mkdir -p -m 0700 ' + PRIV);
			writefile(sprintf('%s/burrow_out_%s_1', PRIV, me), 'stale');
			return C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
		}
		// A command that ends at once under a long bound: its guard is gone
		// as soon as it is.
		if (name == 'linger') {
			let res = C.run_bounded([ '/bin/true' ], 8000, 0);
			sleep(300);
			let g = popen("pgrep -f '" + PRIV + "/burrow_out_[0-9]+_[0-9]+[.]fif[o]' || true", 'r');
			let o = trim(g.read('all'));
			g.close();
			return { ...res, guards: o };
		}
		if (name == 'dir') {
			let P = require('burrow.probe');
			return { bounded: C.run_bounded([ '/bin/echo', 'x' ], 1000, 100), drops: require('burrow.status').process_io.drops(),
				kill: C.run_bounded([ 'kill', '-0', '1' ], 1000, 0), probe: P.once('pv_main', P.io.mono_ms() + 15000,
				[ '192.0.2.1' ]) };
		}
		// The guard's pipe cannot be made (an mkfifo that fails first on
		// PATH): the command must not run.
		if (name == 'nofifo') {
			let res = C.run_bounded([ '/bin/sh', '-c', 'echo ran > ' + W + '/ran/nofifo; echo out' ], 2000, 100);
			return { ...res, left: filter(lsdir(PRIV) || [], (f) => index(f, 'burrow_out_') == 0) };
		}
		// A command that answers 125 itself.
		if (name == 'own125') {
			let res = C.shell_bounded('exec /bin/sh -c \'echo ran > ' + W + '/ran/own125; exit 125\'', 2000);
			return { ...res, did_run: readfile(W + '/ran/own125') != null };
		}
		// Shells killed before or while they set up the guard: the names
		// of their pipes.
		// A shell can be killed while its mkfifo runs, which then makes the
		// name after the caller has looked: one more command of the same
		// caller finds none left.
		let names = () => filter(lsdir(PRIV) || [], (f) => match(f, /^burrow_out_[0-9]+_[0-9]+[.]fifo$/));
		if (name == 'early_names') {
			for (let i = 0; i < 160; i++)
				C.shell_bounded('exec /bin/sleep 2.4302', 1 + i % 8);
			sleep(300);
			let after = C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
			return { names: names(), after: after.stdout };
		}
		// The shell killed between making its pipe and removing the name
		// (an rm that kills its shell): no name left once it has returned.
		if (name == 'killed_after_fifo') {
			let r = C.shell_bounded('exec /bin/echo x >/dev/null', 2000);
			return { killed: r.killed, names: names() };
		}
		// Under the run directory this case is given.
		if (name == 'rundir')
			return C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
		// The private directory's problem: said once per cause in a
		// process; used again, then refused again: said again.
		if (name == 'said') {
			C.log_to(getenv('PVT_SAID_LOG'));
			let said = () => length(filter(split(readfile(getenv('PVT_SAID_LOG')) || '', '\n'),
				(l) => index(l, 'the private directory cannot be used') >= 0));
			system('rm -rf ' + PRIV + '; : > ' + PRIV);
			for (let k = 0; k < 5; k++)
				C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
			let once = said();
			unlink(PRIV);
			let used = C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
			system('rm -rf ' + PRIV + '; : > ' + PRIV);
			C.run_bounded([ '/bin/echo', 'x' ], 1000, 100);
			unlink(PRIV);
			return { once: once, used: used.stdout, again: said() };
		}
		if (name == 'logread_big')
			return require('burrow.recover').io.logread();
		if (name == 'logread_args') {
			require('burrow.recover').io.logread();
			return readfile(W + '/ran/logread');
		}
		return 'no such case';
	};
	let t0 = clock(true);
	let res = (outer != null) ? C.with_deadline(C.clock.now() + int(outer), run) : run();
	let t1 = clock(true);
	printf('%J\n', { ms: (t1[0] - t0[0]) * 1000 + int((t1[1] - t0[1]) / 1000000), res: res });
	exit(0);
}

sh('rm -rf ' + W);
mkdir(W);
mkdir(W + '/bin');
mkdir(W + '/ran');
// Each stand-in says it ran, then never ends (its own sleep, by a mark of
// its own, so a process left behind can be found).
let stub = function(name, mark, before) {
	writefile(W + '/bin/' + name, sprintf('#!/bin/sh\nprintf \'%%s\\n\' "$*" > %s/ran/%s\n%sexec /bin/sleep %s\n', W, name, before || '',
		mark));
	sh('chmod 0755 ' + W + '/bin/' + name);
};
stub('logread', '30.2711');
stub('kill', '30.2712');
stub('nft', '30.2713');
stub('curl', '30.2714', "printf 'ip=203.0.113.9\\n'\n");
stub('ping', '30.2715', '[ -n "$PVT_PING_FAILS" ] && exit 1\n');
stub('chatty', '30.2716', "yes a | head -c 100000\n");

let left_over = () => trim(sh("pgrep -f 'sleep 30[.]271' || true"));
let child = function(name, outer, env) {
	for (let f in [ 'logread', 'kill', 'nft', 'curl', 'ping', 'chatty', 'nofifo', 'own125' ])
		unlink(W + '/ran/' + f);
	let cmd = sprintf('env PATH=%s/%s:"$PATH" PVT_BOUNDED_CASE=%s %s %s %s %s -S %s', W, (name == 'logread_big') ? 'big' :
		(name == 'nofifo') ? 'nofifo:' + W + '/bin' : (name == 'killed_after_fifo') ? 'norm:' + W + '/bin' : 'bin', name,
		((name == 'probe_curl') ? 'PVT_PING_FAILS=1' : '') + ((env != null) ? ' ' + env : ''),
		(outer != null) ? 'PVT_BOUNDED_DEADLINE=' + outer : '', getenv('UCODE'), getenv('PVT_UCODE_L'), sourcepath());
	// Through a file, not a pipe: a process a case leaves behind cannot
	// hold the suite on the pipe's other end.
	unlink(W + '/child.out');
	sh('timeout -k 2 20 ' + cmd + ' >' + W + '/child.out 2>&1 </dev/null');
	let out = readfile(W + '/child.out') || '';
	let line = match(out, /\{ "ms": .*\}\s*$/);
	let r = null;
	try { r = line ? json(line[0]) : null; } catch (e) { r = null; }
	return r || { ms: -1, res: null, raw: out };
};
let ran = (name) => stat(W + '/ran/' + name) != null;

// ── once the deadline has passed: nothing is started ────────────────────
for (let c in [ [ 'logread', 'logread' ], [ 'kill', 'kill' ], [ 'drops', 'nft' ], [ 'external_ip', 'curl' ],
		[ 'ping', 'ping' ] ]) {
	let r = child(c[0], -1);
	ok(sprintf('%s: the deadline already passed: not started, answered at once (%d ms)', c[0], r.ms),
		r.ms >= 0 && r.ms < 500 && !ran(c[1]), r);
}
let r = child('logread', -1);
ok('logread under a passed deadline answers nothing', r.res == null, r);
r = child('ping', -1);
ok('the probe under a passed deadline is no result, not a miss', type(r.res) == 'object' && r.res.ok === null, r);

// ── a command that never ends: its own bound ────────────────────────────
r = child('logread');
ok(sprintf('logread that never ends: given up at its bound (%d ms), no log', r.ms), r.ms >= 2900 && r.ms < 4000 &&
	r.res == null && ran('logread'), r);
ok('and nothing of it is left running', left_over() == '', left_over());
r = child('kill');
ok(sprintf('a kill that never ends: given up at its bound (%d ms), not sent', r.ms), r.ms >= 1900 && r.ms < 3000 &&
	r.res === false && ran('kill'), r);
ok('and nothing of it is left running', left_over() == '', left_over());
r = child('drops');
ok(sprintf('the drop counter\'s nft that never ends: given up at its bound (%d ms), no count', r.ms), r.ms >= 1900 &&
	r.ms < 3000 && r.res == null && ran('nft'), r);
ok('and nothing of it is left running', left_over() == '', left_over());

// ── the deadline in force comes first ───────────────────────────────────
r = child('external_ip', 3);
let args = readfile(W + '/ran/curl') || '';
let m = match(args, /-m ([0-9]+) /);
ok(sprintf('external_ip under a deadline 3 s away: curl told at most 3 s (-m %s), killed by the deadline (%d ms), ' +
	'its partial output no address', m ? m[1] : '?', r.ms), m && int(m[1]) <= 3 && r.ms < 3600 &&
	type(r.res) == 'object' && r.res.error != null, [ r, args ]);
ok('and nothing of it is left running', left_over() == '', left_over());
r = child('logread', 2);
ok(sprintf('logread under a deadline 2 s away: ended by it (%d ms), before its own 3 s', r.ms), r.ms < 2600 &&
	r.res == null, r);
r = child('ping', 2);
ok(sprintf('the probe\'s ping under a deadline 2 s away (its own budget 15 s): ended by it (%d ms), no result', r.ms),
	r.ms < 2600 && type(r.res) == 'object' && r.res.ok === null, r);
ok('and nothing of it is left running', left_over() == '', left_over());
r = child('probe_curl', 3);
args = readfile(W + '/ran/curl') || '';
m = match(args, /-m ([0-9]+) /);
ok(sprintf('the probe\'s curl under a deadline 3 s away (its own budget 15 s, curl\'s 5 s): told at most 3 s (-m %s), ' +
	'killed by the deadline (%d ms), no result', m ? m[1] : '?', r.ms), m && int(m[1]) <= 3 && r.ms < 3600 &&
	type(r.res) == 'object' && r.res.ok !== true, [ r, args ]);
ok('and nothing of it is left running', left_over() == '', left_over());

// ── another child of the caller ends meanwhile ──────────────────────────
r = child('other_child');
ok(sprintf('another child of the caller ends while a command that never ends runs: still given up at its 2000 ms (%d ms)',
	r.ms), r.ms >= 1900 && r.ms < 3000 && type(r.res) == 'object' && r.res.killed === true, r);
r = child('other_child_deadline', 3);
ok(sprintf('the same under a deadline 3 s away (own bound 10 s): ended by the deadline (%d ms)', r.ms),
	r.ms >= 0 && r.ms < 3600 && type(r.res) == 'object' && r.res.killed === true, r);
ok('and nothing of either is left running', trim(sh("pgrep -f '^/bin/sleep [67][.]415[35]$' || true")) == '',
	sh("pgrep -af '^/bin/sleep [67][.]415' || true"));

// ── the output kept is capped ────────────────────────────────────────────
r = child('chatty');
ok(sprintf('a command that writes 100000 bytes and never ends: killed at its bound (%d ms), 1000 bytes kept', r.ms),
	r.ms < 3000 && type(r.res) == 'object' && r.res.killed === true && length(r.res.stdout) == 1000, r);
ok('and its output file is gone from the private directory', trim(sh('ls ' + PRIV + ' | grep -c "^burrow_out_" || true')) == '0',
	sh('ls ' + PRIV));
r = child('big_write');
ok(sprintf('a command that writes 30 MB while 1000 bytes are kept: the file in the private directory stays small (%s bytes)',
	(type(r.res) == 'object') ? r.res.size : '?'), type(r.res) == 'object' && r.res.kept == 1000 && r.res.size >= 1000 &&
	r.res.size <= 1024, r);

// ── the caller killed while its command runs ────────────────────────────
{
	let pid = trim(sh(sprintf('env PATH=%s/bin:"$PATH" PVT_BOUNDED_CASE=caller_killed %s %s -S %s >/dev/null 2>&1 & echo $!', W,
		getenv('UCODE'), getenv('PVT_UCODE_L'), sourcepath())));
	sleep(1000);
	let files0 = filter(split(trim(sh('ls ' + PRIV)), '\n'), (f) => index(f, 'burrow_out_' + pid + '_') == 0);
	sh('kill -KILL ' + pid);
	sleep(1700);
	ok('setup: the caller had its output file', length(files0) > 0, [ pid, files0 ]);
	ok('the caller killed: its command ends within a second, not at its own end (4.4 s) or bound (8 s)',
		trim(sh("pgrep -f '^/bin/sleep 4[.]4161$' || true")) == '', sh("pgrep -af '^/bin/sleep 4[.]4161$' || true"));
	child('quick');
	let left = filter(split(trim(sh('ls ' + PRIV)), '\n'), (f) => index(f, 'burrow_out_' + pid + '_') == 0);
	ok('and the next bounded command removes the files it left in the private directory', !length(left), left);
}

// ── the files of a caller that runs are its own ─────────────────────────
{
	let pid = trim(sh(sprintf('env PVT_BOUNDED_CASE=slow %s %s -S %s >%s/slow.out 2>&1 & echo $!', getenv('UCODE'),
		getenv('PVT_UCODE_L'), sourcepath(), W)));
	sleep(400);
	child('quick');
	for (let i = 0; i < 50 && !length(trim(readfile(W + '/slow.out') || '')); i++)
		sleep(100);
	let raw = trim(readfile(W + '/slow.out') || ''), s2 = null;
	try { s2 = json(match(raw, /\{ "ms": .*\}\s*$/)[0]); } catch (e) { s2 = null; }
	ok('a bounded command of another caller that runs meanwhile keeps its output (the sweep leaves it)',
		type(s2) == 'object' && type(s2.res) == 'object' && s2.res.code === 0 && s2.res.stdout == 'out\n', [ pid, raw ]);
}

// ── never ended before its bound ─────────────────────────────────────────
r = child('floor');
ok(sprintf('a 2.3 s command under a bound of 2500 ms, another child ending at 0.5 s: runs to its end, code 0 (%d ms)', r.ms),
	type(r.res) == 'object' && r.res.code === 0 && r.res.killed === false && r.ms >= 2250, r);

// ── a shell killed early leaves nothing running ─────────────────────────
r = child('early');
sleep(3000);
{
	// Wherever the guards' pipes are, under this run directory.
	let g = trim(sh("pgrep -f '" + RUN + "/(burrow/)?burrow_out_[0-9]+_[0-9]+[.]fif[o]' || true"));
	ok('160 commands under bounds of 1 to 8 ms (their shells killed before or while they set up the guard): no guard is ' +
		'left, nor any of the commands', r.res === true && g == '' && trim(sh("pgrep -f '^/bin/sleep 2[.]4301$' || true")) == '',
		[ r, g ]);
	sh("pkill -KILL -f '" + RUN + "/(burrow/)?burrow_out_[0-9]+_[0-9]+[.]fif[o]' 2>/dev/null; true");
}

// ── names already there: never opened ───────────────────────────────────
r = child('planted_out');
ok(sprintf('a pipe already at the path of a command\'s output: the command does not run, said so, at once (%d ms)', r.ms),
	type(r.res) == 'object' && r.res.ran === false && r.res.code == null && index(r.res.why || '', 'already there') >= 0 &&
	r.ms < 1000, r);
r = child('planted_pipe');
ok(sprintf('a file already at the path of a guard\'s pipe: the command does not run, said so, the file untouched (%d ms)',
	r.ms), type(r.res) == 'object' && r.res.ran === false && index(r.res.why || '', 'already there') >= 0 &&
	r.res.left == 'planted' && r.ms < 1000 && trim(sh("pgrep -f '^/bin/sleep 6[.]4231$' || true")) == '', r);
sh('rm -rf ' + PRIV);
r = child('stale_own');
ok('a file of a gone process that had the caller\'s pid: cleared, the command runs', type(r.res) == 'object' &&
	r.res.code === 0 && r.res.stdout == 'x\n', r);
r = child('linger');
ok(sprintf('a command that ends at once under a bound of 8 s: answered at once (%d ms), its guard gone with it', r.ms),
	type(r.res) == 'object' && r.res.code === 0 && r.res.guards == '' && r.ms < 1500, r);
sh('rm -rf ' + PRIV);
r = child('dir');
ok('the private directory is made 0700', trim(sh('stat -c %a ' + PRIV)) == '700' && type(r.res) == 'object' &&
	r.res.bounded.code === 0 && r.res.bounded.stdout == 'x\n', [ r, sh('stat -c %a ' + PRIV) ]);
sh(sprintf('rm -rf %s; mkdir -m 0700 %s/elsewhere; ln -s %s/elsewhere %s', PRIV, W, W, PRIV));
r = child('dir');
ok(sprintf('the private directory a symlink: nothing runs, said so, at once (%d ms); the drop counter\'s read answers none',
	r.ms), type(r.res) == 'object' && r.res.bounded.ran === false && r.res.bounded.why == PRIV + ' is a symlink' &&
	r.res.drops == null && r.res.kill.ran === false && r.ms < 1000 && !length(trim(sh('ls ' + W + '/elsewhere'))) &&
	r.res.probe.ok === null && index(r.res.probe.why || '', 'could not run') >= 0, r);
sh(sprintf('rm -f %s; mkdir -m 0777 %s', PRIV, PRIV));
r = child('dir');
ok(sprintf('the private directory open to others: nothing runs, said so, at once (%d ms)', r.ms), type(r.res) == 'object' &&
	r.res.bounded.ran === false && r.res.bounded.why == PRIV + ' is 777, not 0700' && r.ms < 1000, r);
sh('rm -rf ' + PRIV);

// ── the guard's pipe ────────────────────────────────────────────────────
mkdir(W + '/nofifo');
writefile(W + '/nofifo/mkfifo', '#!/bin/sh\nexit 1\n');
sh('chmod 0755 ' + W + '/nofifo/mkfifo');
r = child('nofifo');
ok(sprintf('the guard\'s pipe cannot be made: the command does not run, said so, at once (%d ms), nothing left', r.ms),
	type(r.res) == 'object' && r.res.ran === false && r.res.code == null && index(r.res.why || '', 'could not be made') >= 0 &&
	r.res.stdout == '' && !ran('nofifo') && !length(r.res.left) && r.ms < 1000, r);
r = child('own125');
ok('a command that answers 125 itself reads as one that did not run (no command run bounded answers 125)',
	type(r.res) == 'object' && r.res.did_run === true && r.res.ran === false && r.res.code == null, r);
mkdir(W + '/norm');
writefile(W + '/norm/rm', '#!/bin/sh\nkill -9 $PPID\n');
sh('chmod 0755 ' + W + '/norm/rm');
r = child('killed_after_fifo');
ok('a shell killed between making its guard\'s pipe and removing the name: no name is left once it has returned',
	type(r.res) == 'object' && r.res.killed === true && type(r.res.names) == 'array' && !length(r.res.names), r);
sh('rm -rf ' + PRIV);
r = child('early_names');
ok('160 commands under bounds of 1 to 8 ms (their shells killed before or while they set up the guard), then one more: ' +
	'no name of a guard\'s pipe is left', type(r.res) == 'object' && r.res.after == 'x\n' && type(r.res.names) == 'array' &&
	!length(r.res.names), r);
sh("pkill -KILL -f '^/bin/sleep 2[.]4302$' 2>/dev/null; true");
sh('rm -rf ' + PRIV);

// ── the run directory the private directory is made in ──────────────────
// The private directory is checked under a run directory others cannot
// move it out of: not a symlink, root's or this process's user's (another
// user's: the engine suite), and not writable by others unless sticky.
{
	let i = 0;
	for (let d in [
		[ '0755', 'mkdir -m 0755 %s', true ],
		[ '1777', 'mkdir %s; chmod 1777 %s', true ],
		[ '1775 (sticky, group-writable)', 'mkdir %s; chmod 1775 %s', true ],
		[ '0777 (writable by others, no sticky bit)', 'mkdir %s; chmod 0777 %s', false ],
		[ '0775 (writable by its group, no sticky bit)', 'mkdir %s; chmod 0775 %s', false ],
		[ 'a symlink to a 0755 directory', 'mkdir -m 0755 %s.real; ln -s %s.real %s', false ]
	]) {
		let dir = sprintf('%s/rd%d', W, ++i);
		sh(replace(d[1], /%s/g, dir));
		r = child('rundir', null, 'BURROW_RUN_DIR=' + dir);
		ok(sprintf('the run directory %s: the private directory %s', d[0], d[2] ? 'is made in it, the command runs' :
			'is not made in it, nothing runs, said so'), type(r.res) == 'object' && (d[2] ? (r.res.ran === true &&
			r.res.stdout == 'x\n') : (r.res.ran === false && index(r.res.why || '', dir) == 0 && !stat(dir + '/burrow'))),
			r);
	}
}

// ── said once per cause ─────────────────────────────────────────────────
r = child('said', null, 'PVT_SAID_LOG=' + W + '/said.log');
ok('the private directory\'s problem: five refusals for one cause in one process, said once; used again, then refused ' +
	'again: said again', type(r.res) == 'object' && r.res.once == 1 && r.res.used == 'x\n' && r.res.again == 2, r);
sh('rm -rf ' + PRIV);

// ── the recovery's read of the log ──────────────────────────────────────
r = child('logread_args');
ok('the recovery reads only the lines with the words (logread -e)', r.res == '-e Authorization Required\n', r);
mkdir(W + '/big');
for (let n in [ 300, 1000 ]) {
	// The time of each line is the present one, in logread's fixed-width form
	// (its English names: the C locale, whatever the caller's).
	writefile(W + '/big/logread', sprintf('#!/bin/sh\nd=$(LC_ALL=C date \'+%%a %%b %%e %%H:%%M:%%S %%Y\')\ni=0\nwhile [ $i -lt %d ]; do\n' +
		'\tprintf \'%%s daemon.err trusttunnel_client[4100]: Error: 5 Authorization Required %%0300d\\n\' "$d" $i\n' +
		'\ti=$((i+1))\ndone\n', n));
	sh('chmod 0755 ' + W + '/big/logread');
	r = child('logread_big');
	ok(sprintf('logread answering %d lines of 395 bytes (the cap is 262144): %s', n, (n == 300) ? 'read whole' : 'no log'),
		(n == 300) ? (type(r.res) == 'string' && length(r.res) == 300 * 395) : (r.res == null), [ n, r.ms,
		(type(r.res) == 'string') ? length(r.res) : r.res ]);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL BOUNDED COMMAND TESTS PASSED');
exit(fails ? 1 : 0);
