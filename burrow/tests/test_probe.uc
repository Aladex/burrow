#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The liveness of a process tunnel (burrow.probe): the one probe through
// the TUN (ping, then curl), every command under the time left; the record
// tagged with the engine's identity; the tick's probe; the verify that
// accepts only a probe of the generation just confirmed (an older process
// that answers does not count); the trace parser of external_ip and its
// command.
//
// Commands, pubstate and the processes' identities are fakes; the tunnel
// directory and passwd are relocated. Run via tests/run.sh, in a child
// process.

'use strict';

import { writefile, readfile, mkdir, popen, unlink, stat } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/probe-test';

if (getenv('PVT_PROBE_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_PROBE_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/burrow-tunnel BURROW_TEST_ROOT=' + W + '/root ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const P = require('burrow.probe');
const E = require('burrow.engine');
const C = require('burrow.common');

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

const MYGID = int(trim(sh('id -g')));
mkdir(W + '/root');
mkdir(W + '/root/etc');
writefile(W + '/root/etc/passwd', sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n',
	MYGID));
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
E.io.root_uid = int(trim(sh('id -u')));
E.io.chown = (p, u, g) => true;
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');

// ── the fakes ────────────────────────────────────────────────────────────
// Commands: each answers by the first rule of `answers` whose pattern is in
// it (an exit code), else 1; each takes `cost` ms of the clock (at most its
// timeout, when it is killed: -9).
let clock = 1000000, cmds = [], answers = [], cost = 100, ps = {}, procs = {}, on_cmd = null, runs = [];
P.io.mono_ms = () => clock;
P.io.sleep = function(ms) { clock += ms; };
P.io.system = function(cmd, ms) {
	push(cmds, { cmd: cmd, ms: ms, at: clock });
	if (on_cmd)
		on_cmd(cmd);
	if (cost > ms) {
		clock += ms;
		return -9;
	}
	clock += cost;
	for (let a in answers)
		if (index(cmd, a[0]) >= 0)
			return a[1];
	return 1;
};
// The real read of the publisher's state, kept for its own row below.
const REAL_PUBSTATE = P.io.pubstate;
P.io.pubstate = () => ps;
P.io.identity = (pid) => procs[pid];

const G1 = E.sha256('generation one'), G2 = E.sha256('generation two');
const T1 = { gen: G1, pid: 4100, start: '700', boot: 'boot-a' };
const T2 = { gen: G2, pid: 4200, start: '900', boot: 'boot-a' };
function config(extra) {
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1', tunnel: 'process',
		verify_timeout: '8', ...(extra || {}) } }, network: {} };
	return cursor();
}
// The published engine (`tag`, or none), and the processes alive.
function publish(tag, alive) {
	ps = { epoch: 3, instances: { main: { tun: 'pv_main', ...((tag != null) ? { engine: { ...tag, since: 5,
		restarts: 0 } } : {}) } } };
	procs = {};
	for (let t in (alive || []))
		procs[t.pid] = { pid: t.pid, start: t.start, boot: t.boot };
}
function fresh() {
	config();
	cmds = [];
	answers = [];
	cost = 100;
	on_cmd = null;
	clock = 1000000;
	sh('rm -rf ' + getenv('BURROW_TUNNEL_DIR'));
	// The instance's directory, as the engine's start leaves it.
	E.ensure_dirs('pv_main');
	publish(null);
}
function record() {
	return json(readfile(getenv('BURROW_TUNNEL_DIR') + '/pv_main/probe.json') || 'null');
}

// ── once(): ping, then curl, bound to the device ────────────────────────
fresh();
answers = [ [ 'ping', 0 ] ];
let r = P.once('pv_main', clock + 15000, [ '1.1.1.1', '9.9.9.9' ]);
ok('a ping that answers: ok, by ping, one command', r.ok === true && r.via == 'ping' && length(cmds) == 1, [ r, cmds ]);
ok('the ping is bound to the device, one packet, waits at most 2 s, and its output goes nowhere',
	index(cmds[0].cmd, "exec ping -q -c 1 -W 2 -I 'pv_main' '1.1.1.1' >/dev/null 2>&1") == 0 && cmds[0].ms == 3000, cmds);
fresh();
answers = [ [ "'9.9.9.9'", 0 ] ];
r = P.once('pv_main', clock + 15000, [ '1.1.1.1', '9.9.9.9' ]);
ok('the first target silent, the second answers: ok by ping', r.ok === true && r.via == 'ping' && r.target == '9.9.9.9' &&
	length(cmds) == 2, [ r, cmds ]);
fresh();
answers = [ [ 'curl', 0 ] ];
r = P.once('pv_main', clock + 15000, [ '1.1.1.1', '9.9.9.9' ]);
ok('no ping answers: curl through the device answers, ok by curl', r.ok === true && r.via == 'curl' && length(cmds) == 3,
	[ r, cmds ]);
ok('the curl is bound to the device, fetches an IP-literal URL (no DNS), at most 5 s',
	length(cmds) == 3 && cmds[2].cmd == "exec curl --interface 'pv_main' -s -o /dev/null -m 5 'https://1.1.1.1/cdn-cgi/trace' >/dev/null 2>&1" &&
	cmds[2].ms == 6000, cmds[2]);
fresh();
r = P.once('pv_main', clock + 15000, [ '1.1.1.1', '9.9.9.9' ]);
ok('nothing answers: a miss, after both steps', r.ok === false && length(cmds) == 3, [ r, cmds ]);
// Every command gets at most the time left.
fresh();
cost = 100000;
r = P.once('pv_main', clock + 4500, [ '1.1.1.1', '9.9.9.9' ]);
ok('commands that hang are killed at their bound: no command outlives the deadline',
	length(filter(cmds, (c) => c.at + c.ms > 1000000 + 4500)) == 0 && clock <= 1000000 + 4500, [ cmds, clock ]);
ok('and when the time runs out before the curl could run, it is no result, not a miss', r.ok === null, r);
fresh();
cost = 2000;
r = P.once('pv_main', clock + 2600, [ '1.1.1.1' ]);
ok('with 2.6 s left the ping waits 2 s, and the curl is not started for the 0.6 s left after it',
	index(cmds[0].cmd, '-W 2 ') > 0 && length(cmds) == 1 && r.ok === null, [ r, cmds ]);
fresh();
r = P.once('pv_main', clock + 1400, [ '1.1.1.1' ]);
ok('with 1.4 s left: the ping waits 1 s, its command at most 1.4 s', index(cmds[0].cmd, '-W 1 ') > 0 && cmds[0].ms == 1400,
	cmds);
fresh();
r = P.once('pv_main', clock + 3700, [ '1.1.1.1', '9.9.9.9' ]);
ok('with 3.5 s left after the pings, the curl waits 3 s and its command is given the 3.5 s',
	length(cmds) == 3 && index(cmds[2].cmd, ' -m 3 ') > 0 && cmds[2].ms == 3500, cmds);
fresh();
r = P.once('pv_main', clock + 500, [ '1.1.1.1' ]);
ok('with less than a second left nothing is started: no result', r.ok === null && length(cmds) == 0, r);
fresh();
r = P.once('pv main; reboot', clock + 15000, [ '1.1.1.1' ]);
ok('no valid device: no result, no command', r.ok === null && length(cmds) == 0, r);
let real_mono = P.io.mono_ms;
P.io.mono_ms = () => null;
r = P.once('pv_main', 5, [ '1.1.1.1' ]);
P.io.mono_ms = real_mono;
ok('no clock: no result, no command', r.ok === null && length(cmds) == 0, r);

// ── the targets ──────────────────────────────────────────────────────────
ok('no option: 1.1.1.1 and 9.9.9.9', sprintf('%J', P.targets(config(), 'main')) == '[ "1.1.1.1", "9.9.9.9" ]');
ok('a list, IPv4 literals only (a name, an IPv6 address and junk left out)',
	sprintf('%J', P.targets(config({ probe_targets: [ '8.8.8.8', 'dns.example', '2001:db8::1', '1.2.3.4; x', '8.8.4.4' ] }),
	'main')) == '[ "8.8.8.8", "8.8.4.4" ]');
ok('words in one string', sprintf('%J', P.targets(config({ probe_targets: ' 8.8.8.8  9.9.9.10 ' }), 'main')) ==
	'[ "8.8.8.8", "9.9.9.10" ]');
ok('nothing usable: the default', sprintf('%J', P.targets(config({ probe_targets: 'example.net' }), 'main')) ==
	'[ "1.1.1.1", "9.9.9.9" ]');

// ── the record ───────────────────────────────────────────────────────────
fresh();
let rec = P.note('pv_main', T1, { ok: false }, 100);
rec = P.note('pv_main', T1, { ok: false }, 200);
ok('misses count up, tagged with the engine', rec.misses == 2 && rec.ok_at == null && rec.tried_at == 200 &&
	P.same_tag(record().tag, T1), record());
rec = P.note('pv_main', T1, { ok: true }, 300);
ok('a success sets ok_at and clears the misses', rec.misses == 0 && rec.ok_at == 300, rec);
rec = P.note('pv_main', T1, { ok: null }, 400);
ok('no result records nothing', record().tried_at == 300, record());
rec = P.note('pv_main', T2, { ok: false }, 500);
ok('another engine\'s result starts a new record', P.same_tag(rec.tag, T2) && rec.ok_at == null && rec.misses == 1,
	rec);
ok('the record is 0600', (stat(getenv('BURROW_TUNNEL_DIR') + '/pv_main/probe.json').mode & 0o777) == 0o600);
sh('rm -rf ' + getenv('BURROW_TUNNEL_DIR') + '/pv_main');
rec = P.note('pv_main', T1, { ok: true }, 600);
ok('no instance directory (no engine started, or stopped): nothing written, none made',
	stat(getenv('BURROW_TUNNEL_DIR') + '/pv_main') == null && rec.ok_at == 600);
sh('chmod 0770 ' + getenv('BURROW_TUNNEL_DIR'));
sh('mkdir -m 0750 ' + getenv('BURROW_TUNNEL_DIR') + '/pv_main');
P.note('pv_main', T1, { ok: true }, 700);
ok('a run directory another user could write to: nothing written',
	stat(getenv('BURROW_TUNNEL_DIR') + '/pv_main/probe.json') == null);
fresh();
ok('a tag must be whole: no pid, no start', P.tag_of({ gen: G1, start: '1', boot: 'b' }) == null &&
	P.tag_of({ gen: G1, pid: 5, boot: 'b' }) == null && P.tag_of({ gen: 'x', pid: 5, start: '1', boot: 'b' }) == null);

// ── the tick's probe ─────────────────────────────────────────────────────
fresh();
r = P.tick('main', config());
ok('no engine published: nothing probed', r == null && length(cmds) == 0, cmds);
fresh();
publish(T1, [ T1 ]);
answers = [ [ 'ping', 0 ] ];
r = P.tick('main', config());
ok('the engine published and its process alive: probed through its TUN, the success recorded with its tag',
	r != null && r.ok_at != null && P.same_tag(record().tag, T1) && index(cmds[0].cmd, "-I 'pv_main'") > 0, [ r, cmds ]);
fresh();
publish(T1, [ { ...T1, start: '701' } ]);
r = P.tick('main', config());
ok('the pid now another process (another start time): nothing probed', r == null && length(cmds) == 0, cmds);
fresh();
publish(T1, [ T1 ]);
on_cmd = function() { publish(T2, [ T1, T2 ]); };
answers = [ [ 'ping', 0 ] ];
r = P.tick('main', config());
ok('the published engine replaced during the probe: no result recorded', r == null && record() == null, record());
fresh();
publish(T1, [ T1 ]);
on_cmd = function() { procs = {}; };
answers = [ [ 'ping', 0 ] ];
r = P.tick('main', config());
ok('the process gone during the probe: no result recorded', r == null && record() == null, record());
fresh();
publish(T1, [ T1 ]);
cost = 100000;
let t0 = clock;
r = P.tick('main', config());
ok('the tick\'s probe ends within its budget', clock - t0 <= P.TICK_BUDGET_MS, clock - t0);
fresh();
publish(T1, [ T1 ]);
cost = 100000;
t0 = clock;
r = P.tick('main', config({ probe_targets: '8.8.8.1 8.8.8.2 8.8.8.3 8.8.8.4 8.8.8.5 8.8.8.6' }));
ok('six silent targets that hang: the tick\'s probe still ends within its 15 s, with no result', r == null &&
	clock - t0 <= P.TICK_BUDGET_MS && P.TICK_BUDGET_MS == 15000, [ clock - t0, r ]);
fresh();
publish(T1, [ T1 ]);
r = P.tick('main', config({ probe_targets: '8.8.8.8' }));
ok('the instance\'s targets are used', index(cmds[0].cmd, "'8.8.8.8'") > 0 && r.misses == 1, cmds);

// ── verify ───────────────────────────────────────────────────────────────
// The old process stays alive (still the published engine) and answers;
// the new candidate, just confirmed by the caller, is broken: not verified.
fresh();
publish(T1, [ T1, T2 ]);
answers = [ [ 'ping', 0 ] ];
P.note('pv_main', T1, { ok: true }, clock);
t0 = clock;
r = P.verify_alive('main', null, T2, config());
ok('the old generation alive and answering, the new one broken: not verified', r.ok === false &&
	index(r.why, 'not generation') >= 0, r);
ok('nothing is probed for an engine that is not the published one, and the old one\'s success is not taken',
	length(cmds) == 0 && P.same_tag(record().tag, T1), [ cmds, record() ]);
ok('it waits the verify timeout (at least 10 s), not longer', clock - t0 >= 9000 && clock - t0 <= 10000, clock - t0);
// The new generation is published, but its pid is another process.
fresh();
publish(T2, [ { ...T2, start: '901' } ]);
answers = [ [ 'ping', 0 ] ];
r = P.verify_alive('main', 10, T2, config());
ok('the confirmed identity\'s pid is another process: not verified, nothing probed', r.ok === false && length(cmds) == 0,
	[ r, cmds ]);
// A record of the same generation and pid but another start (a pid reused).
fresh();
publish(T2, [ T2 ]);
P.note('pv_main', { ...T2, start: '1' }, { ok: true }, clock);
answers = [];
r = P.verify_alive('main', 10, T2, config());
ok('a success recorded for another process of the same pid does not count', r.ok === false && length(cmds) > 0, r);
// The confirmed engine answers: verified, recorded.
fresh();
publish(T2, [ T2 ]);
answers = [ [ "'9.9.9.9'", 0 ] ];
r = P.verify_alive('main', 10, T2, config());
ok('the confirmed engine answers: verified, its success recorded', r.ok === true && P.same_tag(record().tag, T2) &&
	record().ok_at != null, [ r, record() ]);
// A tick's success of the same engine after the verify began is taken.
fresh();
publish(T2, [ T2 ]);
answers = [];
on_cmd = function() { on_cmd = null; P.note('pv_main', T2, { ok: true }, clock); };
r = P.verify_alive('main', 10, T2, config());
ok('a success of the confirmed engine recorded meanwhile (by the tick) verifies it', r.ok === true, r);
// One from before the verify began is not.
fresh();
publish(T2, [ T2 ]);
P.note('pv_main', T2, { ok: true }, clock - 1);
answers = [];
r = P.verify_alive('main', 10, T2, config());
ok('a success from before the verify began does not verify', r.ok === false && index(r.why, 'did not answer') >= 0, r);
// It probes until its bound, and counts the misses.
fresh();
publish(T2, [ T2 ]);
answers = [];
t0 = clock;
r = P.verify_alive('main', 12, T2, config());
ok('nothing answers: not verified at its bound, the misses counted', r.ok === false && clock - t0 <= 12000 &&
	record().misses >= 1, [ r, clock - t0, record() ]);
// The deadline in force bounds it.
fresh();
publish(T2, [ T2 ]);
t0 = clock;
r = C.with_deadline(C.clock.now() + 3, () => P.verify_alive('main', null, T2, config()));
ok('a deadline in force (3 s) bounds the verify', r.ok === false && clock - t0 <= 3000, clock - t0);
// The instance's verify timeout, when longer than 10 s.
fresh();
publish(T1, [ T1 ]);
t0 = clock;
r = P.verify_alive('main', null, T2, config({ verify_timeout: '20' }));
ok('a verify_timeout of 20 s is the bound', clock - t0 > 10000 && clock - t0 <= 20000, clock - t0);
r = P.verify_alive('main', null, { gen: G2 }, config());
ok('no whole identity to verify: refused at once', r.ok === false && index(r.why, 'no engine identity') == 0, r);
// A success is taken only for the engine published and alive as it is
// taken, recorded between the verify's start and now.
fresh();
publish(T1, [ T1, T2 ]);
P.note('pv_main', T2, { ok: true }, clock);
r = P.verify_alive('main', 10, T2, config());
ok('a success recorded for an engine that is no longer the published one does not verify it', r.ok === false, r);
fresh();
publish(T2, []);
P.note('pv_main', T2, { ok: true }, clock);
r = P.verify_alive('main', 10, T2, config());
ok('a success recorded for the published engine whose process is gone does not verify it', r.ok === false, r);
fresh();
publish(T2, [ T2 ]);
P.note('pv_main', T2, { ok: true }, clock + 600000);
r = P.verify_alive('main', 10, T2, config());
ok('a success recorded with a time still to come is no result', r.ok === false, r);
fresh();
publish(T2, [ T2 ]);
{
	let sleep0 = P.io.sleep;
	P.io.sleep = function(ms) { clock += ms; P.note('pv_main', T2, { ok: true }, clock); publish(T1, [ T1 ]); };
	r = P.verify_alive('main', 10, T2, config());
	P.io.sleep = sleep0;
}
ok('a success that comes in during the verify, the engine replaced before it is taken: no result', r.ok === false, r);
fresh();
publish(T2, [ T2 ]);
answers = [ [ 'ping', 0 ] ];
on_cmd = function() { publish(T1, [ T1 ]); };
r = P.verify_alive('main', 10, T2, config());
ok('its own probe answers, but the publication moved on meanwhile: no result', r.ok === false, r);
fresh();
publish(T2, [ T2 ]);
P.note('pv_main', { ...T2, boot: 'boot-b' }, { ok: true }, clock);
r = P.verify_alive('main', 10, T2, config());
ok('a success of the same pid and start under another boot does not verify', r.ok === false, r);

// ── external_ip: the trace ───────────────────────────────────────────────
let fx = (n) => readfile(HERE + '/fixtures/trace/' + n);
ok('a full trace body: its ip', P.trace_ip(200, fx('full.txt')) == '203.0.113.7');
ok('an IPv6 ip', P.trace_ip(200, fx('full_v6.txt')) == '2001:db8:5::7');
ok('no ip= line: none', P.trace_ip(200, fx('no_ip.txt')) == null);
ok('two ip= lines: none', P.trace_ip(200, fx('two_ip.txt')) == null);
ok('ip= holding junk: none', P.trace_ip(200, fx('junk_ip.txt')) == null);
ok('a body over the cap: none', length(fx('over_cap.txt')) > P.TRACE_MOST && P.trace_ip(200, fx('over_cap.txt')) == null);
ok('a status other than 200: none', P.trace_ip(503, fx('full.txt')) == null && P.trace_ip(301, fx('full.txt')) == null);
ok('CRLF line ends are read', P.trace_ip(200, 'h=1.1.1.1\r\nip=203.0.113.8\r\n') == '203.0.113.8');
let argv = null, out = '', code = 0;
P.io.run = function(a) { argv = a; return { code: code, stdout: out }; };
out = fx('full.txt') + '200';
r = P.external_ip('pv_main');
ok('external_ip: the trace through the TUN, with its cap and the status written after the body',
	r.ip == '203.0.113.7' && r.interface == 'pv_main' && sprintf('%J', argv) == sprintf('%J', [ 'curl', '--interface',
	'pv_main', '-s', '-m', '8', '--max-filesize', '4096', '-w', '%{http_code}', 'https://1.1.1.1/cdn-cgi/trace' ]),
	[ r, argv ]);
out = fx('full.txt') + '404';
ok('external_ip: a 404 is an error', P.external_ip('pv_main').error == 'could not determine the external IP');
out = fx('full.txt') + '200';
code = 63;
ok('external_ip: curl failing (over the size cap) is an error', P.external_ip('pv_main').error != null);
code = 0;
out = '';
ok('external_ip: nothing at all is an error', P.external_ip('pv_main').error != null);
ok('external_ip: no valid device, no command', P.external_ip('pv main').error != null);

// ── a result is never lost to another written in between ────────────────
{
	let Cm = require('burrow.common');
	P.note('pv_main', T1, { ok: true }, 1000);
	let l = Cm.acquire_owned_lock(Cm.private_path('burrow_probe_pv_main.lock').path);
	let t0 = global.clock(true);
	let rec = P.note('pv_main', T1, { ok: false }, 1100);
	let t1 = global.clock(true);
	let ms = (t1[0] - t0[0]) * 1000 + int((t1[1] - t0[1]) / 1000000);
	let quick = Cm.with_deadline(Cm.clock.now() - 1, () => P.note('pv_main', T1, { ok: false }, 1200));
	Cm.release_owned_lock(l);
	ok(sprintf('a note while another holds the record\'s lock: nothing recorded, after at most its 2 s (%d ms)', ms),
		l != null && rec == null && ms >= 1900 && ms < 3000 && P.read_record('pv_main').misses == 0, [ rec, ms, P.read_record('pv_main') ]);
	ok('and past the deadline in force it is not waited for', quick == null && P.read_record('pv_main').misses == 0, quick);
	rec = P.note('pv_main', T1, { ok: false }, 1300);
	ok('once the lock is free, the note is taken', rec != null && rec.misses == 1 && P.read_record('pv_main').misses == 1, rec);
	ok('the record\'s lock is in the private directory (0700), not in the run directory',
		trim(sh('stat -c %a ' + Cm.PRIVATE_DIR)) == '700' && trim(sh('ls ' + Cm.PRIVATE_DIR + ' | grep -c "^burrow_probe_pv_main.lock"')) != '0' &&
		trim(sh('ls ' + Cm.RUN_DIR + ' | grep -c "^burrow_probe_" || true')) == '0', sh('ls -la ' + Cm.RUN_DIR + ' ' + Cm.PRIVATE_DIR));
	// A private directory another made (here: a symlink to one): never used.
	sh(sprintf('rm -rf %s; mkdir -m 0700 %s.elsewhere; ln -s %s.elsewhere %s', Cm.PRIVATE_DIR, Cm.PRIVATE_DIR, Cm.PRIVATE_DIR,
		Cm.PRIVATE_DIR));
	rec = P.note('pv_main', T1, { ok: false }, 1400);
	ok('the private directory a symlink: nothing recorded, no lock made through it', rec == null &&
		P.read_record('pv_main').misses == 1 && !length(trim(sh('ls ' + Cm.PRIVATE_DIR + '.elsewhere'))), rec);
	sh(sprintf('rm -rf %s %s.elsewhere', Cm.PRIVATE_DIR, Cm.PRIVATE_DIR));
}

// ── the real read of the publisher's state ──────────────────────────────
// What the daemon's job calls first in the probe (tick): the state the
// publisher wrote, or null when there is none; never an error.
{
	let td = getenv('BURROW_TUNNEL_DIR');
	sh('mkdir -p ' + td);
	writefile(td + '/pubstate.json', sprintf('%J', { epoch: 7, instances: {} }));
	let got = null, err = null;
	try { got = REAL_PUBSTATE(); } catch (e) { err = (type(e) == 'object') ? e.message : e; }
	unlink(td + '/pubstate.json');
	let none = null;
	try { none = REAL_PUBSTATE(); } catch (e) { err = err || ((type(e) == 'object') ? e.message : e); }
	ok('the probe reads the publisher\'s state as it is written, and none as none', err == null && type(got) == 'object' &&
		got.epoch == 7 && none == null, [ got, none, err ]);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROBE TESTS PASSED');
exit(fails ? 1 : 0);
