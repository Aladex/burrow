#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The recovery of a process tunnel (burrow.recover): dead_path (SIGHUP once
// per episode, the restart 60 s later, the credential ladder after the
// second failed episode), process_down (procd gave up, fast exits; the
// ladder at most once an hour), registration_expired (the renewal first);
// the ladder's second rung only with auth evidence of the instance's own
// engine within 10 min; the order pinned: never a rotation, whatever the
// pin, the watchdog or the number of servers.
//
// The provider is the fake process provider behind its scripted API,
// through the contract's context double; pubstate, the processes, the
// signals, the log and the clocks are fakes; the probe records are real
// files in a relocated tunnel directory. Run via tests/run.sh, in a child
// process.

'use strict';

import { writefile, mkdir, popen } from 'fs';
import { cursor } from 'uci';

const RUN = getenv('BURROW_RUN_DIR');
const W = RUN + '/recover-test';

if (getenv('PVT_RECOVER_CHILD') != '1') {
	popen('rm -rf ' + W).close();
	mkdir(W);
	let p = popen('PVT_RECOVER_CHILD=1 BURROW_TUNNEL_DIR=' + W + '/burrow-tunnel BURROW_TEST_ROOT=' + W + '/root ' +
		getenv('UCODE') + ' ' + getenv('PVT_UCODE_L') + ' -S ' + sourcepath() + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const RC = require('burrow.recover');
const E = require('burrow.engine');
const P = require('burrow.probe');
const CTX = loadfile(HERE + '/contract/ctx.uc')();
const API = loadfile(HERE + '/fixtures/fake_process_api.uc')();
const PROV = loadfile(HERE + '/fixtures/fake_process_provider.uc')();
const C = require('burrow.contract');
C.register_engine('fake', { options: { mode: { type: 'enum', values: [ 'fast', 'slow' ] } } });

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
const TD = getenv('BURROW_TUNNEL_DIR');
const MYGID = int(trim(sh('id -g')));
mkdir(W + '/root');
mkdir(W + '/root/etc');
writefile(W + '/root/etc/passwd', sprintf('root:x:0:0:root:/root:/bin/ash\nburrowtun:x:427:%d:burrowtun:/var:/bin/false\n',
	MYGID));
writefile(W + '/root/etc/group', 'root:x:0:\n' + sprintf('burrowtun:x:%d:\n', MYGID));
E.io.root_uid = int(trim(sh('id -u')));
E.io.chown = (p, u, g) => true;

const G1 = E.sha256('generation one'), G2 = E.sha256('generation two');
const MONTHS = [ 'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec' ];
// ucode's localtime() counts weekdays 1 (Monday) to 7 (Sunday): Sunday is
// read as 7 % 7.
const DAYS = [ 'Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat' ];
// A logread line written at wall time `t` by `prog[pid]`.
function log_line(t, prog, pid, text) {
	let l = localtime(t);
	return sprintf('%s %s %2d %02d:%02d:%02d %04d daemon.err %s[%d]: %s', DAYS[l.wday % 7], MONTHS[l.mon - 1], l.mday, l.hour,
		l.min, l.sec, l.year, prog, pid, text);
}

// ── the fakes ────────────────────────────────────────────────────────────
let mono, wall, ps, procs, calls, log, world, backing, reg_rec, intent, boot_wall;
function config(extra) {
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1', tunnel: 'process',
		provider: 'fakeproc', ...(extra || {}) }, wgo: { '.type': 'instance', interface: 'wg0', enabled: '1' } },
		network: { pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' }, wg0: { '.type': 'interface',
		proto: 'wireguard' } } };
	return cursor();
}
RC.io.mono_ms = () => mono;
RC.io.now = () => wall;
RC.io.pubstate = () => ps;
RC.io.intent = (iface) => intent;
RC.io.identity = (pid) => procs[pid];
// A process of this boot ('b1') started `start` clock ticks after it.
RC.io.started = (tag) => (type(tag) == 'object' && tag.boot == 'b1') ? boot_wall + int(int(tag.start) / 100) : null;
RC.io.kill = function(pid, sig) { push(calls, 'kill ' + sig + ' ' + pid); return true; };
RC.io.registration = (name) => reg_rec;
RC.io.register = function(uci, name, opts) {
	push(calls, 'register ' + sprintf('%J', opts));
	return PROV.register_key(backing.instance(name), null, (reg_rec != null) ? reg_rec.registration : null, opts);
};
RC.io.record = function(uci, name, registration) {
	push(calls, 'record');
	reg_rec = { provider: 'fakeproc', registration: registration, registered_at: wall };
	return true;
};
RC.io.reconcile = function(name) { push(calls, 'reconcile'); return { ok: true }; };
RC.io.lift_backoff = function(name) { push(calls, 'lift'); return true; };
RC.io.logread = () => join('\n', log) + '\n';

// The engine `pid` (start time `start`) of generation `gen` published and
// alive, `restarts` so far.
function engine(gen, pid, start, restarts) {
	ps = { epoch: 3, instances: { main: { tun: 'pv_main', last_safe_claims: [ { net: 'guest', dev: 'br-guest' } ],
		activated_epoch: 3, engine: { gen: gen, pid: pid, start: start, boot: 'b1', since: wall, restarts: restarts || 0 } } } };
	procs = { [pid]: { pid: pid, start: start, boot: 'b1' } };
	intent = { run: true, gen: gen, argv: [ '/usr/bin/trusttunnel_client', '-c', '/var/run/burrow/x.toml' ] };
	return ps.instances.main.engine;
}
// procd gives up on the engine of generation `gen`, as the daemon brings
// it to the recovery: the publisher records the give-up, its generation and
// the backoff (burrow.publish); the reconcile of the same job holds the
// engine out for the backoff (its intent says "backed off" and names the
// generation it holds out) and its publication stops the engine (none
// recorded, no process).
function gives_up(gen, wait_s) {
	let inst = ps.instances.main;
	inst.gave_up_at = wall;
	inst.gave_up_gen = gen;
	inst.gave_ups = (type(inst.gave_ups) == 'int') ? inst.gave_ups + 1 : 1;
	inst.backoff_until = wall + (wait_s || 60);
	delete inst.engine;
	procs = {};
	intent = { run: false, reason: 'backed off', gen: gen };
}
function fresh(world_opts) {
	config();
	sh('rm -rf ' + TD + ' ' + RUN + '/burrow/burrow_recover_main.json');
	E.ensure_dirs('pv_main');
	mono = 50000000;
	wall = time();
	boot_wall = wall - 3600;
	calls = [];
	log = [];
	// An instance whose engine runs has its registration stored.
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall + 30 * 86400 },
		registered_at: wall - 86400 };
	backing = CTX.make({ provider: 'fakeproc', now: wall, options: { speed: 'fast' },
		respond: function(req) { return world.respond(req); } });
	world = API.make({ now: () => wall });
	world.tokens['tok-1'] = true;
	backing.account().secrets.set('session', { token: 'tok-1', epoch: 1, expires_at: wall + 30 * 86400 });
	engine(G1, 4100, '700');
}
// A probe of the running engine after the last recovery step (the next
// tick's, which comes before its recovery): `ok` or a miss, recorded.
function probe(okk) {
	let e = ps.instances.main.engine;
	P.note('pv_main', { gen: e.gen, pid: e.pid, start: e.start, boot: e.boot }, { ok: okk }, mono + 1000);
}
// One tick, `s` seconds after the last.
function tick(s) {
	mono += s * 1000;
	wall += s;
	backing.set_now(wall);
	return RC.tick('main', cursor());
}
function readfile_src() {
	return require('fs').readfile(HERE + '/../files/usr/share/ucode/burrow/recover.uc') || '';
}

let acts = () => filter(calls, (c) => substr(c, 0, 6) != 'record');

// ── dead_path: the episode, step by step ─────────────────────────────────
fresh();
probe(true);
let r = tick(30);
ok('the engine answers: nothing to recover', r.reason == null && r.action == null && !length(calls), [ r, calls ]);
probe(false);
r = tick(30);
ok('one miss: nothing yet', r.reason == null && !length(calls), [ r, calls ]);
probe(false);
r = tick(30);
ok('two misses in a row: SIGHUP to the engine, once', r.reason == 'dead_path' && sprintf('%J', calls) == '[ "kill HUP 4100" ]',
	[ r, calls ]);
probe(false);
r = tick(30);
ok('30 s later, still missing: nothing more (no second SIGHUP)', length(calls) == 1 && r.action == null, [ r, calls ]);
probe(false);
r = tick(30);
ok('60 s after the SIGHUP, still missing: the engine is restarted (TERM, procd starts it again)',
	sprintf('%J', calls) == '[ "kill HUP 4100", "kill TERM 4100" ]', [ r, calls ]);
// procd started it again: another pid of the same generation.
engine(G1, 4101, '760', 1);
r = tick(30);
ok('the new process has not been probed yet: the episode waits', length(calls) == 2 && r.action == null, [ r, calls ]);
probe(false);
r = tick(30);
ok('60 s after the restart, the new process missing too: episode 1 failed, no ladder yet',
	index(r.action, 'episode 1 failed') >= 0 && length(calls) == 2, [ r, calls ]);
probe(false);
r = tick(30);
ok('the next episode starts with a SIGHUP to the process that runs now', calls[2] == 'kill HUP 4101', [ r, calls ]);
probe(false);
tick(30);
probe(false);
tick(30);
ok('and its restart', calls[3] == 'kill TERM 4101', calls);
engine(G1, 4102, '820', 2);
probe(false);
tick(30);
probe(false);
r = tick(30);
ok('the second episode failed: the credential ladder, a forced fetch, new credentials: the backoff lifted, then ' +
	'a reconcile', index(r.action, 'episode 2 failed') >= 0 && sprintf('%J', acts()) == sprintf('%J', [ 'kill HUP 4100',
	'kill TERM 4100', 'kill HUP 4101', 'kill TERM 4101', 'register { "force": true }', 'lift', 'reconcile' ]), [ r, calls ]);
ok('and the forced fetch asked the service', world.issued == 1 && length(world.cred_requests) == 1, world.issued);

// A success ends the episode.
fresh();
probe(false);
tick(30);
probe(false);
tick(30);
probe(true);
r = tick(30);
ok('an answer through the tunnel after the SIGHUP ends the episode, no restart', r.action ==
	'the engine answers through its tunnel again' && sprintf('%J', calls) == '[ "kill HUP 4100" ]', [ r, calls ]);
probe(false);
probe(false);
r = tick(30);
ok('the next run of misses is a new episode: a SIGHUP again', calls[1] == 'kill HUP 4100', calls);

// An episode does not outlive its generation; an older generation running
// is not recovered.
fresh();
probe(false);
probe(false);
tick(30);
engine(G2, 4200, '900');
probe(false);
probe(false);
r = tick(30);
ok('a new generation: its misses open an episode of its own (a SIGHUP, not the old episode\'s restart)',
	calls[1] == 'kill HUP 4200', calls);
fresh();
intent.gen = G2;
probe(false);
probe(false);
r = tick(30);
ok('an older generation runs while another is wanted: not recovered', r.reason == null && !length(calls), [ r, calls ]);
fresh();
intent = { run: false, reason: 'claim refused: guest x' };
probe(false);
probe(false);
r = tick(30);
ok('no intent to run: nothing recovered', r.reason == null && !length(calls), calls);
fresh();
procs = {};
probe(false);
probe(false);
r = tick(30);
ok('the published process gone: nothing signalled', r.reason == null && !length(calls), calls);
fresh();
procs[4100].start = '701';
probe(false);
probe(false);
r = tick(30);
ok('the pid now another process: nothing signalled', !length(calls), calls);

// ── the ladder's second rung: only with auth evidence ────────────────────
// Two failed episodes, the forced fetch answering the same credentials.
let two_episodes = function() {
	world.same_credentials = true;
	backing.instance('main');
	// The credentials the engine runs with, fetched before.
	PROV.register_key(backing.instance('main'), null, null, { force: true });
	world.cred_requests = [];
	for (let k = 0; k < 2; k++) {
		probe(false);
		probe(false);
		tick(30);
		probe(false);
		tick(60);
		engine(G1, 4110 + k, sprintf('%d', 800 + k), k + 1);
		probe(false);
		r = tick(60);
	}
	return r;
};
fresh();
r = two_episodes();
ok('the same credentials, no authorization failure logged: no new app id; the endpoint is left to a server change',
	length(world.cred_requests) == 1 && index(r.action, 'only a change of server helps') >= 0 &&
	index(sprintf('%J', calls), 'new_app_id') < 0, [ r, world.cred_requests ]);
ok('and a reconcile after the rung', calls[length(calls) - 1] == 'reconcile', calls);
fresh();
push(log, log_line(wall + 200, 'trusttunnel_client', 4999, 'Authorization Required'));
r = two_episodes();
ok('"Authorization Required" logged by a process not this instance\'s: no new app id', length(world.cred_requests) == 1,
	world.cred_requests);
fresh();
push(log, log_line(wall - 400, 'trusttunnel_client', 4100, 'proxy: Authorization Required'));
r = two_episodes();
ok('logged by this instance\'s engine, but more than 10 min before: no new app id', length(world.cred_requests) == 1,
	world.cred_requests);
fresh();
push(log, log_line(wall + 250, 'trusttunnel_client', 4111, 'proxy: Authorization Required (407)'));
r = two_episodes();
ok('logged by this instance\'s engine within 10 min: a new app id is asked for, its credentials fetched, the ' +
	'backoff lifted, a reconcile', length(world.cred_requests) == 2 && world.cred_requests[1].new_app_id === true &&
	sprintf('%J', slice(acts(), -5)) == sprintf('%J', [ 'register { "force": true }', 'reconcile',
	'register { "force": true, "new_app_id": true }', 'lift', 'reconcile' ]) &&
	index(r.action, 'new app id fetched') >= 0, [ r, calls ]);
fresh();
push(log, log_line(wall + 250, 'trusttunnel_client', 4111, 'connected'));
r = two_episodes();
ok('a line of the engine without the words: no new app id', length(world.cred_requests) == 1, world.cred_requests);

// The parsing itself.
ok('a logread line\'s time is read back as written', RC.line_time(log_line(wall, 'x', 1, 'y')) == wall);
ok('a line that is not logread\'s has no time', RC.line_time('Authorization Required') == null &&
	RC.line_time('Xyz Abc 12 00:00:00 2000 x[1]: y') == null);
{
	let e7 = { pid: 7, prog: 'e', first: wall - 100, last: wall };
	let line = log_line(wall - 50, 'e', 7, 'Authorization Required');
	ok('evidence: the pid must be one of the engine\'s', RC.auth_evidence(line, [ e7 ], wall) &&
		!RC.auth_evidence(line, [ { ...e7, pid: 70 }, { ...e7, pid: 8 } ], wall));
	ok('evidence: the program must be the engine\'s', !RC.auth_evidence(log_line(wall - 50, 'other', 7,
		'Authorization Required'), [ e7 ], wall) && RC.auth_evidence(log_line(wall - 50, '/usr/bin/e', 7,
		'Authorization Required'), [ e7 ], wall));
	ok('evidence: within the span the pid was the engine\'s, not before, not after',
		!RC.auth_evidence(log_line(wall - 101, 'e', 7, 'Authorization Required'), [ e7 ], wall) &&
		!RC.auth_evidence(log_line(wall + 1, 'e', 7, 'Authorization Required'), [ { ...e7, last: wall + 5 } ], wall) &&
		!RC.auth_evidence(log_line(wall - 20, 'e', 7, 'Authorization Required'), [ { ...e7, last: wall - 30 } ], wall));
	ok('evidence: no log, no engines: none', !RC.auth_evidence(null, [ e7 ], wall) && !RC.auth_evidence(line, [], wall));
}

// ── process_down ─────────────────────────────────────────────────────────
fresh();
gives_up(G1);
r = tick(30);
ok('procd gave up: process_down, the ladder at once (a forced fetch), new credentials lift the backoff',
	r.reason == 'process_down' && sprintf('%J', acts()) == '[ "register { \\"force\\": true }", "lift", "reconcile" ]',
	[ r, calls ]);
r = tick(30);
ok('the same give-up is handled once', r.reason == null && length(acts()) == 3, [ r, calls ]);
// Started again once the backoff was lifted, and given up on again.
engine(G1, 4101, '760', 0);
tick(30);
gives_up(G1);
r = tick(30);
ok('another give-up within the hour: no ladder; the engine starts again after its backoff', r.reason == 'process_down' &&
	length(acts()) == 3 && index(r.action, 'less than an hour ago') >= 0, [ r, calls ]);
mono += 3600 * 1000;
engine(G1, 4102, '770', 0);
gives_up(G1);
r = tick(30);
ok('one more than an hour after the ladder: the ladder again', length(acts()) == 6 && acts()[3] ==
	'register { "force": true }', [ r, calls ]);
// Fast exits: three restarts of the generation within 10 min.
fresh();
engine(G1, 4100, '700', 0);
tick(30);
engine(G1, 4101, '710', 1);
tick(60);
engine(G1, 4102, '720', 2);
r = tick(60);
ok('two restarts: not yet', r.reason == null && !length(acts()), [ r, calls ]);
engine(G1, 4103, '730', 3);
r = tick(60);
ok('the third restart within 10 min: process_down, the ladder', r.reason == 'process_down' &&
	acts()[0] == 'register { "force": true }', [ r, calls ]);
fresh();
r = tick(30);
for (let k = 1; k <= 3; k++) {
	engine(G1, 4100 + k, sprintf('%d', 700 + k), k);
	r = tick(400);
}
ok('three restarts seen, spread over 20 min (two within any 10): no process_down', r.reason == null &&
	!length(acts()) && length(RC.state('main').exits) == 2, [ r, calls, RC.state('main') ]);
// The control plane cannot be reached: the rung fails, nothing else changes.
fresh();
world.scenario = 'network_down';
gives_up(G1);
r = tick(30);
ok('the forced fetch fails: said, nothing reconciled, nothing lifted (the backoff stays)', r.reason == 'process_down' &&
	index(r.action, 'the forced credential fetch failed') == 0 && sprintf('%J', acts()) == '[ "register { \\"force\\": true }" ]',
	[ r, calls ]);

// Another instance of the account is fetching its credentials when a rung
// asks (the provider answers busy): the ladder is not spent, and the next
// tick runs it, without another give-up.
let busy_for = function(pred) {
	let real = RC.io.register;
	RC.io.register = function(uci, name, opts, prev) {
		if (!pred(opts))
			return real(uci, name, opts, prev);
		push(calls, 'register ' + sprintf('%J', opts));
		return { ok: false, error: { code: 'busy', message: 'the account\'s credentials are being fetched; try again shortly' } };
	};
	return function() { RC.io.register = real; };
};
let registers = () => filter(acts(), (c) => index(c, 'register') == 0);
{
	fresh();
	let undo = busy_for((o) => true);
	gives_up(G1);
	r = tick(30);
	let st = RC.state('main') || {};
	ok('a rung answered busy is not spent: no ladder time recorded, looked at again the next tick',
		r.reason == 'process_down' && st.ladder_at == null && st.rung == null && index(r.action || '', 'next tick') >= 0 &&
		length(registers()) == 1, [ r, st, calls ]);
	undo();
	r = tick(30);
	ok('the next tick runs the ladder, without another give-up', r.reason == 'process_down' &&
		sprintf('%J', slice(acts(), 1)) == '[ "register { \\"force\\": true }", "lift", "reconcile" ]', [ r, calls ]);
	r = tick(30);
	ok('and once only', length(registers()) == 2, [ r, calls ]);
}
{
	fresh();
	world.scenario = 'network_down';
	gives_up(G1);
	tick(30);
	world.scenario = 'ok';
	r = tick(30);
	engine(G1, 4101, '760', 0);
	tick(30);
	gives_up(G1);
	r = tick(30);
	ok('a rung that failed otherwise is spent: the next give-up within the hour runs no ladder',
		length(registers()) == 1 && index(r.action, 'less than an hour ago') >= 0, [ r, calls ]);
}
{
	fresh();
	let undo = busy_for((o) => true);
	r = two_episodes();
	let st = RC.state('main') || {};
	ok('the same for the ladder after two failed episodes', r.reason == 'dead_path' && st.ladder_at == null &&
		index(r.action || '', 'next tick') >= 0, [ r, st ]);
	undo();
	r = tick(30);
	ok('and the next tick runs it', r.reason == 'dead_path' && registers()[length(registers()) - 1] ==
		'register { "force": true }' && type((RC.state('main') || {}).ladder_at) == 'int', [ r, calls ]);
}
{
	fresh();
	push(log, log_line(wall + 250, 'trusttunnel_client', 4111, 'proxy: Authorization Required (407)'));
	let undo = busy_for((o) => o.new_app_id === true);
	r = two_episodes();
	let st = RC.state('main') || {};
	ok('the second rung answered busy: the ladder is not spent either', st.ladder_at == null && st.rung == null &&
		index(r.action || '', 'next tick') >= 0, [ r, st ]);
	undo();
}
{
	// The ladder was owed for G1; G2 is published and answers before the
	// next tick: nothing is fetched for it.
	fresh();
	let undo = busy_for((o) => true);
	gives_up(G1);
	tick(30);
	undo();
	engine(G2, 6201, '1200', 0);
	probe(true);
	let n = length(registers());
	r = tick(30);
	let st = RC.state('main') || {};
	ok('a ladder owed for a generation no longer intended is dropped: nothing fetched for the next one',
		length(registers()) == n && st.ladder_owed == null, [ r, calls, st ]);
}
{
	fresh();
	push(log, log_line(wall + 250, 'trusttunnel_client', 4111, 'proxy: Authorization Required (407)'));
	let undo = busy_for((o) => o.new_app_id === true);
	two_episodes();
	let n = length(registers());
	tick(30);
	tick(30);
	tick(30);
	let regs = slice(registers(), n);
	ok('while the second rung is answered busy, each tick asks it again alone (the first rung is not fetched again)',
		length(regs) == 3 && length(filter(regs, (c) => index(c, 'new_app_id') >= 0)) == 3, regs);
	undo();
	r = tick(30);
	let st = RC.state('main') || {};
	ok('once the account is free the second rung is fetched, and the ladder is spent',
		index(r.action || '', 'new app id fetched') >= 0 && type(st.ladder_at) == 'int' && st.ladder_owed == null &&
		length(registers()) == n + 4, [ r, st, slice(registers(), n) ]);
}
{
	// The second rung is owed; before the next tick another operation
	// stores a registration: the evidence is about the credentials of
	// before, and no new app id is asked for.
	fresh();
	push(log, log_line(wall + 250, 'trusttunnel_client', 4111, 'proxy: Authorization Required (407)'));
	let undo = busy_for((o) => o.new_app_id === true);
	two_episodes();
	undo();
	reg_rec = { ...reg_rec, registered_at: wall + 1 };
	let n = length(registers());
	r = tick(30);
	ok('an owed second rung after another operation stored a registration: no new app id asked for',
		length(registers()) == n && index(r.action || '', 'another operation stored a registration') >= 0, [ r, calls ]);
}
{
	// A debt as the state holds it after a give-up whose ladder was put off:
	// it runs only while it reads (a known reason, rung 1, or rung 2 with the
	// record's key), and never within the hour of a ladder.
	const COM = require('burrow.common');
	let owe = function(debt, ladder_ago_ms) {
		fresh();
		gives_up(G1);
		let st = { down_seen: ps.instances.main.gave_up_at, ladder_owed: debt };
		if (ladder_ago_ms != null)
			st.ladder_at = mono - ladder_ago_ms;
		COM.atomic_write(RUN + '/burrow/burrow_recover_main.json', sprintf('%J', st), 0o600);
		let n = length(registers());
		let r = tick(30);
		return { fetched: length(registers()) - n, r: r, st: RC.state('main') || {} };
	};
	let o = owe({ reason: 'process_down', gen: G1, rung: 1 });
	ok('an owed ladder that reads, for the generation intended: it runs, once', o.fetched == 1 &&
		o.st.ladder_owed == null && type(o.st.ladder_at) == 'int', o);
	o = owe({ reason: 'dead_path', gen: G1, rung: 1 }, 600000);
	ok('the same with a ladder ten minutes before: nothing fetched, the debt gone', o.fetched == 0 &&
		o.st.ladder_owed == null, o);
	let odd = [
		[ 'a reason no ladder runs for', { reason: 'registration_due', gen: G1, rung: 1 } ],
		[ 'rung 3', { reason: 'process_down', gen: G1, rung: 3 } ],
		[ 'rung 0', { reason: 'process_down', gen: G1, rung: 0 } ],
		[ 'rung 2 without the record\'s key', { reason: 'process_down', gen: G1, rung: 2 } ]
	];
	for (let v in odd) {
		o = owe(v[1]);
		ok('an owed ladder of ' + v[0] + ': nothing fetched, the debt gone', o.fetched == 0 && o.st.ladder_owed == null, o);
	}
}

// ── registration_expired: the renewal first ──────────────────────────────
fresh();
reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 }, registered_at: wall - 7 * 86400 };
probe(false);
probe(false);
gives_up(G1);
r = tick(30);
ok('expired, procd gave up and the probe missing: the renewal comes first, alone (no SIGHUP, no ladder)',
	r.reason == 'registration_expired' && r.action == 'renewed' &&
	sprintf('%J', acts()) == '[ "register { }", "reconcile" ]' && reg_rec.registration.expires_at > wall, [ r, calls ]);
r = tick(30);
ok('then the rest, the next tick: process_down', r.reason == 'process_down', r);
// Due before it expires: renewed too.
fresh();
reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall + 3600,
	refresh_at: wall - 10 }, registered_at: wall - 7 * 86400 };
r = tick(30);
ok('due ahead of its expiry: renewed', r.action == 'renewed' && acts()[0] == 'register { }', [ r, calls ]);
// The control plane unreachable: the old credentials stay, a backoff, and
// the rest of the recovery goes on meanwhile.
fresh();
world.scenario = 'network_down';
reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 }, registered_at: wall - 7 * 86400 };
r = tick(30);
ok('the renewal fails: the credentials in use stay (nothing recorded, nothing reconciled), tried again in 5 min',
	r.reason == 'registration_expired' && index(r.action, 'tried again in 300 s') >= 0 &&
	sprintf('%J', calls) == '[ "register { }" ]', [ r, calls ]);
probe(false);
probe(false);
r = tick(30);
ok('while the renewal waits, the path is recovered in place (a SIGHUP)', r.reason == 'dead_path' &&
	calls[1] == 'kill HUP 4100', [ r, calls ]);
tick(270);
ok('5 min on, the renewal is tried again', calls[length(calls) - 1] == 'register { }' && length(filter(calls,
	(c) => c == 'register { }')) == 2, calls);
ok('and failing again it waits twice as long', RC.state('main').renew_at - mono == 2 * RC.RENEW_RETRY_FIRST_MS,
	RC.state('main'));
// Another instance of the account is fetching its credentials (the
// provider answers busy): not a failure, and looked at again the next tick.
{
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 }, registered_at: wall - 7 * 86400 };
	let real = RC.io.register;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		return { ok: false, error: { code: 'busy', message: 'the account\'s credentials are being fetched; try again shortly' } };
	};
	r = tick(30);
	let st = RC.state('main') || {};
	ok('a renewal answered busy is not counted as a failure: no wait recorded, nothing reconciled',
		r.reason == 'registration_expired' && st.renew_fails == null && st.renew_at == null &&
		sprintf('%J', calls) == '[ "register { }" ]' && index(r.action || '', 'next tick') >= 0, [ r, st, calls ]);
	RC.io.register = real;
	r = tick(30);
	ok('the next tick renews', r.action == 'renewed' && length(filter(calls, (c) => c == 'register { }')) == 2, [ r, calls ]);
}
// A renewal the provider answers well, with a record that is still due (no
// later refresh time, the same expiry): stored and reconciled, but not done
// for the backoff; it is tried again on the renewal's ladder, not every
// tick. A renewal that then brings a later time ends the wait.
{
	fresh();
	let exp = wall + 6 * 3600;
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: exp, refresh_at: wall - 10 },
		registered_at: wall - 7 * 86400 };
	let real = RC.io.register;
	let later = false;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		if (later)
			return { ok: true, changed: true, registration: { id: 'account-credentials', expires_at: wall + 7 * 86400,
				refresh_at: wall + 5 * 86400 } };
		return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: exp,
			refresh_at: wall - 10 } };
	};
	let renewals = () => length(filter(calls, (c) => c == 'register { }'));
	r = tick(30);
	let st = RC.state('main') || {};
	ok('a renewal that leaves the record due: stored and reconciled, and a wait kept (5 min)',
		r.reason == 'registration_due' && index(calls, 'record') >= 0 && index(calls, 'reconcile') >= 0 &&
		st.renew_fails == 1 && st.renew_at - mono == RC.RENEW_RETRY_FIRST_MS && index(r.action || '', 'still due') >= 0,
		[ r, st, calls ]);
	for (let i = 0; i < 2 * 120 - 1; i++)
		tick(30);
	// Two hours of ticks: at 0, 5, 15, 35 and 75 min on the ladder.
	ok('two hours of ticks on a record that stays due: 5 renewals, not 240', renewals() == 5, renewals());
	ok('the wait grows on the ladder, at most an hour', RC.state('main').renew_fails == 5 &&
		RC.state('main').renew_at - mono <= RC.RENEW_RETRY_MOST_MS, RC.state('main'));
	later = true;
	// Bounded: an hour of ticks covers the longest wait on the ladder.
	for (let i = 0; i < 120 && renewals() < 6; i++)
		tick(30);
	st = RC.state('main') || {};
	ok('a renewal that brings a later refresh time ends the wait', st.renew_fails == null && st.renew_at == null &&
		reg_rec.registration.refresh_at > wall, [ st, reg_rec ]);
	// Due again (the record's time reached): renewed at the first tick, no
	// wait left over from before.
	later = false;
	reg_rec.registration.refresh_at = wall - 1;
	let n = renewals();
	tick(30);
	ok('due again later: renewed at the first tick, nothing of the old wait', renewals() == n + 1, calls);
	RC.io.register = real;
}
// The clock was set back past the time the record was stored: its renewal
// time is no longer to be trusted, and it is renewed once, then not again.
{
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall + 30 * 86400,
		refresh_at: wall + 20 * 86400 }, registered_at: wall + 2 * 3600 };
	r = tick(30);
	ok('a record stored after the clock\'s present time: renewed', r.reason == 'registration_due' &&
		index(r.action || '', 'renewed') == 0 && acts()[0] == 'register { }', [ r, calls ]);
	// Past the wait it kept (5 min): the record, stored at the new present
	// time, is not renewed again.
	for (let i = 0; i < 30; i++)
		tick(30);
	ok('then not again (stored at the new present time)',
		length(filter(calls, (c) => c == 'register { }')) == 1, calls);
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall + 30 * 86400,
		refresh_at: wall + 20 * 86400 }, registered_at: wall - 10 };
	for (let i = 0; i < 10; i++)
		tick(30);
	ok('control: a record stored in the past and not due is not renewed',
		length(filter(calls, (c) => c == 'register { }')) == 0, calls);
}
// The clock set back again before every tick: each tick finds the record
// stored after the present time. Renewals that bring no later expiry stay
// on the clock's own ladder (clock_at), for two hours and for two days; the
// failure and still-due ladder (renew_at) is not touched; one that brings a
// later expiry ends the wait.
{
	fresh();
	let exp = wall + 30 * 86400;
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: exp,
		refresh_at: wall + 20 * 86400 }, registered_at: wall - 10 };
	let real = RC.io.register;
	let next_exp = exp;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: next_exp,
			refresh_at: next_exp - 10 * 86400 } };
	};
	let renewals = () => length(filter(calls, (c) => c == 'register { }'));
	let back_tick = function() {
		wall -= 60;
		return tick(30);
	};
	for (let i = 0; i < 240; i++)
		back_tick();
	ok('the clock going back 60 s before every 30 s tick for two hours: 5 renewals, not 240', renewals() == 5,
		renewals());
	let st = RC.state('main') || {};
	ok('the clock\'s wait kept and grown meanwhile, the failure ladder untouched', st.clock_fails == 5 &&
		type(st.clock_at) == 'int' && st.renew_fails == null && st.renew_at == null, st);
	// On to two days of the same: hourly once the ladder is at its most.
	for (let i = 240; i < 2 * 86400 / 30; i++)
		back_tick();
	ok('two days of it: 51 renewals (0, 5, 15, 35, 75, 135 min, then hourly), not 5760', renewals() == 51, renewals());
	// The provider's answer now brings a later expiry: the wait ends.
	next_exp = exp + 86400;
	let n = renewals();
	// Bounded: an hour of ticks covers the longest wait on the ladder.
	for (let i = 0; i < 120 && renewals() == n; i++)
		back_tick();
	st = RC.state('main') || {};
	ok('a renewal that brings a later expiry ends the wait', st.clock_fails == null && st.clock_at == null, st);
	RC.io.register = real;
}
// A record due by its own times and also stored after the present time,
// whose renewal fails: it waits on the failure ladder alone; the clock's
// ladder, clear, lets nothing through.
{
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall + 3600,
		refresh_at: wall - 10 }, registered_at: wall + 2 * 3600 };
	let real = RC.io.register;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		return { ok: false, error: { code: 'network', message: 'down' } };
	};
	let renewals = () => length(filter(calls, (c) => c == 'register { }'));
	for (let i = 0; i < 9; i++)
		tick(30);
	let st = RC.state('main') || {};
	ok('a due record stored after the present time whose renewal fails: one try in its 5 min wait, nothing for the clock',
		renewals() == 1 && st.renew_fails == 1 && st.clock_at == null, [ st, calls ]);
	RC.io.register = real;
}
// A failed renewal of a due record, then the clock set back 2 h: the
// clock-back renewal succeeds and stores a record that is not due (rebased:
// its refresh in 60 s, its expiry in 120 s). That success retires the old
// failure's wait: the new record is renewed at its first due tick, before
// it expires.
{
	fresh();
	let w0 = wall;
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: w0 + 180,
		refresh_at: w0 - 10 }, registered_at: w0 - 3600 };
	let real = RC.io.register;
	let at = [];
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		push(at, wall);
		if (length(at) == 1)
			return { ok: false, error: { code: 'network', message: 'down' } };
		if (length(at) == 2)
			return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: wall + 120,
				refresh_at: wall + 60 } };
		return { ok: true, changed: true, registration: { id: 'account-credentials', expires_at: wall + 7 * 86400,
			refresh_at: wall + 5 * 86400 } };
	};
	tick(30);
	let failed = RC.state('main') || {};
	wall -= 7200;
	tick(30);
	let repair = wall;
	let st = RC.state('main') || {};
	ok('a clock-back renewal after a failed one stores a record that is not due: the failure\'s wait retired, ' +
		'the clock\'s kept', failed.renew_fails == 1 && length(at) == 2 && st.renew_at == null &&
		st.renew_fails == null && st.clock_fails == 1, [ failed, st, at ]);
	for (let i = 0; i < 6; i++)
		tick(30);
	ok('and the new record is renewed at its first due tick, before it expires',
		length(at) == 3 && at[2] >= repair + 60 && at[2] < repair + 60 + 30 && at[2] < repair + 120 &&
		reg_rec.registration.expires_at > repair + 86400, [ at, repair, reg_rec ]);
	RC.io.register = real;
}
// The same, but the clock-back renewal stores a record that is still due:
// the failure's wait stays, and the next tick asks nothing.
{
	fresh();
	let w0 = wall;
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: w0 + 3600,
		refresh_at: w0 - 10 }, registered_at: w0 - 3600 };
	let real = RC.io.register;
	let n = 0;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		if (++n == 1)
			return { ok: false, error: { code: 'network', message: 'down' } };
		return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: wall + 3600,
			refresh_at: wall - 10 } };
	};
	tick(30);
	wall -= 7200;
	tick(30);
	let st = RC.state('main') || {};
	tick(30);
	ok('a clock-back renewal that stores a still-due record: the failure\'s wait stays, nothing asked the next tick',
		n == 2 && st.renew_fails == 1 && type(st.renew_at) == 'int', [ n, st ]);
	RC.io.register = real;
}
// A clock-back renewal answered with the same expiry and only a later
// refresh time: no new pair, so the clock's wait stays, and the clock set
// back again the next tick renews nothing.
{
	fresh();
	let exp = wall + 30 * 86400;
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: exp,
		refresh_at: wall + 10 * 86400 }, registered_at: wall + 3600 };
	let real = RC.io.register;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: exp,
			refresh_at: wall + 20 * 86400 } };
	};
	let renewals = () => length(filter(calls, (c) => c == 'register { }'));
	tick(30);
	let st = RC.state('main') || {};
	ok('a clock-back renewal with the same expiry and a later refresh time: the clock\'s wait stays',
		renewals() == 1 && st.clock_fails == 1 && type(st.clock_at) == 'int', [ st, calls ]);
	wall -= 3600;
	tick(30);
	ok('and the clock set back again the next tick renews nothing', renewals() == 1, calls);
	RC.io.register = real;
}
// The clock settles after a clock-back renewal: the provider rebased the
// record (its refresh in 60 s, its expiry in 120 s), and has a new pair by
// the refresh. The record due by its own refresh time is renewed then, before
// it expires, whatever the clock's wait (5 min) says.
{
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall + 6 * 86400,
		refresh_at: wall + 5 * 86400 }, registered_at: wall + 2 * 3600 };
	let real = RC.io.register;
	let at = [];
	let w0 = wall + 30;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		push(at, wall);
		if (length(at) == 1)
			return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: wall + 120,
				refresh_at: wall + 60 } };
		return { ok: true, changed: true, registration: { id: 'account-credentials', expires_at: wall + 7 * 86400,
			refresh_at: wall + 5 * 86400 } };
	};
	for (let i = 0; i < 12; i++)
		tick(30);
	let st = RC.state('main') || {};
	ok('the clock settles: the record due by its rebased refresh time is renewed when due, before its expiry',
		length(at) == 2 && at[0] == w0 && at[1] >= w0 + 60 && at[1] < w0 + 60 + 30 && at[1] < w0 + 120 &&
		reg_rec.registration.expires_at > w0 + 86400, [ at, w0, reg_rec ]);
	ok('and it ends no wait but its own: the failure ladder clear, the clock\'s kept', st.renew_at == null &&
		st.renew_fails == null && st.clock_fails == 1, st);
	RC.io.register = real;
}
// A renewal answered with a record that has already expired: the wait
// stays too.
{
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 },
		registered_at: wall - 7 * 86400 };
	let real = RC.io.register;
	RC.io.register = function(uci, name, opts) {
		push(calls, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: false, registration: { id: 'account-credentials', expires_at: wall - 5 } };
	};
	r = tick(30);
	let st = RC.state('main') || {};
	ok('a renewal answered with an expired record: stored, and the wait kept', r.reason == 'registration_expired' &&
		index(calls, 'record') >= 0 && st.renew_fails == 1 && type(st.renew_at) == 'int', [ r, st, calls ]);
	tick(30);
	ok('not asked again the next tick', length(filter(calls, (c) => c == 'register { }')) == 1, calls);
	RC.io.register = real;
}

// ── never a rotation; the same whatever the pin, the watchdog, the servers ─
let sequence = function(extra) {
	fresh();
	config(extra);
	for (let k = 0; k < 2; k++) {
		probe(false);
		probe(false);
		tick(30);
		probe(false);
		tick(60);
		engine(G1, 4120 + k, sprintf('%d', 830 + k), k + 1);
		probe(false);
		tick(60);
	}
	return sprintf('%J', acts());
};
let base = sequence();
ok('the in-place sequence: SIGHUP, restart, SIGHUP, restart, then the ladder', base == sprintf('%J', [ 'kill HUP 4100',
	'kill TERM 4100', 'kill HUP 4120', 'kill TERM 4120', 'register { "force": true }', 'lift', 'reconcile' ]), base);
ok('a pinned server: the same, recovered in place', sequence({ exit_country: 'de', exit_server: 'de-fra' }) == base);
ok('the watchdog off: the same', sequence({ watchdog: '0' }) == base);
ok('one location to choose from: the same', sequence({ exit_country: 'de' }) == base);
ok('the recovery has no way to rotate', index(readfile_src(), 'burrow.rotate') < 0 && index(readfile_src(), 'rotate(') < 0);

// ── after the ladder: a change of server asked of the tick ──────────────
// One more failed episode after the ladder of its cycle: the in-place
// recovery has failed as a whole, and the tick is asked for a change of
// server (which only the watchdog's gate lets through: burrow.reconcile
// tick_jobs). Never before the ladder; an answer through the tunnel since
// the ladder starts the next cycle in place.
let episode = function(k) {
	let out = [];
	probe(false);
	probe(false);
	push(out, tick(30));
	probe(false);
	push(out, tick(60));
	engine(G1, 4120 + k, sprintf('%d', 830 + k), k + 1);
	probe(false);
	push(out, tick(60));
	return out;
};
let asked = (rs) => filter(rs, (r) => type(r) == 'object' && r.server_change === true);
for (let extra in [ null, { watchdog: '0' }, { exit_country: 'de', exit_server: 'de-fra' } ]) {
	fresh();
	config(extra);
	let rs = [ ...episode(0), ...episode(1) ];
	let before = asked(rs);
	let ladder_seen = index(acts(), 'register { "force": true }') >= 0;
	let third = episode(2);
	ok(sprintf('two failed episodes and the ladder ask for no change of server; the next failed episode does (%J)',
		extra), ladder_seen && !length(before) && length(asked(third)) == 1 && asked(third)[0] === third[2] &&
		index(third[2].action, 'a change of server is asked') >= 0, [ acts(), third ]);
	ok(sprintf('and the recovery itself rotates nothing: its acts are the in-place ones (%J)', extra),
		!length(filter(acts(), (c) => index(c, 'rotate') >= 0)), acts());
}
fresh();
config();
episode(0);
episode(1);
probe(true);
tick(30);
let next = [ ...episode(2), ...episode(3) ];
ok('an answer through the tunnel after the ladder: the next cycle starts in place (no change of server asked)',
	!length(asked(next)), next);

// ── the rest ─────────────────────────────────────────────────────────────
fresh();
ok('a WireGuard instance is not recovered here', RC.tick('wgo', cursor()) == null);
ok('nor an instance that does not exist, nor a bad name', RC.tick('nosuch', cursor()) == null &&
	RC.tick('../x', cursor()) == null);
{
	let C2 = require('burrow.common');
	let lock = C2.acquire_owned_lock(RUN + '/burrow/burrow_recover_main.lock');
	probe(false);
	probe(false);
	ok('another recovery of the instance running: this one does nothing', RC.tick('main', cursor()) == null &&
		!length(calls));
	C2.release_owned_lock(lock);
}
calls = [];
RC.io.mono_ms = () => null;
r = RC.tick('main', cursor());
ok('no clock: nothing done', r.action == null && !length(calls), r);
RC.io.mono_ms = () => mono;
fresh();
probe(false);
probe(false);
tick(30);
ok('the state is the private directory\'s, 0600', (require('fs').stat(RUN + '/burrow/burrow_recover_main.json').mode & 0o777) == 0o600);
RC.reset('main');
ok('reset forgets it', RC.state('main') == null);
// Names at the run directory's top, where anyone may write: never read.
writefile(RUN + '/burrow_recover_main.json', sprintf('%J', { ladder_at: mono, rung: 2, engines: [] }));
writefile(RUN + '/burrow_recover_other.json', sprintf('%J', { engines: [ { pid: 4100, start: '700', boot: 'b1',
	first: wall - 3600, last: wall } ] }));
ok('a state written at the run directory\'s top (by anyone) is not the instance\'s', RC.state('main') == null &&
	RC.state('other') == null, [ RC.state('main'), RC.state('other') ]);
require('fs').unlink(RUN + '/burrow_recover_main.json');
require('fs').unlink(RUN + '/burrow_recover_other.json');
// The private directory another user's (here: a symlink to one): nothing
// is recovered, nothing written through it.
{
	fresh();
	sh(sprintf('mv %s/burrow %s/burrow.real && mkdir -m 0700 %s/elsewhere && ln -s %s/elsewhere %s/burrow', RUN, RUN, W, W,
		RUN));
	gives_up(G1);
	r = RC.tick('main', cursor());
	let made = trim(sh('ls ' + W + '/elsewhere'));
	sh(sprintf('rm -f %s/burrow && mv %s/burrow.real %s/burrow && rm -rf %s/elsewhere', RUN, RUN, RUN, W));
	ok('the private directory a symlink: nothing recovered, nothing written through it', r == null && !length(calls) &&
		made == '', [ r, calls, made ]);
}

// ── an identity is taken only as it is when acted on ─────────────────────
// A process that replaced the engine during an episode, not by the
// episode's restart, has failed nothing yet.
fresh();
probe(false);
probe(false);
tick(30);
engine(G1, 4200, '950', 1);
require('fs').unlink(TD + '/pv_main/probe.json');
r = tick(60);
ok('a process that replaced the engine during the episode, not probed yet: not restarted', index(calls, 'kill TERM 4200') < 0 &&
	length(calls) == 1, [ r, calls ]);
probe(false);
probe(false);
r = tick(30);
ok('its own misses open an episode of its own: a SIGHUP to it', calls[1] == 'kill HUP 4200', [ r, calls ]);
// The record gone after the SIGHUP: no result, never a miss.
fresh();
probe(false);
probe(false);
tick(30);
require('fs').unlink(TD + '/pv_main/probe.json');
r = tick(60);
ok('the probe record gone after the SIGHUP: no result, no restart', length(calls) == 1, [ r, calls ]);
// A miss from before the SIGHUP is not one after it.
fresh();
probe(false);
probe(false);
tick(30);
r = tick(60);
ok('60 s after the SIGHUP with no probe since: no restart', length(calls) == 1, [ r, calls ]);
// After the episode's restart, the process procd started for it is the
// one observed; another replacement after that ends the episode uncounted.
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
engine(G1, 4101, '760', 1);
probe(false);
tick(30);
engine(G1, 4102, '770', 2);
probe(false);
r = tick(60);
ok('after the restart, a second replacement the episode did not cause: the episode ends, not counted as failed',
	index(r.action || '', 'failed') < 0 && length(calls) == 2 && RC.state('main').episode == null &&
	!RC.state('main').failed, [ r, calls, RC.state('main') ]);
// The process the restart brought, never probed: no result.
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
engine(G1, 4101, '760', 1);
require('fs').unlink(TD + '/pv_main/probe.json');
tick(60);
r = tick(90);
ok('the process the restart brought never probed: the episode ends without a result, not counted as failed',
	index(r.action || '', 'failed') < 0 && !RC.state('main').failed && length(calls) == 2, [ r, calls, RC.state('main') ]);

// The pid reused between its identity and the signal: no signal.
fresh();
probe(false);
probe(false);
{
	let read0 = P.read_record;
	P.read_record = function(iface) { procs[4100].start = '999'; return read0(iface); };
	r = tick(30);
	P.read_record = read0;
}
ok('the process changes between its identity read and the SIGHUP: not signalled, nothing advanced', !length(calls) &&
	RC.state('main').episode == null, [ r, calls, RC.state('main') ]);
fresh();
probe(false);
probe(false);
{
	let read0 = P.read_record;
	P.read_record = function(iface) {
		engine(G1, 4300, '990', 1);
		procs[4100] = { pid: 4100, start: '700', boot: 'b1' };
		return read0(iface);
	};
	r = tick(30);
	P.read_record = read0;
}
ok('the publication moves on between its read and the SIGHUP: not signalled', !length(calls), [ r, calls ]);
fresh();
probe(false);
probe(false);
{
	let PUBM = require('burrow.publish');
	let lock = require('burrow.common').acquire_owned_lock(PUBM.LOCK);
	r = tick(30);
	require('fs').unlink(TD + '/pv_main/probe.json');
	require('burrow.common').release_owned_lock(lock);
}
ok('a publication holding its lock throughout: no signal, nothing advanced', !length(calls) &&
	RC.state('main').episode == null, [ r, calls ]);

// ── process_down concerns the generation intended to run ────────────────
fresh();
intent.gen = G2;
ps.instances.main.gave_up_at = wall;
ps.instances.main.gave_up_gen = G1;
r = tick(30);
ok('a give-up of an older generation does not fetch credentials for the new intent', !length(calls), [ r, calls ]);
fresh();
gives_up(null);
r = tick(30);
ok('a give-up that does not say its generation: discarded', !length(calls), [ r, calls ]);
fresh();
intent = { run: false, reason: 'disabled' };
ps.instances.main.gave_up_at = wall;
ps.instances.main.gave_up_gen = G1;
r = tick(30);
ok('a give-up while the intent is not to run: discarded', !length(calls), [ r, calls ]);
intent = { run: true, gen: G1, argv: [ '/usr/bin/trusttunnel_client', '-c', '/x' ] };
r = tick(30);
ok('and it stays discarded once the intent is to run again', !length(calls), [ r, calls ]);
fresh();
intent.gen = G2;
tick(30);
for (let k = 1; k <= 3; k++) {
	engine(G1, 4100 + k, sprintf('%d', 700 + k), k);
	intent.gen = G2;
	r = tick(60);
}
ok('fast exits of an older generation: no ladder for the new intent', !length(calls), [ r, calls ]);

// ── a step is stored before it is taken ──────────────────────────────────
let logs = [];
RC.io.log = function(m) { push(logs, m); };
fresh();
logs = [];
probe(false);
probe(false);
mkdir(RUN + '/burrow/burrow_recover_main.json');
tick(30);
probe(false);
r = tick(30);
ok('the state cannot be stored: no SIGHUP at all', !length(filter(calls, (c) => substr(c, 0, 5) == 'kill ')), [ r, calls ]);
ok('the debt is said once, not every tick', length(filter(logs, (l) => index(l, 'cannot be stored') >= 0)) == 1, logs);
ok('and the answer names it', index(r.debt || '', 'cannot be stored') >= 0, r);
fresh();
mkdir(RUN + '/burrow/burrow_recover_main.json');
reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 }, registered_at: wall - 7 * 86400 };
r = tick(30);
ok('the state cannot be stored: no renewal is tried', !length(calls), [ r, calls ]);
fresh();
mkdir(RUN + '/burrow/burrow_recover_main.json');
gives_up(G1);
r = tick(30);
ok('the state cannot be stored: no rung of the ladder', !length(calls), [ r, calls ]);
require('fs').rmdir(RUN + '/burrow/burrow_recover_main.json');
r = tick(30);
ok('once it can be stored again, the step is taken', length(calls) > 0 && calls[0] == 'register { "force": true }',
	[ r, calls ]);

// ── evidence: this instance's engine, while it was that ─────────────────
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
engine(G1, 4100, '700', 0);
tick(30);
engine(G1, 4101, '710', 1);
tick(30);
engine(G1, 4102, '720', 2);
tick(30);
engine(G1, 4103, '730', 3);
push(log, log_line(wall + 30, 'foreign_service', 4100, 'Authorization Required'));
r = tick(30);
ok('a line of another program with an old engine pid cannot authorize a new app id', length(world.cred_requests) == 1,
	[ r, calls, world.cred_requests ]);
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
tick(30);
procs = {};
tick(30);
tick(30);
push(log, log_line(wall, 'trusttunnel_client', 4100, 'Authorization Required'));
gives_up(G1);
r = tick(30);
ok('a dead engine kept in pubstate: its line after it was last seen alive does not count', length(world.cred_requests) == 1,
	[ r, calls, RC.state('main') ]);
ok('and its time is no longer refreshed', type(RC.state('main').engines) == 'array' &&
	RC.state('main').engines[0].last < wall - 60, RC.state('main'));
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
tick(30);
push(log, log_line(wall - 10, 'trusttunnel_client', 4100, 'Authorization Required'));
tick(30);
gives_up(G1);
r = tick(30);
ok('the engine\'s own line while it was the engine: a new app id', length(world.cred_requests) == 2 &&
	world.cred_requests[1].new_app_id === true, [ r, calls, world.cred_requests ]);

// ── only stored credentials count ────────────────────────────────────────
fresh();
{
	let record0 = RC.io.record;
	RC.io.record = function(uci, name, registration) { push(calls, 'record FAILED'); return false; };
	gives_up(G1);
	r = tick(30);
	ok('new credentials that cannot be stored: no lift, no reconcile, not said to be fetched',
		index(calls, 'lift') < 0 && index(calls, 'reconcile') < 0 && index(r.action || '', 'new credentials fetched') < 0,
		[ r, calls ]);
	fresh();
	reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 },
		registered_at: wall - 7 * 86400 };
	r = tick(30);
	ok('a renewal that cannot be stored is not a renewal: tried again later, nothing reconciled',
		r.action != 'renewed' && index(calls, 'reconcile') < 0 && type(RC.state('main').renew_at) == 'int', [ r, calls ]);
	RC.io.record = record0;
}
fresh();
{
	let lift0 = RC.io.lift_backoff;
	RC.io.lift_backoff = function(name) { push(calls, 'lift FAILED'); return false; };
	gives_up(G1);
	r = tick(30);
	RC.io.lift_backoff = lift0;
	ok('the backoff that cannot be lifted is said so', index(r.action || '', 'could not be lifted') >= 0, [ r, calls ]);
}
fresh();
{
	let rec0 = RC.io.reconcile;
	RC.io.reconcile = function(name) { push(calls, 'reconcile FAILED'); return { ok: false, why: 'x' }; };
	gives_up(G1);
	r = tick(30);
	RC.io.reconcile = rec0;
	ok('a reconcile that fails is said so', index(r.action || '', 'the reconcile failed') >= 0, [ r, calls ]);
}

// ── a recovered episode clears the failed ones ───────────────────────────
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
engine(G1, 4200, '950', 1);
probe(false);
tick(60);
probe(false);
probe(false);
tick(30);
probe(true);
r = tick(30);
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
engine(G1, 4201, '960', 2);
probe(false);
r = tick(60);
ok('one failed episode, a recovered one, one more failed: no ladder yet',
	!length(filter(calls, (c) => substr(c, 0, 9) == 'register ')) && index(r.action || '', 'episode 1 failed') >= 0,
	[ r, calls ]);

// ── fast exits, renewals and debts: each handled once ───────────────────
fresh();
engine(G1, 4100, '700', 0);
tick(30);
engine(G1, 4101, '710', 1);
tick(60);
engine(G1, 4102, '720', 2);
tick(60);
engine(G1, 4103, '730', 3);
r = tick(60);
{
	let n = length(calls), first = r;
	probe(false);
	probe(false);
	r = tick(30);
	ok('fast exits are handled once: the next tick recovers the path of the engine that runs (a SIGHUP)',
		first.reason == 'process_down' && r.reason == 'dead_path' && calls[n] == 'kill HUP 4103', [ first, r, calls ]);
}
fresh();
reg_rec = { provider: 'fakeproc', registration: { id: 'account-credentials', expires_at: wall - 10 }, registered_at: wall - 7 * 86400 };
{
	let reg0 = RC.io.register;
	let down = function(uci, name, opts) { push(calls, 'register DOWN'); return { ok: false, error: { code: 'network', message: 'down' } }; };
	RC.io.register = down;
	let failed = tick(30);
	RC.io.register = reg0;
	let renewed = tick(300);
	reg_rec.registration.expires_at = wall - 1;
	RC.io.register = down;
	r = tick(30);
	RC.io.register = reg0;
	ok('a renewal that succeeded forgets the failures before it: the next failure waits 5 min again',
		index(failed.action || '', 'tried again in 300 s') >= 0 && renewed.action == 'renewed' &&
		index(r.action || '', 'tried again in 300 s') >= 0, [ failed, renewed, r ]);
}
fresh();
logs = [];
probe(false);
probe(false);
mkdir(RUN + '/burrow/burrow_recover_main.json');
tick(30);
require('fs').rmdir(RUN + '/burrow/burrow_recover_main.json');
probe(false);
tick(30);
sh('rm -f ' + RUN + '/burrow/burrow_recover_main.json');
mkdir(RUN + '/burrow/burrow_recover_main.json');
probe(false);
r = tick(30);
require('fs').rmdir(RUN + '/burrow/burrow_recover_main.json');
ok('the debt is said again when its cause comes back after the state could be stored',
	length(filter(logs, (l) => index(l, 'cannot be stored') >= 0)) == 2, [ r, logs ]);
// Nothing of the recovery's can be written (neither its state nor the
// mark of the debt said): both names taken by directories.
let unwritable = function(on) {
	let names = sprintf('%s/burrow/burrow_recover_main.json %s/burrow/burrow_recover_main.debt', RUN, RUN);
	sh(on ? ('rm -f ' + names + '; mkdir ' + names) : ('rmdir ' + names));
};
fresh();
RC.reset('main');
logs = [];
probe(false);
probe(false);
unwritable(true);
tick(30);
probe(false);
tick(30);
probe(false);
r = tick(30);
unwritable(false);
ok('nothing of the recovery\'s can be written (state nor mark): no signal, and the debt is said once, not at every tick',
	!length(calls) && length(filter(logs, (l) => index(l, 'cannot be stored') >= 0)) == 1, [ r, calls, logs ]);
// The daemon keeps what each job's recovery answered (its jobs are forked
// from it, each with the daemon's memory as it was).
fresh();
RC.reset('main');
logs = [];
RC.note('main', { reason: 'dead_path', action: null, debt: 'the recovery state cannot be stored (' + RUN +
	'/burrow/burrow_recover_main.json)' });
probe(false);
probe(false);
unwritable(true);
r = tick(30);
unwritable(false);
ok('a debt the daemon noted from an earlier job is not said again by the next', index(r.debt || '', 'cannot be stored') >= 0 &&
	!length(filter(logs, (l) => index(l, 'cannot be stored') >= 0)), [ r, logs ]);
RC.note('main', { reason: null, action: null });
unwritable(true);
probe(false);
r = tick(30);
unwritable(false);
ok('a job that answered without a debt makes the daemon forget it: said again when it comes back',
	length(filter(logs, (l) => index(l, 'cannot be stored') >= 0)) == 1, [ r, logs ]);
RC.reset('main');

// ── an engine that does not end on its TERM ─────────────────────────────
fresh();
for (let k = 0; k < 60; k++) {
	probe(false);
	r = tick(30);
}
{
	let hup = length(filter(calls, (c) => c == 'kill HUP 4100')), term = length(filter(calls, (c) => c == 'kill TERM 4100'));
	let other = filter(calls, (c) => c != 'kill HUP 4100' && c != 'kill TERM 4100');
	ok(sprintf('an engine deaf to TERM for 30 min (%d SIGHUP, %d TERM): something more than HUP and TERM is tried ' +
		'(a kill, the ladder) or an episode is counted as failed', hup, term), length(other) > 0 || RC.state('main').failed > 0,
		[ calls, RC.state('main') ]);
}
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
ok('setup: SIGHUP, then the restart', sprintf('%J', calls) == '[ "kill HUP 4100", "kill TERM 4100" ]', calls);
probe(false);
r = tick(5);
ok('the same process 5 s after its TERM: nothing more yet', length(calls) == 2, [ r, calls ]);
probe(false);
r = tick(10);
ok('the same process 15 s after its TERM: a KILL, and the episode has failed', calls[2] == 'kill KILL 4100' &&
	index(r.action || '', 'did not end on its TERM') >= 0 && index(r.action || '', 'episode 1 failed') >= 0 &&
	RC.state('main').failed == 1 && RC.state('main').episode == null, [ r, calls, RC.state('main') ]);
engine(G1, 4101, '760', 1);
probe(false);
r = tick(30);
ok('the process procd starts after the KILL is new: observed afresh, the KILL\'s restart is no exit',
	length(calls) == 3 && r.reason == null && !length(RC.state('main').exits || []), [ r, calls, RC.state('main') ]);
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
probe(false);
{
	// The process changes while the KILL is decided on: it is not sent.
	let id0 = RC.io.identity;
	RC.io.identity = function(pid) { return { ...procs[pid], start: '999' }; };
	r = tick(15);
	RC.io.identity = id0;
}
ok('a process that is no longer the one the TERM went to: no KILL, nothing counted', length(calls) == 2 &&
	!RC.state('main').failed, [ r, calls, RC.state('main') ]);

// ── the recovery's own restarts are not exits ───────────────────────────
fresh();
world.same_credentials = true;
{
	let said = [], restarts = 0, terms = 0;
	for (let k = 0; k < 40; k++) {
		probe(false);
		r = tick(30);
		if (r != null && r.reason != null && r.action != null)
			push(said, sprintf('%d s: %s: %s', (k + 1) * 30, r.reason, substr(r.action, 0, 60)));
		let n = length(filter(calls, (c) => substr(c, 0, 10) == 'kill TERM '));
		if (n > terms) {
			terms = n;
			restarts++;
			engine(G1, 4100 + restarts, sprintf('%d', 700 + 10 * restarts), restarts);
		}
	}
	ok(sprintf('20 min of a dead path, %d restarts, all of them the recovery\'s own: the engine is never said to keep exiting',
		restarts), restarts >= 3 && !length(filter(said, (x) => index(x, 'process_down') >= 0)), said);
}
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
engine(G1, 4101, '760', 1);
tick(30);
engine(G1, 4102, '770', 2);
tick(30);
engine(G1, 4103, '780', 3);
tick(30);
engine(G1, 4104, '790', 4);
r = tick(30);
ok('one restart the recovery caused, three more by themselves within 10 min: those three are fast exits (the ladder)',
	r.reason == 'process_down' && index(calls, 'register { "force": true }') >= 0, [ r, calls, RC.state('main') ]);

// ── auth evidence over the engine's whole life ──────────────────────────
// The engine (as measured against the provider) logs the refusal and ends at once;
// procd starts it again. Each process is seen alive at one tick (by the
// publisher: `since`; by the recovery: `last`), logs 5 s later and is gone.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
for (let k = 0; k <= 3; k++) {
	mono += 30000;
	wall += 30;
	backing.set_now(wall);
	engine(G1, 4100 + k, sprintf('%d', 700 + 10 * k), k);
	r = RC.tick('main', cursor());
	push(log, log_line(wall + 5, 'trusttunnel_client', 4100 + k, 'Error: 5 Authorization Required'));
}
ok('engines that log "Authorization Required" 5 s after the tick that saw them and end: the ladder asks for a new app id',
	length(world.cred_requests) == 2 && world.cred_requests[1].new_app_id === true, [ r, world.cred_requests, RC.state('main').engines, log ]);
// The same, each line written 5 s before the tick at which the publisher
// first saw the (restarted) process.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
for (let k = 0; k <= 3; k++) {
	mono += 30000;
	wall += 30;
	backing.set_now(wall);
	engine(G1, 4100 + k, sprintf('%d', 700 + 10 * k), k);
	push(log, log_line(wall - 5, 'trusttunnel_client', 4100 + k, 'Error: 5 Authorization Required'));
	r = RC.tick('main', cursor());
}
ok('engines procd restarted that logged it 5 s before the publisher first saw them: the ladder asks for a new app id',
	length(world.cred_requests) == 2 && world.cred_requests[1].new_app_id === true, [ r, world.cred_requests, RC.state('main').engines ]);
// The publisher saw each engine (its check after the start); the engine
// logged the refusal in that very second and was gone when the recovery of
// the same job looked (after the job's probe).
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
for (let k = 0; k <= 3; k++) {
	mono += 30000;
	wall += 30;
	backing.set_now(wall);
	engine(G1, 4100 + k, sprintf('%d', 700 + 10 * k), k);
	push(log, log_line(wall, 'trusttunnel_client', 4100 + k, 'Error: 5 Authorization Required'));
	procs = {};
	r = RC.tick('main', cursor());
}
ok('engines the publisher saw, that logged "Authorization Required" in that second and were gone when the ' +
	'recovery of the same job looked: the ladder (three fast exits) asks for a new app id', length(world.cred_requests) == 2 &&
	world.cred_requests[1].new_app_id === true, [ r, world.cred_requests, RC.state('main').engines ]);
// A pid another instance records as its engine at the line's time.
let other_engine = function(how) {
	fresh();
	world.same_credentials = true;
	PROV.register_key(backing.instance('main'), null, null, { force: true });
	world.cred_requests = [];
	tick(30);
	push(log, log_line(wall - 10, 'trusttunnel_client', 4100, 'Authorization Required'));
	tick(30);
	gives_up(G1);
	if (how == 'published')
		ps.instances.other = { tun: 'pv_other', engine: { gen: G2, pid: 4100, start: '700', boot: 'b1', since: wall - 100,
			restarts: 0 } };
	else if (how == 'recorded')
		writefile(RUN + '/burrow/burrow_recover_other.json', sprintf('%J', { engines: [ { pid: 4100, start: '700', boot: 'b1',
			prog: 'trusttunnel_client', first: wall - 200, last: wall - 30, end: wall } ] }));
	r = tick(30);
	sh('rm -f ' + RUN + '/burrow/burrow_recover_other.json');
	return length(world.cred_requests) == 2 && world.cred_requests[1].new_app_id === true;
};
ok('the line of a pid another instance publishes as its engine: no new app id', !other_engine('published') &&
	other_engine(null), world.cred_requests);
ok('the line of a pid another instance\'s recovery recorded as its engine at that time: no new app id',
	!other_engine('recorded'), world.cred_requests);
// An engine first seen while the intent names another generation gets its
// program name once the intent names its own.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
intent = { run: true, gen: G2, argv: [ '/usr/bin/trusttunnel_client', '-c', '/var/run/burrow/y.toml' ] };
tick(30);
ok('setup: an engine seen under another generation\'s intent has no program name yet',
	RC.state('main').engines[0].prog == null, RC.state('main').engines);
intent = { run: true, gen: G1, argv: [ '/usr/bin/trusttunnel_client', '-c', '/var/run/burrow/x.toml' ] };
push(log, log_line(wall - 5, 'trusttunnel_client', 4100, 'Authorization Required'));
tick(30);
gives_up(G1);
r = tick(30);
ok('once the intent names its generation it gets it, and its own line is evidence: a new app id',
	RC.state('main').engines[0].prog == 'trusttunnel_client' && length(world.cred_requests) == 2 &&
	world.cred_requests[1].new_app_id === true, [ r, RC.state('main').engines, world.cred_requests ]);

// ── a give-up comes with its backoff ────────────────────────────────────
// An engine refused authorization ends at once whenever it is started;
// procd gives up on it within the tick each time, and the job's reconcile
// holds it out for the backoff (60 s, doubling) before the recovery looks.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
{
	let seen = [];
	for (let k = 0; k < 3; k++) {
		engine(G1, 4100 + k, sprintf('%d', 700 + 10 * k), 0);
		r = tick(30);
		push(seen, r.reason);
		push(log, log_line(wall + 2, 'trusttunnel_client', 4100 + k, 'Error: 5 Authorization Required'));
		gives_up(G1, 60 << k);
		for (let w = 0; w < (60 << k); w += 30) {
			r = tick(30);
			push(seen, r.reason);
		}
	}
	ok('an engine procd gives up on whenever it is started (backed off each time): the first give-up runs the credential ' +
		'ladder, and with the engine\'s refusal in the log it asks for a new app id', seen[1] == 'process_down' &&
		length(world.cred_requests) == 2 && world.cred_requests[1].new_app_id === true, [ seen, calls, world.cred_requests ]);
}
// Fast exits of the generation are not forgotten across its backoff.
fresh();
tick(30);
gives_up(G1);
r = tick(30);
ok('setup: the first give-up ran the ladder', r.reason == 'process_down' && acts()[0] == 'register { "force": true }',
	[ r, calls ]);
engine(G1, 4101, '710', 0);
tick(30);
engine(G1, 4102, '720', 1);
tick(30);
engine(G1, 4103, '730', 2);
tick(30);
gives_up(G1);
r = tick(30);
ok('setup: another give-up within the hour: no ladder, backed off', r.reason == 'process_down' &&
	index(r.action, 'less than an hour ago') >= 0, [ r, calls ]);
tick(30);
engine(G1, 4104, '740', 0);
tick(30);
engine(G1, 4105, '750', 1);
r = tick(30);
ok('two exits before the backoff and one after it, within 10 min: fast exits (process_down)', r.reason == 'process_down' &&
	index(r.action, 'keeps exiting') >= 0, [ r, RC.state('main') ]);
// Backed off is not "nothing to run" for any other reason.
fresh();
gives_up(G1);
intent = { run: false, reason: 'disabled' };
r = tick(30);
ok('a give-up seen once the instance is disabled (no longer backed off): dropped', !length(acts()), [ r, calls ]);
fresh();
gives_up(G1);
intent = { run: true, gen: G2, argv: [ '/usr/bin/trusttunnel_client', '-c', '/var/run/burrow/y.toml' ] };
r = tick(30);
ok('a give-up seen once another generation is intended: dropped', !length(acts()), [ r, calls ]);

// ── no stored registration: no ladder ───────────────────────────────────
fresh();
gives_up(G1);
reg_rec = null;
r = tick(30);
ok('the ladder for an instance with no stored registration (its credentials cleared): nothing fetched, said so',
	r.reason == 'process_down' && !length(acts()) && index(r.action, 'no stored registration') >= 0, [ r, calls ]);

// The record is gone (a teardown forgot it) between the rungs.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
tick(30);
push(log, log_line(wall - 10, 'trusttunnel_client', 4100, 'Authorization Required'));
{
	// The teardown forgets the record while the first rung's reconcile runs.
	let rc0 = RC.io.reconcile;
	RC.io.reconcile = function(name) {
		let res = rc0(name);
		reg_rec = null;
		return res;
	};
	gives_up(G1);
	r = tick(30);
	RC.io.reconcile = rc0;
}
ok('the stored registration gone between the rungs: no new app id asked for, said so', length(world.cred_requests) == 1 &&
	index(r.action || '', 'no longer has a stored registration') >= 0, [ r, world.cred_requests ]);

// ── the system log ───────────────────────────────────────────────────────
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
tick(30);
push(log, log_line(wall - 10, 'trusttunnel_client', 4100, 'Authorization Required'));
{
	let lr0 = RC.io.logread;
	RC.io.logread = () => null;
	gives_up(G1);
	r = tick(30);
	RC.io.logread = lr0;
}
ok('the system log could not be read (or was over its cap): said so, nothing decided on a new app id',
	length(world.cred_requests) == 1 && index(r.action, 'could not be read') >= 0 && index(r.action, 'no authorization') < 0,
	[ r, world.cred_requests ]);
{
	let at = wall - 10;
	let e = [ { pid: 4100, prog: 'trusttunnel_client', first: wall - 100, last: wall } ];
	let l = localtime(at);
	let date = sprintf('%s %s %2d %02d:%02d:%02d %04d', DAYS[l.wday % 7], MONTHS[l.mon - 1], l.mday, l.hour, l.min, l.sec, l.year);
	ok('the tag in its place: the engine\'s own line is evidence', RC.auth_evidence(date +
		' daemon.err trusttunnel_client[4100]: Error: 5 Authorization Required\n', e, wall, []) === true);
	ok('the engine\'s tag in the message of a logger with a pid of its own is no evidence', RC.auth_evidence(date +
		' daemon.info dnsmasq-dhcp[2211]: DHCPACK(br-lan) x trusttunnel_client[4100]: Authorization Required\n', e, wall, []) === false);
	ok('nor in the message of a logger with no pid in its tag', RC.auth_evidence(date +
		' user.notice hotplug: trusttunnel_client[4100]: Authorization Required\n', e, wall, []) === false);
}

// ── the restarts the recovery causes, counted ───────────────────────────
// A KILL after a TERM: its restart is the recovery's own, once.
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
probe(false);
r = tick(15);
{
	let killed = r;
	engine(G1, 4101, '760', 1);
	tick(30);
	engine(G1, 4102, '770', 2);
	tick(20);
	engine(G1, 4103, '780', 3);
	tick(20);
	engine(G1, 4104, '790', 4);
	r = tick(20);
	ok('a KILL after a TERM, its restart, then three exits of the engine by itself within 90 s: those three are fast exits ' +
		'(process_down)', index(killed.action || '', 'killed') >= 0 && r.reason == 'process_down', [ killed, r,
		RC.state('main') ]);
}
// A TERM that could not be delivered expects no restart of its own.
fresh();
{
	let kill0 = RC.io.kill;
	RC.io.kill = function(pid, sig) { push(calls, 'kill ' + sig + ' ' + pid); return sig != 'TERM'; };
	probe(false);
	probe(false);
	tick(30);
	probe(false);
	let undelivered = tick(60);
	RC.io.kill = kill0;
	engine(G1, 4101, '760', 1);
	tick(30);
	engine(G1, 4102, '770', 2);
	tick(30);
	engine(G1, 4103, '780', 3);
	r = tick(30);
	ok('a TERM that could not be delivered, then three exits of the engine by itself: those three are fast exits ' +
		'(process_down)', index(undelivered.action || '', 'could not be delivered') >= 0 && r.reason == 'process_down',
		[ undelivered, r, RC.state('main') ]);
}
// A KILL that could not be delivered says so, not "killed".
fresh();
{
	let kill0 = RC.io.kill;
	RC.io.kill = function(pid, sig) { push(calls, 'kill ' + sig + ' ' + pid); return sig != 'KILL'; };
	probe(false);
	probe(false);
	tick(30);
	probe(false);
	tick(60);
	probe(false);
	r = tick(15);
	RC.io.kill = kill0;
	ok('a KILL that could not be delivered: said so, not "killed"; the episode counted as failed, no restart of its own ' +
		'expected', index(r.action || '', 'could not be delivered') >= 0 && index(r.action || '', 'killed') < 0 &&
		RC.state('main').failed == 1 && RC.state('main').episode == null && !length(RC.state('main').own || []),
		[ r, RC.state('main') ]);
}
// A restart of its own that never showed is forgotten after 120 s.
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
engine(G1, 4101, '760', 0);
tick(30);
tick(120);
engine(G1, 4102, '770', 1);
tick(30);
engine(G1, 4103, '780', 2);
tick(30);
engine(G1, 4104, '790', 3);
r = tick(30);
ok('a TERM whose restart never showed in the count, 150 s ago; then three exits of the engine by itself: those three are ' +
	'fast exits (process_down)', r.reason == 'process_down', [ r, RC.state('main') ]);
// The KILL due while the publication lock is held waits for a free one.
fresh();
probe(false);
probe(false);
tick(30);
probe(false);
tick(60);
probe(false);
{
	let PUBM = require('burrow.publish');
	let lock = require('burrow.common').acquire_owned_lock(PUBM.LOCK);
	r = tick(15);
	require('burrow.common').release_owned_lock(lock);
	let held = { r: r, calls: [ ...calls ], st: RC.state('main') };
	ok('the KILL due while the publication lock is held: no KILL, the episode kept, nothing counted',
		sprintf('%J', held.calls) == '[ "kill HUP 4100", "kill TERM 4100" ]' && type(held.st.episode) == 'object' &&
		!held.st.failed, held);
	probe(false);
	r = tick(30);
	ok('at the next tick, the lock free: the KILL, and the episode has failed', calls[2] == 'kill KILL 4100' &&
		RC.state('main').failed == 1, [ r, calls, RC.state('main') ]);
}

// ── another instance's engine of the same pid, at its boundary ──────────
// Main's engine (pid 4100) is seen alive at T and gone at the next look;
// by then pid 4100 is the published engine of instance `other`, started at
// T + `other_start_at`; the line is written at T + `line_at`.
let other_span = function(line_at, other_start_at) {
	fresh();
	world.same_credentials = true;
	PROV.register_key(backing.instance('main'), null, null, { force: true });
	world.cred_requests = [];
	tick(30);
	let T = wall;
	push(log, log_line(T + line_at, 'trusttunnel_client', 4100, 'Authorization Required'));
	let ticks = sprintf('%d', (T + other_start_at - boot_wall) * 100);
	gives_up(G1);
	procs = { '4100': { pid: 4100, start: ticks, boot: 'b1' } };
	ps.instances.other = { tun: 'pv_other', engine: { gen: G2, pid: 4100, start: ticks, boot: 'b1', since: T + 30,
		restarts: 0 } };
	r = tick(30);
	return length(world.cred_requests) == 2 && world.cred_requests[1].new_app_id === true;
};
ok('a line written while pid 4100 was still main\'s engine, 15 s before the other instance\'s engine of that pid started: ' +
	'main\'s, a new app id', other_span(5, 20), [ r, world.cred_requests ]);
ok('a line written 5 s after the other instance\'s engine of that pid started: not main\'s, no new app id',
	!other_span(25, 20), [ r, world.cred_requests ]);

// ── the generation a backoff holds out ──────────────────────────────────
// The reconcile's backed-off intent names the generation it holds out; a
// give-up of another one is obsolete, whoever recorded it.
fresh();
gives_up(G1);
intent = { run: false, reason: 'backed off', gen: G2 };
r = tick(30);
ok('a give-up seen while backed off, the intent naming another generation (the endpoint changed meanwhile): dropped, ' +
	'no provider call', !length(acts()), [ r, calls ]);
fresh();
gives_up(G1);
intent = { run: false, reason: 'backed off' };
r = tick(30);
ok('a give-up seen while backed off, the intent naming no generation (nothing could run once the backoff ends): dropped',
	!length(acts()), [ r, calls ]);
fresh();
gives_up(G1);
r = tick(30);
ok('and one of the generation the intent names: the ladder', r.reason == 'process_down' &&
	acts()[0] == 'register { "force": true }', [ r, calls ]);

// ── a fresh publication of the same generation ──────────────────────────
// Stopped and started again between two looks without a backoff (a stop
// owed, a refused start, disabled and enabled again; no job looks at a
// disabled instance): its count starts over, the exits counted stay.
fresh();
tick(30);
engine(G1, 4101, '710', 1);
tick(30);
engine(G1, 4102, '720', 2);
tick(30);
engine(G1, 4110, '900', 0);
tick(30);
{
	let kept = length(RC.state('main').exits || []);
	engine(G1, 4111, '910', 1);
	r = tick(30);
	ok(sprintf('two exits, the same generation published afresh without a backoff (its count from 0): the two kept (%d); ' +
		'one more exit within 10 min: fast exits, the ladder', kept), kept == 2 && r.reason == 'process_down' &&
		index(calls, 'register { "force": true }') >= 0, [ r, RC.state('main') ]);
}
// A restart of the recovery's own still expected when its generation is
// published afresh: it belonged to the old count, which the fresh one
// replaces, so the fresh engine's next exit is an exit.
fresh();
tick(30);
engine(G1, 4101, '710', 1);
tick(20);
{
	let before = length(RC.state('main').exits || []);
	probe(false);
	probe(false);
	tick(30);
	probe(false);
	let term = tick(60);
	let own = RC.state('main').own;
	engine(G1, 4102, '770', 0);
	tick(30);
	engine(G1, 4103, '780', 1);
	r = tick(20);
	let st5 = RC.state('main');
	ok(sprintf('one exit counted (%d), a TERM of the recovery (its restart expected: %d), the generation published afresh ' +
		'30 s later, then one exit of the fresh engine by itself: that exit is counted (exits now %d)', before,
		length(own || []), length(st5.exits || [])), before == 1 && index(term.action || '', 'is restarted') >= 0 &&
		length(own || []) == 1 && length(st5.exits || []) == 2, [ term, r, st5 ]);
}

// ── the record rung 2 finds ─────────────────────────────────────────────
// Another operation stores a registration between the rungs (a new
// registration of the instance: the provider call is outside the instance
// lock): the evidence was gathered for the credentials of before, so no new
// app id is asked for, and the record of the other operation stays.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
tick(30);
push(log, log_line(wall - 10, 'trusttunnel_client', 4100, 'Authorization Required'));
{
	let rc0 = RC.io.reconcile, other = null, n_before = null, theirs = null;
	RC.io.reconcile = function(name) {
		let res = rc0(name);
		if (other == null) {
			world.same_credentials = false;
			other = PROV.register_key(backing.instance('main'), null, null, { force: true });
			world.same_credentials = true;
			n_before = length(world.cred_requests);
			reg_rec = { provider: 'fakeproc', registration: other.registration, registered_at: wall + 1 };
			theirs = reg_rec;
		}
		return res;
	};
	gives_up(G1);
	r = tick(30);
	RC.io.reconcile = rc0;
	let after = slice(world.cred_requests, n_before || 0);
	ok('the stored registration replaced by another operation between the rungs: no new app id asked for, said so, the ' +
		'other operation\'s record kept', type(other) == 'object' && other.ok === true && !length(after) &&
		index(r.action || '', 'no new app id') >= 0 && reg_rec === theirs, [ r, after ]);
}

// The other operation's record reads the same as the one rung 1 left and
// was stored within the same second: the store's generation still tells
// the two apart, and no new app id is asked for.
fresh();
world.same_credentials = true;
PROV.register_key(backing.instance('main'), null, null, { force: true });
world.cred_requests = [];
tick(30);
push(log, log_line(wall - 10, 'trusttunnel_client', 4100, 'Authorization Required'));
{
	let rc0 = RC.io.reconcile, theirs = null, n_before = null;
	RC.io.reconcile = function(name) {
		let res = rc0(name);
		if (theirs == null && reg_rec != null) {
			theirs = { provider: reg_rec.provider, registration: reg_rec.registration, registered_at: reg_rec.registered_at,
				gen: ((type(reg_rec.gen) == 'int') ? reg_rec.gen : 0) + 1 };
			reg_rec = theirs;
			n_before = length(world.cred_requests);
		}
		return res;
	};
	gives_up(G1);
	r = tick(30);
	RC.io.reconcile = rc0;
	let after = slice(world.cred_requests, n_before || 0);
	ok('a record of the same content stored by another operation within the same second: still another record (the ' +
		'store\'s generation), no new app id asked for, the other operation\'s record kept', theirs != null && !length(after) &&
		index(r.action || '', 'no new app id') >= 0 && reg_rec === theirs, [ r, after ]);
}

// ── a ladder that found no registration ─────────────────────────────────
// It fetched nothing, so it has not spent its hour: registered again and
// given up on again ten minutes later, the ladder runs.
fresh();
{
	let rec0 = reg_rec;
	gives_up(G1);
	reg_rec = null;
	let first = tick(30);
	reg_rec = rec0;
	engine(G1, 4101, '760', 0);
	tick(30);
	calls = [];
	wall += 540;
	mono += 540000;
	gives_up(G1);
	r = tick(30);
	ok('a ladder that found no stored registration has not spent its hour: registered again, a give-up ten minutes later ' +
		'runs the ladder', index(first.action || '', 'no stored registration') >= 0 &&
		length(filter(calls, (c) => index(c, 'register') == 0)) == 1, [ first, r, calls ]);
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL RECOVERY TESTS PASSED');
exit(fails ? 1 : 0);
