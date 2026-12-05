#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The recovery's store of what a renewal or a rung of its ladder answered
// (burrow.recover io.record, the real one, on the real registration store)
// keeps the store's rule (burrow.registration): checked against the
// contract first, then stored under the instance lock with the record read
// again under it, only while the instance is still a process instance of
// the same provider and account and its record is still the one the
// request was sent with. A teardown, a deletion or an apply that holds the
// lock, or that ran meanwhile, is never undone by it. Run via
// tests/run.sh, in a child process with a state and run directory of its
// own; the lock rows start a second process, as the daemon's job is one.

'use strict';

import { writefile, readfile, mkdir, popen, unlink } from 'fs';
import { cursor } from 'uci';

const RUN0 = getenv('BURROW_RUN_DIR');
const W = getenv('PVT_STORE_W') || (RUN0 + '/recover-store-test');

function sh(cmd) {
	let p = popen(cmd + ' 2>&1', 'r');
	let o = p.read('all');
	p.close();
	return o;
}
function child_cmd(role, env) {
	return sprintf('PVT_STORE_CHILD=%s PVT_STORE_W=%s BURROW_STATE_DIR=%s/state BURROW_RUN_DIR=%s/run %s %s %s -S %s', role, W, W, W,
		env || '', getenv('UCODE'), getenv('PVT_UCODE_L'), sourcepath());
}

if (getenv('PVT_STORE_CHILD') == null) {
	sh('rm -rf ' + W);
	mkdir(W);
	mkdir(W + '/state');
	mkdir(W + '/run');
	let p = popen(child_cmd('main') + ' 2>&1; echo "rc=$?"', 'r');
	let out = p.read('all');
	p.close();
	let m = match(out, /rc=([0-9]+)\s*$/);
	print(replace(out, /rc=[0-9]+\s*$/, ''));
	exit(m ? int(m[1]) : 1);
}

const RG = require('burrow.registration');
const I = require('burrow.instance');
const C = require('burrow.contract');
const RC = require('burrow.recover');
const CAPS = { tunnel: { kind: 'process', engine: 'trusttunnel' } };
// The real io of the recovery, as loaded (rows below replace some of it).
const REAL_IO = { ...RC.io };

function config(extra) {
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', interface: 'pv_main', enabled: '1', tunnel: 'process',
		provider: 'fakeproc', ...(extra || {}) } }, network: { pv_main: { '.type': 'interface', proto: 'none', burrow_tunnel: 'process' } },
		firewall: {}, dhcp: {} };
}
config();
// The instance as the configuration has it: its provider and account (the
// provider's own module is not what is under test here).
I.resolve = function(uci, name) {
	if (uci.get('burrow', name) != 'instance')
		return { ok: false, error: 'no such instance' };
	let provider = uci.get('burrow', name, 'provider'), account = uci.get('burrow', name, 'account');
	return { ok: true, provider: { id: provider, capabilities: CAPS }, caps: CAPS, s: { name: name, account: account } };
};

// The second process: the recovery's store of `PVT_NEW`, sent with the
// record `PVT_PREV`, under a deadline `PVT_DEADLINE` s away; or, with
// PVT_PREV `now`, a rung that reads the record as it is (as the ladder does
// right before its call), then stores.
if (getenv('PVT_STORE_CHILD') == 'recovery') {
	let Cm = require('burrow.common');
	let prev = (getenv('PVT_PREV') == 'now') ? RC.io.registration('main') : json(getenv('PVT_PREV') || 'null');
	let res = Cm.with_deadline(Cm.clock.now() + int(getenv('PVT_DEADLINE') || '2'), () =>
		RC.io.record(cursor(), 'main', { id: getenv('PVT_NEW'), expires_at: time() + 86400 }, prev));
	printf('%J\n', res);
	exit(0);
}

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
function parsed(s) {
	try { return json(s); } catch (e) { return null; }
}
let id_of = () => (RG.read('main') != null) ? RG.read('main').registration.id : null;
let fresh = function(extra) {
	config(extra);
	RG.forget('main');
	RG.record('main', 'fakeproc', { id: 'old', expires_at: time() + 86400 }, null, null, 3,
		(extra && extra.account) ? extra.account : null);
	return RG.read('main');
};

// ── stored when nothing changed ──────────────────────────────────────────
let prev = fresh();
ok('setup: a registration is stored', id_of() == 'old', RG.read('main'));
let w = RC.io.record(cursor(), 'main', { id: 'new', expires_at: time() + 86400 }, prev);
ok('the record the request was sent with is still the stored one: stored', w === true && id_of() == 'new' &&
	RG.read('main').gen == 3, [ w, RG.read('main') ]);

// ── a teardown holding the instance lock ────────────────────────────────
prev = fresh();
let during = 'unset', answer = null;
let held = RG.with_instance('main', function() {
	RG.forget('main');
	answer = trim(sh(child_cmd('recovery', sprintf("PVT_DEADLINE=2 PVT_NEW=new PVT_PREV='%J'", prev))));
	during = RG.read('main');
	return 'done';
});
ok('setup: the teardown ran under the instance lock', held == 'done', held);
ok('a store while a teardown holds the instance lock: not stored once the deadline in force comes',
	type(parsed(answer)) == 'string' && index(parsed(answer), 'holds it') >= 0, answer);
ok('no registration lands in the middle of a teardown', during == null, during);
ok('the store is as the teardown left it', RG.read('main') == null, RG.read('main'));
// The recovery waits for the lock; the teardown ends meanwhile.
prev = fresh();
unlink(W + '/answer');
RG.with_instance('main', function() {
	system(child_cmd('recovery', sprintf("PVT_DEADLINE=20 PVT_NEW=new PVT_PREV='%J'", prev)) + ' >' + W + '/answer 2>&1 &');
	sleep(700);
	RG.forget('main');
	return true;
});
for (let i = 0; i < 100 && !length(trim(readfile(W + '/answer') || '')); i++)
	sleep(100);
answer = trim(readfile(W + '/answer') || '');
ok('a store that waited for the teardown to end: the record read again under the lock is gone, nothing stored',
	type(parsed(answer)) == 'string' && index(parsed(answer), 'changed meanwhile') >= 0 && RG.read('main') == null,
	[ answer, RG.read('main') ]);

// ── what ran meanwhile stays ─────────────────────────────────────────────
prev = fresh();
RG.with_instance('main', () => RG.record('main', 'fakeproc', { id: 'applied', expires_at: time() + 86400 }, null, null, 4,
	null));
w = RC.io.record(cursor(), 'main', { id: 'recovered', expires_at: time() + 86400 }, prev);
ok('an apply stored a registration meanwhile: the recovery\'s is not stored, the apply\'s stays',
	type(w) == 'string' && id_of() == 'applied', [ w, RG.read('main') ]);
prev = fresh();
config({ tunnel: null });
MOCK_UCI.network.pv_main.proto = 'wireguard';
w = RC.io.record(cursor(), 'main', { id: 'new', expires_at: time() + 86400 }, prev);
ok('the instance is no longer a process instance: nothing stored', type(w) == 'string' && id_of() == 'old',
	[ w, RG.read('main') ]);
prev = fresh();
config({ account: 'acct2' });
w = RC.io.record(cursor(), 'main', { id: 'new', expires_at: time() + 86400 }, prev);
ok('the instance is now on another account: nothing stored', type(w) == 'string' && id_of() == 'old',
	[ w, RG.read('main') ]);
prev = fresh();
config({ provider: 'otherproc' });
w = RC.io.record(cursor(), 'main', { id: 'new', expires_at: time() + 86400 }, prev);
ok('the instance is now of another provider: nothing stored', type(w) == 'string' && id_of() == 'old',
	[ w, RG.read('main') ]);
prev = fresh();
global.MOCK_UCI = { burrow: {}, network: {}, firewall: {}, dhcp: {} };
w = RC.io.record(cursor(), 'main', { id: 'new', expires_at: time() + 86400 }, prev);
ok('the instance was deleted: nothing stored', type(w) == 'string' && id_of() == 'old', [ w, RG.read('main') ]);
config();
prev = fresh();
RG.forget('main');
w = RC.io.record(cursor(), 'main', { id: 'new', expires_at: time() + 86400 }, null);
ok('sent without a stored record (none stored since): not stored, the recovery never makes a first registration',
	type(w) == 'string' && index(w, 'without a stored registration') >= 0 && RG.read('main') == null, [ w, RG.read('main') ]);
// A rung that began during a teardown, after it forgot the registration:
// it reads no record, and its store, once the teardown has ended, is none.
prev = fresh();
unlink(W + '/answer');
RG.with_instance('main', function() {
	RG.forget('main');
	system(child_cmd('recovery', 'PVT_DEADLINE=20 PVT_NEW=new PVT_PREV=now') + ' >' + W + '/answer 2>&1 &');
	sleep(700);
	return true;
});
for (let i = 0; i < 100 && !length(trim(readfile(W + '/answer') || '')); i++)
	sleep(100);
answer = trim(readfile(W + '/answer') || '');
ok('a rung that began during a teardown (after it forgot the registration): nothing stored once the teardown ended',
	type(parsed(answer)) == 'string' && RG.read('main') == null, [ answer, RG.read('main') ]);

// ── checked against the contract before it is stored ────────────────────
const JUNK = { private_key: 'not for a process tunnel', addresses: [ '10.0.0.2/32' ], expires_at: 'soon', refresh_at: -5 };
ok('setup: the contract refuses this registration for a process tunnel', length(C.validate_registration(JUNK, CAPS)) > 0);
prev = fresh();
w = RC.io.record(cursor(), 'main', { ...JUNK }, prev);
ok('a registration the contract refuses: not stored, and said why', type(w) == 'string' && index(w, 'not usable') >= 0 &&
	id_of() == 'old', [ w, RG.read('main') ]);
// Through the recovery's renewal, with the real store.
config();
RG.forget('main');
let now = time();
RG.record('main', 'fakeproc', { id: 'creds', expires_at: now - 10 }, null, null, 3, null);
let calls = [], sent = 'unset';
RC.io.register = function(uci, name, opts, p) { push(calls, 'register'); sent = p; return { ok: true, registration: { ...JUNK } }; };
RC.io.reconcile = function(name) { push(calls, 'reconcile'); return { ok: true }; };
RC.io.lift_backoff = function(name) { push(calls, 'lift'); return true; };
RC.io.pubstate = () => ({});
RC.io.log = (m) => null;
let before = RG.read('main');
let r = RC.tick('main', cursor());
let rec = RG.read('main');
ok('the renewal is sent with the record stored, the one its store is then conditioned on',
	sprintf('%J', sent) == sprintf('%J', before), [ sent, before ]);
ok('a renewed registration the contract refuses is not stored, and the renewal is not said to have succeeded',
	type(r) == 'object' && r.action != 'renewed' && rec.registration.id == 'creds' && index(calls, 'reconcile') < 0,
	[ r, rec, calls ]);
ok('after it, the registration still has a time at which it is renewed, and the renewal is tried again',
	RG.expired(rec, now + 3650 * 86400) === true && type(RC.state('main').renew_at) == 'int', [ rec, RC.state('main') ]);
RC.reset('main');

// ── the ladder of an instance whose credentials were cleared ────────────
// The real apply.clear_credentials, then the real recovery with the real
// store: the engine still published, its generation intended, three fast
// exits. The provider call is recorded instead of made.
config();
MOCK_UCI.network.pv_main.addresses = [ '172.16.219.2/32' ];
RG.forget('main');
RG.record('main', 'fakeproc', { id: 'creds', expires_at: time() + 30 * 86400 }, null, null, 3, null);
{
	let cl = null;
	try { cl = require('burrow.apply').clear_credentials(cursor(), 'main'); } catch (e) { cl = { threw: '' + e }; }
	ok('setup: the user cleared the credentials: no registration stored', RG.read('main') == null, [ cl, RG.read('main') ]);
	const G = '1111111111111111111111111111111111111111111111111111111111111111';
	let now0 = time(), calls2 = [], restarts = 0;
	let io0 = { ...RC.io };
	RC.io.register = function(uci, name, opts, p) {
		push(calls2, 'register ' + sprintf('%J', opts));
		return { ok: true, changed: true, registration: { id: 'fresh', expires_at: time() + 30 * 86400 } };
	};
	RC.io.reconcile = function(name) { push(calls2, 'reconcile'); return { ok: true }; };
	RC.io.lift_backoff = function(name) { push(calls2, 'lift'); return true; };
	RC.io.identity = (pid) => ({ pid: pid, start: '700', boot: 'b1' });
	RC.io.started = (tag) => now0 - 300;
	RC.io.intent = (iface) => ({ run: true, gen: G, argv: [ '/usr/bin/trusttunnel_client', '-c', '/x.toml' ] });
	RC.io.pubstate = () => ({ epoch: 3, instances: { main: { tun: 'pv_main', engine: { gen: G, pid: 4100 + restarts,
		start: '700', boot: 'b1', since: now0 - 200, restarts: restarts } } } });
	RC.io.log = (m) => null;
	RC.reset('main');
	RC.tick('main', cursor());
	restarts = 3;
	let r = RC.tick('main', cursor());
	for (let k, v in io0)
		RC.io[k] = v;
	RC.reset('main');
	ok('the ladder (three fast exits of the engine that runs) of an instance with no registration: nothing fetched, ' +
		'nothing stored, said so', RG.read('main') == null && !length(calls2) && type(r) == 'object' &&
		r.reason == 'process_down' && index(r.action || '', 'no stored registration') >= 0, [ r, calls2, RG.read('main') ]);
}

// ── the real provider call ───────────────────────────────────────────────
{
	let resolve0 = I.resolve, call0 = I.call;
	const PROVIDER = { id: 'fakeproc', capabilities: CAPS };
	I.resolve = (uci, name) => ({ ok: true, provider: PROVIDER, caps: CAPS, s: { name: name, account: null } });
	let seen = [];
	I.call = function(provider, method, ctx, args) {
		push(seen, { provider: provider.id, method: method, instance: ctx.instance, args: args });
		return { ok: true, changed: false, registration: { id: 'r2' } };
	};
	let p = { provider: 'fakeproc', registration: { id: 'r1', app_id: 'app-1' }, registered_at: 5 };
	let r = REAL_IO.register(cursor(), 'main', { force: true, new_app_id: true }, p);
	ok('the recovery\'s provider call is the contract\'s register_key(ctx, null, the stored registration, opts)',
		sprintf('%J', seen) == sprintf('%J', [ { provider: 'fakeproc', method: 'register_key', instance: 'main',
		args: [ null, { id: 'r1', app_id: 'app-1' }, { force: true, new_app_id: true } ] } ]) && type(r) == 'object' &&
		r.ok === true, seen);
	r = REAL_IO.register(cursor(), 'main', {}, null);
	ok('and sent with none when it is given none', length(seen) == 2 && seen[1].method == 'register_key' &&
		seen[1].args[1] == null, seen);
	I.resolve = resolve0;
	I.call = call0;
}

// ── the real start time of a process ────────────────────────────────────
{
	const E = require('burrow.engine');
	let p = popen('/bin/sleep 2.4571 >/dev/null 2>&1 & echo $!', 'r');
	let pid = int(trim(p.read('all')));
	p.close();
	let now = time();
	let id = E.identity(pid);
	let tag = { gen: 'x', pid: pid, start: id ? id.start : null, boot: id ? id.boot : null };
	let st = REAL_IO.started(tag);
	ok(sprintf('the start of a process started now is now, within 2 s (started %J, now %d)', st, now),
		type(st) == 'int' && st >= now - 2 && st <= now + 2, [ id, st ]);
	ok('a process of another boot has no start time here', REAL_IO.started({ ...tag,
		boot: '00000000-0000-0000-0000-000000000000' }) == null);
	system('kill ' + pid + ' 2>/dev/null');
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL RECOVERY STORE TESTS PASSED');
exit(fails ? 1 : 0);
