// SPDX-License-Identifier: MIT
// Accounts (burrow.account): their ids, their lifetime, and moving an
// instance from one account to another.
//
// What has to hold:
//   - an id is never given out twice, whatever was removed, reset or lost
//     since; the number is read from where it was recorded, never from the
//     shape of an id;
//   - once a removal has begun, nothing is written for the account by any
//     process, ever again — a context saved before it, a worker stopped in
//     the middle — and the removal's every failure leaves a state it can be
//     retried from;
//   - an instance changing account keeps its kill switch and IPv6 block in
//     force from the first step to the last, even if it stops half way or the
//     router reboots; a call repeated after it succeeded changes nothing.

'use strict';

const RUN = getenv('BURROW_RUN_DIR') || '/tmp';
const STATE = getenv('BURROW_STATE_DIR') || '/tmp/burrow-test-state';
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

import { readfile, writefile, unlink, stat, mkdir, open } from 'fs';
import { cursor } from 'uci';
const C = require('burrow.common');
const A = require('burrow.account');
const AP = require('burrow.apply');
const RT = require('burrow.routing');
const R = require('burrow.registration');
const I = require('burrow.instance');
const CTX = require('burrow.ctx');
const CACHE = require('burrow.cache');
const ROT = require('burrow.rotate');
const SV = loadfile(HERE + '/fixtures/servers.uc')();

// Every file this suite writes is shared with the suites after it (run.sh
// gives them one state and one runtime directory): both are kept as they
// were when it started and put back exactly when it ends.
const SNAP = STATE + '.accounts-before';
system([ 'sh', '-c', sprintf('rm -rf %s && mkdir -p %s/state %s/run && cp -a %s/. %s/state/ && cp -a %s/. %s/run/',
	SNAP, SNAP, SNAP, STATE, SNAP, RUN, SNAP) ]);
function restore_dirs() {
	system([ 'sh', '-c', sprintf('find %s %s -mindepth 1 -maxdepth 1 -exec rm -rf {} + ; ' +
		'cp -a %s/state/. %s/ && cp -a %s/run/. %s/ && rm -rf %s', STATE, RUN, SNAP, STATE, SNAP, RUN, SNAP) ]);
}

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
function eq(label, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	ok(label, g == w, sprintf('got %s, want %s', g, w));
}

const KEY = 'Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY=';
// Hold a lock as another process would: a flock through an open file of
// its own, conflicting with any other open file of it, this process's too.
function hold(path) {
	let fh = open(C.lock_file(path), 'a');
	fh.lock('xn');
	return fh;
}
function let_go(fh) {
	fh.lock('u');
	fh.close();
}

// netifd's reload, as routing asks for it; counted, and refused on demand.
let RELOADS = 0, RELOAD_FAIL = 0;
let real_run = C.run;
C.run = function(argv) {
	if (argv[0] == 'ubus' && join(' ', slice(argv, -3)) == 'call network reload') {
		RELOADS++;
		if (RELOAD_FAIL > 0) {
			RELOAD_FAIL--;
			return { code: 4, stdout: '' };
		}
		return { code: 0, stdout: '' };
	}
	return real_run(argv);
};

// A commit refused the way libuci refuses one: what was staged is dropped
// (revert), and the configuration stays as it was last committed. The mock
// applies every change at once, so the cursor keeps that last committed
// state itself. `refuse(conf, nth)` says which commit to refuse.
function refusing(uci, refuse) {
	let durable = {};
	for (let c in [ 'burrow', 'network', 'firewall' ])
		durable[c] = json(sprintf('%J', global.MOCK_UCI[c] || {}));
	let real = uci.commit;
	let n = {};
	uci.commit = function(c) {
		n[c] = (n[c] || 0) + 1;
		if (refuse(c, n[c])) {
			global.MOCK_UCI[c] = json(sprintf('%J', durable[c]));
			return null;
		}
		let r = real(c);
		if (r && durable[c] != null)
			durable[c] = json(sprintf('%J', global.MOCK_UCI[c]));
		return r;
	};
	return function() { uci.commit = real; };
}

function wipe_accounts() {
	system([ 'rm', '-rf', C.ACCOUNTS_DIR ]);
	unlink(A.CONFIG_LOCK);
}
function base_config() {
	return { burrow: { main: { '.type': 'instance', interface: 'burrow' } }, network: {}, firewall: {}, dhcp: {} };
}

// ── 1. ids, labels, the counter ──────────────────────────────────────────
{
	wipe_accounts();
	global.MOCK_UCI = base_config();
	let uci = cursor();
	let a = A.create(uci, 'local', 'Home');
	eq('the first account of a provider', [ a.ok, a.account.id, a.account.label ], [ true, 'local1', 'Home' ]);
	eq('its section names its provider, label and number',
		[ uci.get('burrow', 'local1'), uci.get('burrow', 'local1', 'provider'), uci.get('burrow', 'local1', 'n') ],
		[ 'account', 'local', '1' ]);
	eq('the counter lives in a section of its own', [ uci.get('burrow', 'accounts'),
		uci.get('burrow', 'accounts', 'seq') ], [ 'accounts', '1' ]);
	let b = A.create(uci, 'rpcauth', 'Work');
	eq('the next account takes the next number, whatever its provider', b.account.id, 'rpcauth2');
	// Labels are compared exactly, after trimming: case is not folded.
	eq('a label another account has, exactly, is refused', A.create(uci, 'local', ' Home ').code, 'label_taken');
	eq('a rename to it too', A.rename(uci, 'rpcauth2', 'Home').code, 'label_taken');
	ok('one that differs in case is another label', A.rename(uci, 'rpcauth2', 'home').ok === true);
	ok('a rename changes the label alone', A.rename(uci, 'rpcauth2', 'Office').ok === true &&
		uci.get('burrow', 'rpcauth2', 'label') == 'Office' && uci.get('burrow', 'rpcauth2', 'n') == '2');
	eq('a name that is no label is refused', [ A.create(uci, 'local', '').code, A.create(uci, 'local', 'a\nb').code,
		A.create(uci, 'local', join('', map([ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
			22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33 ], () => 'x'))).code ],
		[ 'invalid_input', 'invalid_input', 'invalid_input' ]);
	eq('a provider that is not installed is refused', A.create(uci, 'nosuch', 'X').code, 'invalid_input');
	// Counted in characters, as a person reads them: a Cyrillic letter is two
	// bytes, and still one character.
	let cyr = function(n) {
		let out = '';
		for (let i = 0; i < n; i++)
			out += 'ж';
		return out;
	};
	eq('a label of 32 Cyrillic characters is one label', A.validate_label(cyr(32)), cyr(32));
	ok('one of 33 is not', A.validate_label(cyr(33)) == null);
	ok('a Cyrillic name is taken as it is', A.rename(uci, 'rpcauth2', 'Работа').ok === true &&
		uci.get('burrow', 'rpcauth2', 'label') == 'Работа');
	eq('the same one again is refused, on an add and a rename', [ A.create(uci, 'local', 'Работа').code,
		A.rename(uci, 'local1', 'Работа').code ], [ 'label_taken', 'label_taken' ]);
	ok('one that differs in case is another', A.rename(uci, 'local1', 'работа').ok === true);
	A.rename(uci, 'local1', 'Home');
	A.rename(uci, 'rpcauth2', 'Office');

	// Removed ids are never given out again.
	ok('setup: remove local1', A.remove(uci, 'local1').ok === true);
	eq('a removed account\'s number is not given out again', A.create(uci, 'local', 'Again').account.id, 'local3');
	// Resetting main leaves the counter alone.
	AP.delete_instance(uci, 'main', 0);
	eq('a reset of main keeps the counter', A.create(uci, 'local', 'After reset').account.id, 'local4');
	// The counter's section removed by hand: the floor is the numbers in use
	// and the removed ones.
	uci.delete('burrow', 'accounts');
	uci.commit('burrow');
	eq('without the counter, the highest number in use or removed is the floor',
		A.create(uci, 'local', 'Lost counter').account.id, 'local5');
	uci.set('burrow', 'accounts', 'seq', 'x9');
	uci.commit('burrow');
	eq('a counter that is no number is rebuilt from the floor', A.create(uci, 'local', 'Bad counter').account.id,
		'local6');
	eq('and rewritten', uci.get('burrow', 'accounts', 'seq'), '6');
	ok('an add that differs from a label only in case is another label', A.create(uci, 'local', 'again').ok === true);
	for (let i = length(A.accounts(uci)); i < A.MAX_ACCOUNTS; i++)
		A.create(uci, 'local', 'Filler ' + i);
	eq('the cap: eight accounts, and no ninth', [ length(A.accounts(uci)), A.create(uci, 'local', 'Ninth').code ],
		[ A.MAX_ACCOUNTS, 'limit' ]);
	// The number of a removed account whose provider's id ends in digits is
	// read from the record, never parsed out of the id.
	wipe_accounts();
	global.MOCK_UCI = base_config();
	uci = cursor();
	mkdir(C.ACCOUNTS_DIR, 0o700);
	writefile(C.ACCOUNTS_DELETED, 'vpn2117 17\n');
	eq('a removed account\'s recorded number is the floor', A.create(uci, 'local', 'X').account.id, 'local18');
	uci.set('burrow', 'accounts', 'seq', '' + A.SEQ_MAX);
	uci.commit('burrow');
	eq('when every number is used, nothing is wrapped round', A.create(uci, 'local', 'Y').code, 'limit');
	// A record of removals that cannot be read fails closed.
	unlink(C.ACCOUNTS_DELETED);
	mkdir(C.ACCOUNTS_DELETED);
	eq('a record that cannot be read: no account is added', A.create(uci, 'local', 'Z').code, 'state');
	ok('and every account counts as removed', C.account_dead('local18') === true);
	system([ 'rmdir', C.ACCOUNTS_DELETED ]);
	writefile(C.ACCOUNTS_DELETED, 'not a record\n');
	ok('so does a record that does not parse', C.account_dead('local18') === true);
	unlink(C.ACCOUNTS_DELETED);
	// The config lock bounds the wait for other work changing the accounts.
	let config = hold(A.CONFIG_LOCK);
	eq('while another process changes the accounts, an add gives up as busy', A.with_config(function() {
		return { ok: true };
	}, 200).code, 'busy');
	let_go(config);
}

// ── 2. removal and what may still write ──────────────────────────────────
function account_with_state(uci, label) {
	let a = A.create(uci, 'local', label).account;
	let ctx = I.context(I.provider('local').provider, { uci: uci, scope: { kind: 'account', id: a.id } });
	ctx.secrets.set('token', 'secret-' + a.id + '-Kq81');
	let path = C.cache_file_path(C.load_shared(uci), { kind: 'account', id: a.id });
	SV.write(SV.doc([ SV.server('NL#1') ]), path);
	CACHE.write_fetch_status({ kind: 'account', id: a.id }, { state: 'done' });
	return { id: a.id, ctx: ctx, list: path, store: CTX.store_path({ kind: 'account', id: a.id }) };
}
{
	wipe_accounts();
	global.MOCK_UCI = base_config();
	let uci = cursor();
	let x = account_with_state(uci, 'Removed');
	ok('setup: the account has a store, a list and a status', stat(x.store) != null && stat(x.list) != null);

	// In use: refused, the hold lifted, nothing changed.
	uci.set('burrow', 'main', 'account', x.id);
	uci.commit('burrow');
	let r = A.remove(uci, x.id);
	eq('an account an instance uses is not removed', [ r.ok, r.code, r.instances ], [ false, 'in_use', [ 'main' ] ]);
	ok('and nothing changed: no hold, the files and the section are there', !C.account_dead(x.id) &&
		stat(x.store) != null && uci.get('burrow', x.id) == 'account');
	uci.set('burrow', 'main', 'account_pending', x.id);
	uci.delete('burrow', 'main', 'account');
	uci.commit('burrow');
	eq('nor one an unfinished change is moving an instance to', A.remove(uci, x.id).code, 'in_use');
	uci.delete('burrow', 'main', 'account_pending');
	uci.commit('burrow');

	// A refresh of the account's own list still running: the removal waits
	// for it, and gives up after its wait, held.
	let refresh = hold(C.cache_lock_path({ kind: 'account', id: x.id }));
	r = A.remove(uci, x.id, { drain_wait_s: 1 });
	eq('a refresh still running: the removal waits, then stops, held', [ r.ok, r.stage, r.code ], [ false, 4, 'busy' ]);
	ok('held: nothing is written for the account any more', C.account_dead(x.id) &&
		x.ctx.secrets.set('token', 'late-write') === false);
	ok('the running refresh\'s lock is left to it', C.lock_busy(C.cache_lock_path({ kind: 'account', id: x.id })) === true);
	let_go(refresh);
	r = A.remove(uci, x.id);
	ok('once it ended, the retry completes', r.ok === true, sprintf('%J', r));
	ok('the store, the list and its status are gone', stat(x.store) == null && stat(x.list) == null &&
		stat(C.fetch_status_path({ kind: 'account', id: x.id })) == null);
	ok('the section is gone', uci.get('burrow', x.id) == null);
	eq('the id is recorded as removed, with its number', C.deleted_accounts().ids[x.id], 1);
	ok('and the hold is gone: the record carries it', stat(C.account_hold_path(x.id)) == null && C.account_dead(x.id));

	// What still runs for the account writes nothing, ever: a context saved
	// before the removal, a refresh that finishes after it, its status.
	ok('a context made before the removal writes nothing', x.ctx.secrets.set('token', 'after') === false &&
		stat(x.store) == null);
	x.ctx.progress({ stage: 'late' });
	ok('nor its progress', stat(C.fetch_status_path({ kind: 'account', id: x.id })) == null);
	ok('a status write for its list is dropped', CACHE.write_fetch_status({ kind: 'account', id: x.id },
		{ state: 'done' }) === false && stat(C.fetch_status_path({ kind: 'account', id: x.id })) == null);
	writefile(RUN + '/curl-response', '200\n' + sprintf('%J', { servers: [ SV.server('NL#1') ] }));
	r = CACHE.refresh(uci, { kind: 'account', id: x.id, provider: 'local' }, { slot_wait_s: 0 });
	ok('a refresh of its list publishes nothing', r.skipped === true && stat(x.list) == null);
	// However long later: there is no expiry.
	C.clock.now = function() { return time() + 30 * 86400; };
	ok('a month later still nothing', x.ctx.secrets.set('token', 'much later') === false && stat(x.store) == null);
	C.clock.now = function() { return time(); };
}
{
	// A list that was downloading when the account was removed is dropped at
	// its publication, not written under an id nobody owns.
	wipe_accounts();
	global.MOCK_UCI = base_config();
	let uci = cursor();
	let x = account_with_state(uci, 'Mid-fetch');
	unlink(x.list);
	let P = I.provider('local').provider;
	let real = P.fetch_servers;
	P.fetch_servers = function(ctx) {
		writefile(C.account_hold_path(x.id), '1\n');
		return real(ctx);
	};
	writefile(RUN + '/curl-response', '200\n' + sprintf('%J', { servers: [ SV.server('NL#1') ] }));
	let r = CACHE.refresh(uci, { kind: 'account', id: x.id, provider: 'local' }, { slot_wait_s: 0 });
	P.fetch_servers = real;
	ok('a list whose account was removed while it downloaded is not published', r.skipped === true &&
		stat(x.list) == null, sprintf('%J', r));
	unlink(C.account_hold_path(x.id));
}
{
	// Each removal stage failing leaves a state the next call continues from.
	wipe_accounts();
	global.MOCK_UCI = base_config();
	let uci = cursor();
	let x = account_with_state(uci, 'Stages');
	let real_aw = C.atomic_write;
	C.atomic_write = function(p, d, m) { return (p == C.account_hold_path(x.id)) ? false : real_aw(p, d, m); };
	let r = A.remove(uci, x.id);
	C.atomic_write = real_aw;
	ok('the hold cannot be written: refused, nothing changed', r.stage == 1 && !C.account_dead(x.id) &&
		stat(x.store) != null);
	// The store cannot be deleted (a directory stands where it is).
	unlink(x.store);
	mkdir(x.store);
	writefile(x.store + '/keep', 'x');
	r = A.remove(uci, x.id);
	eq('the store cannot be deleted: stage 5, held', [ r.ok, r.stage, C.account_dead(x.id) ], [ false, 5, true ]);
	system([ 'rm', '-rf', x.store ]);
	// The record of removals cannot be written.
	C.atomic_write = function(p, d, m) { return (p == C.ACCOUNTS_DELETED) ? false : real_aw(p, d, m); };
	r = A.remove(uci, x.id);
	C.atomic_write = real_aw;
	eq('the removal cannot be recorded: stage 6, held, the section still there',
		[ r.stage, C.account_dead(x.id), uci.get('burrow', x.id) ], [ 6, true, 'account' ]);
	// The commit of the configuration fails.
	let undo = refusing(uci, (c) => c == 'burrow');
	r = A.remove(uci, x.id);
	undo();
	eq('recorded, but the section cannot be deleted: stage 6', [ r.stage, C.deleted_accounts().ids[x.id] != null ],
		[ 6, true ]);
	ok('it counts as removed meanwhile', C.account_dead(x.id) && x.ctx.secrets.set('token', 'x') === false);
	// The retry signs out again, with a pass of its own: for an id already
	// recorded as removed, that pass writes nothing either.
	let P = I.provider('local').provider;
	let real_logout = P.logout, again = null;
	P.logout = function(ctx) {
		again = ctx.secrets.set('again', 'x');
		return real_logout(ctx);
	};
	r = A.remove(uci, x.id);
	P.logout = real_logout;
	ok('a retry\'s sign-out writes nothing for an id already recorded as removed', again === false &&
		stat(x.store) == null);
	ok('the retry finishes', r.ok === true && uci.get('burrow', x.id) == null && stat(C.account_hold_path(x.id)) == null,
		sprintf('%J', [ r, uci.get('burrow', x.id), stat(C.account_hold_path(x.id)) != null ]));
	let lines = split(trim(readfile(C.ACCOUNTS_DELETED)), '\n');
	eq('recorded once', length(filter(lines, (l) => index(l, x.id + ' ') == 0)), 1);
}

{
	// The removal's own sign-out may empty the store while it runs; a context
	// it left behind is refused like any other once that stage is over, and
	// for good once the id is recorded.
	wipe_accounts();
	global.MOCK_UCI = base_config();
	let uci = cursor();
	let x = account_with_state(uci, 'Saved logout');
	let P = I.provider('local').provider;
	let real = P.logout;
	let saved = null, during = null;
	P.logout = function(ctx) {
		saved = ctx;
		during = ctx.secrets.set('emptied', 'yes');
		return real(ctx);
	};
	let r = A.remove(uci, x.id);
	P.logout = real;
	ok('the sign-out writes during the removal', r.ok === true && during === true, sprintf('%J', r));
	ok('the context it was given writes nothing after the removal', saved.secrets.set('late', 'x') === false &&
		stat(x.store) == null);
	ok('the record refuses whatever token is offered', C.account_write_allowed(x.id, 'anything') === false &&
		C.account_write_allowed(x.id, null) === false);

	// The token cannot be taken back from the hold when the sign-out returns:
	// the context it left behind is refused all the same.
	let v = account_with_state(uci, 'Withdrawal fails');
	saved = null;
	P.logout = function(ctx) {
		saved = ctx;
		return real(ctx);
	};
	let real_aw = C.atomic_write, writes = 0;
	C.atomic_write = function(p, d, m) {
		// The hold: written, then with the token, then without it (refused).
		if (p == C.account_hold_path(v.id) && ++writes == 3)
			return false;
		return real_aw(p, d, m);
	};
	r = A.remove(uci, v.id);
	C.atomic_write = real_aw;
	P.logout = real;
	ok('setup: the token could not be taken back, stage 3', r.stage == 3 && C.account_hold_token(v.id) != null,
		sprintf('%J', r));
	ok('a write through the sign-out\'s saved context is refused after it returned',
		saved.secrets.set('late', 'x') === false);
	ok('even with the token still in the hold', C.account_write_allowed(v.id, C.account_hold_token(v.id)) === false);
	ok('the retry finishes', A.remove(uci, v.id).ok === true);
	ok('and the record still refuses the token for good', saved.secrets.set('later', 'x') === false &&
		stat(v.store) == null);

	// A sign-out that throws: the removal goes on, noting it, and its pass is
	// closed all the same.
	let u = account_with_state(uci, 'Logout throws');
	let tok = null;
	P.logout = function(ctx) {
		tok = C.account_hold_token(u.id);
		saved = ctx;
		die('the provider failed');
	};
	r = A.remove(uci, u.id);
	P.logout = real;
	ok('a sign-out that throws: the removal goes on, and says so', r.ok === true && tok != null &&
		length(filter(r.notes, (n) => index(n, 'signing out at the service failed') == 0)) == 1, sprintf('%J', r));
	ok('and its pass is closed: the context it was given writes nothing', saved.secrets.set('late', 'x') === false &&
		C.account_write_allowed(u.id, tok) === false);

	// While the sign-out runs, its pass opens the store only with the token
	// the hold carries: a hold that no longer carries it refuses the pass.
	let q = account_with_state(uci, 'Hold changed');
	let inside = null;
	P.logout = function(ctx) {
		writefile(C.account_hold_path(q.id), '1\n');
		inside = ctx.secrets.set('inside', 'x');
		return real(ctx);
	};
	A.remove(uci, q.id);
	P.logout = real;
	ok('a sign-out whose token is gone from the hold writes nothing', inside === false);

	// Held, the sign-out over: the token it had is withdrawn.
	let y = account_with_state(uci, 'Held logout');
	let token = null;
	P.logout = function(ctx) {
		token = C.account_hold_token(y.id);
		return real(ctx);
	};
	let refresh_y = hold(C.cache_lock_path({ kind: 'account', id: y.id }));
	r = A.remove(uci, y.id, { drain_wait_s: 0 });
	P.logout = real;
	ok('setup: the removal stopped at stage 4, held', r.stage == 4 && C.account_dead(y.id));
	ok('the sign-out had a token while it ran', token != null);
	ok('which no longer opens the store', C.account_write_allowed(y.id, token) === false &&
		C.account_hold_token(y.id) == null);
	let_go(refresh_y);

	// The list or its status that cannot be deleted: stage 4, held, retryable.
	for (let what in [ 'list', 'status' ]) {
		let z = account_with_state(uci, 'Undeletable ' + what);
		let p = (what == 'list') ? z.list : C.fetch_status_path({ kind: 'account', id: z.id });
		unlink(p);
		mkdir(p);
		writefile(p + '/keep', 'x');
		r = A.remove(uci, z.id);
		eq(what + ' that cannot be deleted: stage 4, held, the section still there',
			[ r.ok, r.stage, C.account_dead(z.id), uci.get('burrow', z.id) ], [ false, 4, true, 'account' ]);
		system([ 'rm', '-rf', p ]);
		r = A.remove(uci, z.id);
		ok(what + ': the retry finishes', r.ok === true && stat(p) == null && uci.get('burrow', z.id) == null,
			sprintf('%J', r));
	}
}

// ── 3. the settings an instance takes to another account ─────────────────
{
	let local = I.provider('local').provider.capabilities;
	let auth = I.provider('rpcauth').provider.capabilities;
	let codes = { nl: true, 'nl-amsterdam': true, de: true };
	let p = A.switch_plan({ hop_mode: 'standard', fixed_server: 'NL#1', locations: [ 'nl', 'se', 'de-berlin' ],
		country_code: 'se', local_port: '1' }, local, auth, codes, 'local', 'rpcauth');
	eq('the default mode stays, the pin goes and the exit with it back to its locations, missing locations go, the legacy filter goes with a list',
		[ p.set, sort(p.unset), length(p.needs) ],
		[ { exit_mode: 'locations', locations: [ 'nl' ] }, [ 'country_code', 'fixed_server', 'local_port' ], 0 ]);
	p = A.switch_plan({ hop_mode: 'standard', entry_fixed_server: 'SE#1', locations: [ 'nl' ] }, local, local, codes,
		'local', 'local');
	ok('a pinned entry server goes with a move as a pinned exit does, and says so',
		index(p.unset, 'entry_fixed_server') >= 0 &&
		length(filter(p.notes, (n) => index(n, 'pinned entry server was dropped') >= 0)) == 1);
	p = A.switch_plan({ hop_mode: 'standard', locations: [ 'de' ], country_code: 'nl' }, local, auth, codes, 'local',
		'local');
	eq('a legacy filter the new list offers still goes while a location set governs', p.unset, [ 'country_code' ]);
	p = A.switch_plan({ hop_mode: 'standard', locations: [ 'se' ], country_code: 'nl', city_code: 'nl-amsterdam' },
		local, auth, codes, 'local', 'local');
	eq('locations all gone: the legacy filter stays only where offered', [ p.unset, p.set ],
		[ [ 'locations' ], {} ]);
	p = A.switch_plan({ hop_mode: 'standard', locations: [], country_code: 'se' }, local, auth, codes, 'local', 'local');
	eq('a legacy filter the new list lacks is cleared', p.unset, [ 'country_code' ]);
	p = A.switch_plan({ hop_mode: 'standard', locations: [ 'nl' ], country_code: 'nl' }, local, auth, null, 'local', 'rpcauth');
	eq('no list yet: locations and the legacy filter are cleared', sort(p.unset), [ 'country_code', 'locations' ]);
	p = A.switch_plan({ hop_mode: 'double' }, local, auth, codes, 'local', 'rpcauth');
	eq('a mode the new provider lacks, not the usual one: a confirmation, proposing its default',
		p.needs, [ { what: 'hop_mode', current: 'double', proposed: 'standard' } ]);
	p = A.switch_plan({ hop_mode: 'double' }, local, auth, codes, 'local', 'rpcauth', { hop_mode: 'standard' });
	eq('confirmed, it is set', [ p.set.hop_mode, length(p.needs) ], [ 'standard', 0 ]);
	p = A.switch_plan({ hop_mode: 'standard' }, null, I.provider('local').provider.capabilities, codes, 'gone', 'local');
	eq('the old provider not installed: a mode the new one offers is kept', p.needs, []);
	p = A.switch_plan({ hop_mode: 'secure' }, null, auth, codes, 'gone', 'rpcauth');
	eq('and any other asks, its meaning being unknown', p.needs[0].what, 'hop_mode');
	p = A.switch_plan({ hop_mode: 'standard', require_ipv6: '1' }, local, auth, codes, 'local', 'rpcauth');
	eq('IPv6 required where it cannot be carried: a confirmation', p.needs, [ { what: 'require_ipv6',
		current: true, proposed: false } ]);
	p = A.switch_plan({ hop_mode: 'standard', vpn_dns: 'filtered' }, local, auth, codes, 'local', 'rpcauth');
	eq('a VPN DNS the new provider has none of: a confirmation', p.needs[0].what, 'vpn_dns');
	p = A.switch_plan({ hop_mode: 'standard', vpn_dns: 'custom' }, auth, local, codes, 'rpcauth', 'local');
	eq('one it has others of: its first, with a note', p.set.vpn_dns, 'standard');
	// The VPN DNS of an instance moved to a process tunnel or to a WireGuard
	// one: off (unset, empty) means the same on both, burrow does not touch
	// DNS, and stays so; neither gets a DNS it did not have. Another
	// provider's variant becomes the new provider's first, never another.
	let proc = { ...auth, tunnel: { kind: 'process' }, dns: [ { id: 'filtering', v4: [ '94.140.14.14' ] },
		{ id: 'unfiltered', v4: [ '94.140.14.140' ] } ] };
	for (let v in [ null, '', 'off' ]) {
		let raw = { hop_mode: 'standard' };
		if (v != null)
			raw.vpn_dns = v;
		let what = (v == null) ? 'unset' : sprintf('%J', v);
		p = A.switch_plan(raw, local, proc, codes, 'local', 'rpcauth');
		ok('to a process tunnel, the VPN DNS ' + what + ': stays off, nothing set, nothing asked, said once',
			p.set.vpn_dns == null && !length(filter(p.needs, (x) => x.what == 'vpn_dns')) &&
			length(filter(p.notes, (n) => index(n, 'VPN DNS stays off') >= 0)) == 1 &&
			length(filter(p.notes, (n) => index(n, 'VPN DNS') >= 0)) == 1, p);
		p = A.switch_plan(raw, proc, proc, codes, 'rpcauth', 'rpcauth');
		ok('between two process tunnels, the VPN DNS ' + what + ': nothing set, nothing said',
			p.set.vpn_dns == null && !length(filter(p.notes, (n) => index(n, 'VPN DNS') >= 0)), p);
		p = A.switch_plan(raw, local, auth, codes, 'local', 'rpcauth');
		ok('to a WireGuard tunnel, the VPN DNS ' + what + ': none is set, nothing asked, nothing said',
			p.set.vpn_dns == null && !length(filter(p.needs, (x) => x.what == 'vpn_dns')) &&
			!length(filter(p.notes, (n) => index(n, 'VPN DNS') >= 0)), p);
		p = A.switch_plan(raw, auth, local, codes, 'rpcauth', 'local');
		ok('nor from one WireGuard provider to another, the VPN DNS ' + what, p.set.vpn_dns == null, p);
	}
	p = A.switch_plan({ hop_mode: 'standard', vpn_dns: 'standard' }, local, proc, codes, 'local', 'rpcauth');
	ok('to a process tunnel with another provider\'s variant: the first variant, not the last', p.set.vpn_dns == 'filtering',
		p);
	p = A.switch_plan({ hop_mode: 'standard', vpn_dns: 'unfiltered' }, local, proc, codes, 'local', 'rpcauth');
	ok('to a process tunnel with one of its own variants, the second: kept', p.set.vpn_dns == null && !length(p.needs), p);
}

// ── 4. an instance moves to another account ──────────────────────────────
// An enabled instance with the kill switch and the IPv6 block, on account
// `from`; its tunnel up with a registered key.
function router(uci_extra) {
	wipe_accounts();
	global.MOCK_UCI = {
		burrow: { main: { '.type': 'instance', interface: 'burrow', enabled: '1', auto_routing: '1',
			killswitch: '1', ipv6_mode: 'block', hop_mode: 'standard' } },
		network: {
			lan: { '.type': 'interface', proto: 'static', ipaddr: '192.168.1.1/24', device: 'br-lan' },
			wan: { '.type': 'interface', proto: 'dhcp', device: 'eth1' },
			burrow: { '.type': 'interface', proto: 'wireguard', vpn_type: 'burrow', private_key: KEY,
				addresses: [ '10.64.0.2/32' ], auto: '1' },
			peer_burrow: { '.type': 'wireguard_burrow', interface: 'burrow', public_key: KEY,
				endpoint_host: '192.0.2.1', endpoint_port: '51820', allowed_ips: [ '0.0.0.0/0' ] }
		},
		firewall: {
			zlan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], forward: 'ACCEPT' },
			zwan: { '.type': 'zone', name: 'wan', network: [ 'wan' ], masq: '1', forward: 'REJECT' },
			l2w: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
		},
		dhcp: {}
	};
	let uci = cursor();
	let from = A.create(uci, 'local', 'From').account.id;
	let to = A.create(uci, 'rpcauth', 'To').account.id;
	let same = A.create(uci, 'local', 'Same provider').account.id;
	uci.set('burrow', 'main', 'account', from);
	uci.set('burrow', 'main', 'provider', 'local');
	uci.commit('burrow');
	RT.enforce(uci, C.load_settings(uci, 'main'));
	uci.commit('firewall');
	uci.commit('network');
	R.restore('main', { provider: 'local', account: from, registration: { public_key: KEY, id: 'dev-main-1',
		addresses: [ '10.64.0.2/32' ], expires_at: time() + 86400 }, registered_at: time() });
	I.context(I.provider('local').provider, { uci: uci, scope: { kind: 'account', id: from }, instance: 'main',
		settings: { name: 'main' } }).instance_secrets.set('key_seed', 'seed-Hy71');
	unlink(STATE + '/ifdown.log');
	RELOADS = 0;
	return { uci: uci, from: from, to: to, same: same };
}
function guards() {
	let out = [];
	for (let k, sec in global.MOCK_UCI.firewall)
		if (sec.burrow_managed == '1' && (sec.burrow_role == 'killswitch' || sec.burrow_role == 'ipv6block'))
			push(out, sec.burrow_role);
	return sort(out);
}
function owed() {
	return RT.network_pending() || stat(RT.FIREWALL_PENDING) != null;
}
function ifdowns() {
	return split(trim(readfile(STATE + '/ifdown.log') || ''), '\n');
}
let unregistered = [];
let LP = I.provider('local').provider;
let real_unreg = LP.unregister_key;
LP.unregister_key = function(ctx, reg) {
	push(unregistered, { instance: ctx.instance, id: reg.id, seed: ctx.instance_secrets ? ctx.instance_secrets.get('key_seed') : null });
	return real_unreg(ctx, reg);
};
{
	let w = router();
	let before = guards();
	ok('setup: the kill switch and the IPv6 block are in force', length(before) == 2, sprintf('%J', before));
	unregistered = [];

	// Same account, nothing pending: nothing happens.
	let r = A.set_instance_account(w.uci, 'main', w.from);
	ok('moving an instance to the account it is on does nothing', r.ok === true && r.unchanged === true &&
		ifdowns()[0] == '' && length(unregistered) == 0 && R.read('main') != null);

	// A preview changes nothing.
	r = A.set_instance_account(w.uci, 'main', w.to, { preview: true });
	ok('a preview answers the plan and changes nothing', r.ok === true && r.preview === true &&
		w.uci.get('burrow', 'main', 'account') == w.from && w.uci.get('burrow', 'main', 'account_pending') == null);

	r = A.set_instance_account(w.uci, 'main', w.to);
	ok('the instance moves to the other account', r.ok === true, sprintf('%J', r));
	eq('its account is the new one, nothing pending', [ w.uci.get('burrow', 'main', 'account'),
		w.uci.get('burrow', 'main', 'account_pending') ], [ w.to, null ]);
	eq('the kill switch and the IPv6 block are still in force', guards(), before);
	ok('and no reload is owed: what is in the configuration is in force', !owed());
	eq('it stays enabled', w.uci.get('burrow', 'main', 'enabled'), '1');
	ok('the tunnel went down: no key, no peer, auto 0', ifdowns()[0] == 'burrow' &&
		w.uci.get('network', 'burrow', 'private_key') == null && global.MOCK_UCI.network.peer_burrow == null &&
		w.uci.get('network', 'burrow', 'auto') == '0');
	eq('the old registration was given up in the OLD account\'s context', unregistered,
		[ { instance: 'main', id: 'dev-main-1', seed: 'seed-Hy71' } ]);
	ok('and forgotten here, with the old account\'s keys for it', R.read('main') == null &&
		I.context(LP, { uci: w.uci, scope: { kind: 'account', id: w.from }, instance: 'main', settings: { name: 'main' } })
			.instance_secrets.get('key_seed') == null);

	// The answer was lost and the call comes again: nothing more happens.
	unlink(STATE + '/ifdown.log');
	unregistered = [];
	r = A.set_instance_account(w.uci, 'main', w.to);
	ok('the same call again, after it succeeded, changes nothing', r.unchanged === true && ifdowns()[0] == '' &&
		length(unregistered) == 0 && w.uci.get('burrow', 'main', 'account') == w.to);
}
{
	// A disabled instance keeps being disabled.
	let w = router();
	w.uci.set('burrow', 'main', 'enabled', '0');
	w.uci.commit('burrow');
	let r = A.set_instance_account(w.uci, 'main', w.same);
	eq('a disabled instance moves and stays disabled', [ r.ok, w.uci.get('burrow', 'main', 'enabled') ], [ true, '0' ]);
}
{
	// Each stage failing: the instance is held (not runnable), its protection
	// in force; the next call continues and finishes.
	let w = router();
	let before = guards();
	let held_and_guarded = function(label) {
		ok(label + ': pending, so nothing runs it', w.uci.get('burrow', 'main', 'account_pending') == w.to &&
			I.resolve(w.uci, 'main').action == 'account_change');
		eq(label + ': the kill switch and the IPv6 block in force', guards(), before);
	};

	// An owed reload that does not go through: refused before anything.
	RT.mark_network_pending();
	RELOAD_FAIL = 1;
	let r = A.set_instance_account(w.uci, 'main', w.to);
	eq('an owed reload netifd refuses: refused at stage 0, nothing changed',
		[ r.stage, w.uci.get('burrow', 'main', 'account_pending'), w.uci.get('network', 'burrow', 'private_key') ],
		[ 0, null, KEY ]);
	RT.activate_network();

	// ifdown fails.
	writefile(STATE + '/ifdown-fails', '1');
	r = A.set_instance_account(w.uci, 'main', w.to);
	unlink(STATE + '/ifdown-fails');
	eq('ifdown refused: stage 1', r.stage, 1);
	held_and_guarded('after a refused ifdown');
	ok('the old binding is untouched', w.uci.get('network', 'burrow', 'private_key') == KEY && R.read('main') != null);

	// The network commit fails.
	let undo = refusing(w.uci, (c) => c == 'network');
	r = A.set_instance_account(w.uci, 'main', w.to);
	undo();
	eq('the network commit refused: stage 1', r.stage, 1);
	held_and_guarded('after a refused network commit');

	// The registration record cannot be forgotten.
	let real_forget = R.forget;
	R.forget = function() { return false; };
	r = A.set_instance_account(w.uci, 'main', w.to);
	R.forget = real_forget;
	eq('the record cannot be forgotten: stage 3', r.stage, 3);
	held_and_guarded('after stage 3');
	ok('the tunnel stays down, with no key that could bring it back', w.uci.get('network', 'burrow', 'private_key') == null &&
		w.uci.get('network', 'burrow', 'auto') == '0');
	ok('resolve refuses it, so nothing (apply, catch-up, rotation) brings it back',
		I.resolve(w.uci, 'main').ok === false);

	// The old account's keys cannot be forgotten.
	let real_drop = CTX.drop_instance_secrets;
	CTX.drop_instance_secrets = function() { return false; };
	r = A.set_instance_account(w.uci, 'main', w.to);
	CTX.drop_instance_secrets = real_drop;
	eq('the old keys cannot be forgotten: stage 3', r.stage, 3);

	// The final commit fails (the first commit of burrow is the pending mark,
	// already there; the next is the binding).
	undo = refusing(w.uci, (c, n) => c == 'burrow' && n == 2);
	r = A.set_instance_account(w.uci, 'main', w.to);
	undo();
	eq('the last commit refused: stage 4', r.stage, 4);
	held_and_guarded('after stage 4');

	// A reboot here: only what is committed survives, and nothing brings the
	// old tunnel back.
	ok('after a reboot: no key on the interface, auto 0, the guards committed',
		w.uci.get('network', 'burrow', 'private_key') == null && w.uci.get('network', 'burrow', 'auto') == '0' &&
		length(guards()) == 2);

	r = A.set_instance_account(w.uci, 'main', w.to);
	ok('the next call finishes the change', r.ok === true && w.uci.get('burrow', 'main', 'account') == w.to &&
		w.uci.get('burrow', 'main', 'account_pending') == null, sprintf('%J', r));
	eq('with the protection still in force', guards(), before);
}
{
	// A change left pending can be sent elsewhere; the old provider's package
	// gone does not stop it.
	let w = router();
	writefile(STATE + '/ifdown-fails', '1');
	A.set_instance_account(w.uci, 'main', w.to);
	unlink(STATE + '/ifdown-fails');
	let r = A.set_instance_account(w.uci, 'main', w.same);
	ok('a pending change sent to a third account finishes there', r.ok === true &&
		w.uci.get('burrow', 'main', 'account') == w.same);

	w = router();
	w.uci.set('burrow', w.from, 'provider', 'nosuch');
	w.uci.commit('burrow');
	unregistered = [];
	r = A.set_instance_account(w.uci, 'main', w.to);
	ok('the old provider not installed: the change goes through', r.ok === true, sprintf('%J', r));
	ok('the device is left on the old account, and the answer says so', length(unregistered) == 0 &&
		length(filter(r.notes, (x) => index(x, 'stays on the old account') >= 0)) == 1);
	ok('and it is forgotten here all the same', R.read('main') == null);
}
{
	// Not to an account being removed, and the uplink reconcile brings nothing
	// back for a pending instance.
	let w = router();
	writefile(C.account_hold_path(w.to), '1\n');
	eq('not to an account being removed', A.set_instance_account(w.uci, 'main', w.to).code, 'account_removed');
	unlink(C.account_hold_path(w.to));
	writefile(STATE + '/ifdown-fails', '1');
	A.set_instance_account(w.uci, 'main', w.to);
	unlink(STATE + '/ifdown-fails');
	RT.netifd_dump = function() { return { interface: [ { interface: 'burrow', up: false } ] }; };
	let out = ROT.uplink_reconcile(w.uci);
	eq('the uplink reconcile leaves a pending instance alone', out.main, 'the change of account is not finished');
}

wipe_accounts();
restore_dirs();
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL ACCOUNT TESTS PASSED');
exit(fails ? 1 : 0);
