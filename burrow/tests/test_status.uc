// SPDX-License-Identifier: MIT
// Tests for the status contract: the state machine, the session the
// provider reports, the key registration's horizon and — most importantly —
// that status() closes every ubus connection it opens. That last one is a
// regression guard: the same leak once shipped in an earlier package and
// took the whole router's ubus down within hours.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { cursor } from 'uci';
import { unlink, readfile, writefile } from 'fs';
const _status = require('burrow.status');
const status = _status.status, session_info = _status.session_info,
      registration_info = _status.registration_info,
      required_action = _status.required_action;
const _registration = require('burrow.registration');
const _instance = require('burrow.instance');
const CTX = require('burrow.ctx');

// The offline test providers: 'local' (no sign-in) and 'rpcauth' (a
// session that can be missing, pending or signed in).
const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/loader/*.uc');

let failures = 0;

function ok(name, cond) {
	print(cond ? 'ok   ' : 'FAIL ', name, '\n');
	if (!cond)
		failures++;
}

function eq(name, got, want) {
	let g = sprintf('%J', got), w = sprintf('%J', want);
	print((g == w) ? 'ok   ' : 'FAIL ', name, '\n');
	if (g != w) {
		print('       got:  ', g, '\n');
		print('       want: ', w, '\n');
		failures++;
	}
}

const KEYV = '0000000000000000000000000000000000000000000=';

function base_uci(over) {
	let inst = { '.type': 'instance', interface: 'burrow', provider: 'local' };
	for (let k in (over || {}))
		inst[k] = over[k];
	return {
		burrow: { main: inst },
		network: { burrow: { '.type': 'interface', private_key: KEYV } }
	};
}

// The suite shares one state directory: start without a registration or a
// stored session of the sign-in provider.
_registration.forget('main');
unlink(CTX.store_path('rpcauth'));

// 1. state machine
{
	global.MOCK_UBUS = {};
	global.MOCK_UCI = { burrow: { main: { '.type': 'instance', interface: 'burrow', provider: 'local' } },
		network: {} };
	eq('no key means not_configured', status(cursor(), 'main').state, 'not_configured');

	global.MOCK_UCI = base_uci();
	eq('interface down means disconnected', status(cursor(), 'main').state, 'disconnected');

	global.MOCK_UBUS = { 'network.interface.burrow~status': { up: true, l3_device: 'burrow' } };
	eq('up without a handshake means connecting', status(cursor(), 'main').state, 'connecting');

	let st = status(cursor(), 'main');
	// No hop_mode option: the provider's first declared mode applies.
	eq('hop mode is reported', st.hop_mode, 'standard');
	eq('the provider is reported', [ st.provider, st.runnable ], [ 'local', true ]);
	eq('rotation block present', type(st.rotation), 'object');
	eq('next_run is left to the caller', st.rotation.next_run, null);
	ok('no secret in the status object', sprintf('%J', st) != null &&
		index(sprintf('%J', st), KEYV) < 0);

	// An instance without a provider still reports its state machine, but
	// says it cannot run and what to do about it.
	global.MOCK_UCI = base_uci({ provider: null });
	let np = status(cursor(), 'main');
	eq('an instance without an account is not runnable',
		[ np.provider, np.account, np.runnable, np.state ], [ null, null, false, 'connecting' ]);
	eq('and asks for an account', [ np.session.action, np.action_required ],
		[ 'set_account', 'set_account' ]);
}

// 2. the ubus connection is always closed (regression guard)
{
	global.MOCK_UCI = base_uci();
	global.MOCK_UBUS = { 'network.interface.burrow~status': { up: true, l3_device: 'burrow' } };
	global.MOCK_UBUS_OPEN = 0;
	for (let i = 0; i < 25; i++)
		status(cursor(), 'main');
	eq('status leaves no ubus connection open', global.MOCK_UBUS_OPEN, 0);

	// Also when the netifd call itself fails.
	global.MOCK_UBUS = {};
	global.MOCK_UBUS_OPEN = 0;
	status(cursor(), 'main');
	eq('status closes ubus even when the call fails', global.MOCK_UBUS_OPEN, 0);
}

// 3. the session as the provider reports it. The core passes on the
//    contract fields only; a token never leaves the provider's store.
{
	let c = null, res = null;
	let use = function(prov) {
		global.MOCK_UCI = base_uci({ provider: prov });
		c = cursor();
		res = _instance.resolve(c, 'main');
	};
	use('rpcauth');
	let si = session_info(c, res);
	eq('no session means logged out', [ si.logged_in, si.action ], [ false, 'login' ]);

	// The account's context: the session is the account's.
	let call = (fname, args) => _instance.call(res.provider, fname, { uci: c, scope: res.s.scope }, args);
	let r = call('login', [ { token: 'twofa' } ]);
	eq('a sign-in waiting for its code', r.next.step, 'totp');
	si = session_info(c, res);
	eq('a pending second factor is passed on as second_factor',
		[ si.logged_in, si.action ], [ false, 'second_factor' ]);

	call('login', [ { step: 'totp', code: '123456' } ]);
	si = session_info(c, res);
	eq('a signed-in session is active', [ si.logged_in, si.action ], [ true, null ]);
	ok('the session expiry the provider reports is passed on',
		type(si.expires_at) == 'int' && si.expires_at > time());
	eq('and the account', si.account, 'tester');
	eq('a field outside the contract is not passed on', si.extra, null);
	let token = CTX.make({ provider: res.provider, scope: res.s.scope }).secrets.get('session').token;
	ok('session_info never returns the tokens',
		length(token) > 0 && index(sprintf('%J', status(c, 'main')), token) < 0);
	call('logout', []);
	eq('signed out again', session_info(c, res).logged_in, false);
	unlink(CTX.store_path('rpcauth'));

	// A provider without sign-in is always logged in.
	use('local');
	eq('a provider without sign-in is always logged in',
		[ session_info(c, res).logged_in, status(c, 'main').action_required ], [ true, null ]);
}

// 4. registration info and the resulting action
{
	let now = time();
	_registration.forget('main');
	let none = registration_info('main', now);
	eq('no registration recorded', none.present, false);

	let pending = { logged_in: false, action: 'second_factor' };
	eq('a pending second factor wins over everything',
		required_action(pending, { present: true, expired: true }), 'second_factor');
	eq('no session asks for a login',
		required_action({ logged_in: false, action: 'login' }, none), 'login');
	eq('a session without an action asks for a login',
		required_action({ logged_in: false }, none), 'login');
	eq('a provider\'s own action is passed on',
		required_action({ logged_in: false, action: 'account_expired' }, none), 'account_expired');
	eq('a missing provider wins over a login',
		required_action({ logged_in: false, action: 'set_provider' }, none), 'set_provider');
	eq('active session with no registration needs nothing',
		required_action({ logged_in: true }, none), null);
	eq('an expired registration must be renewed',
		required_action({ logged_in: true },
			{ present: true, expired: true }), 'renew_key');
	eq('a valid registration needs nothing',
		required_action({ logged_in: true },
			{ present: true, expired: false }), null);

	// What the store holds, as the card shows it.
	_registration.record('main', 'local', { id: 'dev-main-1', addresses: [ '10.64.1.2/32' ],
		expires_at: now + 30 * 86400 + 60 }, null, null, null, 'local1');
	let ri = registration_info('main', now);
	eq('a recorded registration is reported',
		[ ri.present, ri.provider, ri.id, ri.expired, ri.days_left ],
		[ true, 'local', 'dev-main-1', false, 30 ]);
	// Without refresh_at: the renew margin before expiry (halfway through
	// its life comes earlier here).
	eq('with when it is renewed', ri.renew_at, now + 23 * 86400 + 60);
	eq('and the account it was made on', ri.account, 'local1');
	// A record whose account cannot be told says none: a reader then cannot
	// take its device for another account's.
	let store = json(readfile(_registration.STORE));
	store.main.account = '../local1';
	writefile(_registration.STORE, sprintf('%J', store));
	eq('a malformed account is passed on as none', registration_info('main', now).account, null);
	delete store.main.account;
	writefile(_registration.STORE, sprintf('%J', store));
	eq('and a missing one too', [ registration_info('main', now).present, registration_info('main', now).account ],
		[ true, null ]);
	_registration.record('main', 'local', { id: 'dev-main-1', addresses: [ '10.64.1.2/32' ],
		expires_at: now - 1 }, null, null, null, 'local1');
	ri = registration_info('main', now);
	eq('an expired registration is reported as such', [ ri.expired, ri.days_left ], [ true, 0 ]);
	global.MOCK_UCI = base_uci();
	eq('and the status asks to renew the key', status(cursor(), 'main').action_required, 'renew_key');
	_registration.forget('main');
}


// 5. daemon scheduling of the key registration (the session is the
//    provider's maintain())
{
	const _svc = require('burrow.service');
	let now = 100000;
	let rec = (reg) => ({ provider: 'local', registration: reg, registered_at: now - 365 * 86400 });

	// The provider's own refresh_at wins over any threshold the core invents.
	eq('no registration, nothing to renew', _svc.should_renew_registration(null, now), false);
	eq('a young registration is left alone',
		_svc.should_renew_registration(rec({ expires_at: now + 365 * 86400,
			refresh_at: now + 300 * 86400 }), now), false);
	eq('past refresh_at the registration is renewed',
		_svc.should_renew_registration(rec({ expires_at: now + 90 * 86400,
			refresh_at: now - 1 }), now), true);
	eq('without refresh_at the expiry margin still fires',
		_svc.should_renew_registration(rec({ expires_at: now + 6 * 86400 }), now), true);
	eq('an expired registration is renewable',
		_svc.should_renew_registration(rec({ expires_at: now - 1 }), now), true);
}

print(failures ? sprintf('\nFAILURES: %d\n', failures) : '\nALL STATUS TESTS PASSED\n');
if (failures)
	exit(1);
