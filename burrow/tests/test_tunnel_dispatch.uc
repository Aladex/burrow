#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The core calls a provider's functions by what its capabilities declare. A
// module may export more than its tunnel kind uses (contract 2 always allowed
// that), but the core never runs the other kind's function: no peer() of a
// process-tunnel provider, no tunnel() or credentials() of a WireGuard one.
// Checked at the one place every provider call goes through (burrow.provider
// invoke), and through the real apply path that asks for a peer. Run via
// tests/run.sh.

'use strict';

import { cursor } from 'uci';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
push(REQUIRE_SEARCH_PATH, HERE + '/fixtures/*.uc');
const C = require('burrow.contract');
const P = require('burrow.provider');
const APPLY = require('burrow.apply');

let fails = 0;
function ok(l, cond, extra) {
	if (cond)
		printf('ok   %s\n', l);
	else {
		fails++;
		printf('FAIL %s%s\n', l, (extra != null) ? sprintf(' %J', extra) : '');
	}
}

C.register_engine('fake', { options: { mode: { type: 'enum', values: [ 'fast', 'slow' ] } } });

const KEY = 'ob440AM9nH/BuSfHlw1oYERHCrwyquxBL4LFwEI6RGk=';
let calls = { peer: 0, tunnel: 0, credentials: 0 };

// A process-tunnel provider that also exports a working WireGuard peer().
let proc = loadfile(HERE + '/fixtures/fake_process_provider.uc')();
proc.peer = function() {
	calls.peer++;
	return { ok: true, peer: { endpoint_host: '192.0.2.10', endpoint_port: 51820, public_key: KEY,
		allowed_ips: [ '0.0.0.0/0' ] } };
};
ok('a process provider with an extra peer() export is accepted', length(C.validate_provider(proc)) == 0,
	C.validate_provider(proc));

const SERVER = { id: 'de-fra', name: 'Frankfurt', country: 'de', city: 'Frankfurt', city_code: 'de-frankfurt',
	hop_modes: [ 'standard' ], ipv6: false,
	endpoints: [ { host: '192.0.2.10', port: 443, server_name: 'de-fra-01.vpn.fakeproc.invalid' } ] };

// The real path that asks a provider for a peer, as an apply or a rotation does.
{
	let s = { name: 'main', hop_mode: 'standard', mode_entry: 'none' };
	let env = { res: { provider: proc, s: s }, cache: { path: '/nonexistent' }, uci: cursor() };
	let b = APPLY.build_peer(env, SERVER);
	ok('apply does not take a peer from a process-tunnel provider', b.peer == null && type(b.error) == 'string', b);
	ok('and never runs its peer()', calls.peer == 0, calls);
	ok('and says why', type(b.error) == 'string' && index(b.error, 'peer()') >= 0 && index(b.error, 'process') >= 0,
		b.error);
}

// The chokepoint itself, for every function of the other kind.
{
	let r = P.invoke(proc, 'peer', [ {}, SERVER, 'standard', null ]);
	ok('invoke refuses peer() of a process-tunnel provider', r && r.ok === false && r.error &&
		r.error.code == 'unsupported' && calls.peer == 0, r);
	r = P.invoke(proc, 'tunnel', [ { instance: 'main', options: { speed: 'fast' } }, SERVER, 'standard', null ]);
	ok('and still runs its tunnel()', r && r.ok === true && r.tunnel && r.tunnel.endpoint_host == '192.0.2.10', r);
}

// A WireGuard provider with helpers that happen to be named like the process
// functions: accepted, never called.
{
	let wg = loadfile(HERE + '/fixtures/fake_provider.uc')();
	wg.tunnel = function() { calls.tunnel++; return { ok: true, tunnel: {} }; };
	wg.credentials = function() { calls.credentials++; return { ok: true, credentials: {} }; };
	ok('a WireGuard provider with extra tunnel() and credentials() exports is accepted',
		length(C.validate_provider(wg)) == 0, C.validate_provider(wg));
	for (let f in [ 'tunnel', 'credentials' ]) {
		let r = P.invoke(wg, f, [ {} ]);
		ok(sprintf('invoke refuses %s() of a WireGuard provider', f), r && r.ok === false && r.error &&
			r.error.code == 'unsupported' && index(r.error.message, 'WireGuard') >= 0, r);
	}
	ok('and never runs them', calls.tunnel == 0 && calls.credentials == 0, calls);
	let r = P.invoke(wg, 'session_status', [ { instance: null, secrets: { get: function() { return null; } },
		now: time } ]);
	ok('its own functions still run', type(r) == 'object' && r.logged_in === false, r);
}

ok('the rule is the contract\'s: peer() is the other kind for a process tunnel',
	C.foreign_function(proc.capabilities, 'peer') && !C.foreign_function(proc.capabilities, 'tunnel'));
ok('and tunnel()/credentials() for a WireGuard provider',
	C.foreign_function({ login: 'token' }, 'tunnel') && C.foreign_function({ login: 'token' }, 'credentials') &&
	!C.foreign_function({ login: 'token' }, 'peer') && !C.foreign_function({ login: 'token' }, 'login'));

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL TUNNEL DISPATCH TESTS PASSED');
exit(fails ? 1 : 0);
